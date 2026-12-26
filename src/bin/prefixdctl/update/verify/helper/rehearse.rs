//! Private rehearsal: dump, restore, copy and migrate without touching the real
//! database. Scratch databases are named from a random run ID and owned through
//! an exclusive journal written before any database is created, so the next run
//! can remove exactly what an interrupted run left behind.
use super::super::compose::docker;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    str::FromStr,
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, time::timeout};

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
    #[serde(default = "default_true")]
    restore_attempted: bool,
    #[serde(default = "default_true")]
    copy_attempted: bool,
}

fn default_true() -> bool {
    true
}

fn valid_run(run: &str) -> bool {
    run.len() == 32
        && run
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_container(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn valid_cluster(cluster: &str) -> bool {
    !cluster.is_empty() && cluster.len() <= 20 && cluster.bytes().all(|b| b.is_ascii_digit())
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
    let mut cmd = docker();
    cmd.args([
        "exec",
        "-i",
        postgres,
        "psql",
        "-XqAt",
        "-F",
        "\t",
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
    let mut child = cmd.spawn().map_err(|_| ())?;
    let mut stdin = child.stdin.take().ok_or(())?;
    let outcome = timeout(COMMAND_LIMIT, async move {
        stdin.write_all(script.as_bytes()).await.map_err(|_| ())?;
        drop(stdin);
        let output = child.wait_with_output().await.map_err(|_| ())?;
        if !output.status.success() {
            return Err(());
        }
        String::from_utf8(output.stdout).map_err(|_| ())
    })
    .await;
    match outcome {
        Ok(result) => result,
        Err(_) => Err(()),
    }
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

pub(super) async fn run(
    postgres: &str,
    parent: &Path,
    controller: &str,
) -> Result<Timings, &'static str> {
    let rehearsal = execute(postgres, parent, controller).await?;
    super::emit(format_args!("backup {}", rehearsal.backup))?;
    super::emit(format_args!(
        "rehearsed {} {}",
        rehearsal.copy_ms, rehearsal.migrate_ms
    ))?;
    Ok(Timings {
        copy_ms: rehearsal.copy_ms,
        migrate_ms: rehearsal.migrate_ms,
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
mod tests {
    use super::*;
    use std::{
        fs,
        path::{Path, PathBuf},
        process::Stdio,
        time::Duration,
    };
    use tokio::process::Command;

    #[test]
    fn scratch_names_are_exact_and_bounded() {
        let run = "0123456789abcdef0123456789abcdef";
        assert!(valid_run(run));
        assert_eq!(
            restore_name(run),
            "prefixd_rehearsal_0123456789abcdef0123456789abcdef_restore"
        );
        assert!(restore_name(run).len() <= 63);
        assert!(copy_name(run).len() <= 63);
        assert_eq!(scratch_run(&copy_name(run), "_copy"), Some(run));
        assert_eq!(scratch_run(&restore_name(run), "_restore"), Some(run));
        assert!(scratch_run(&restore_name(run), "_copy").is_none());
        assert!(scratch_run("prefixd", "_copy").is_none());
        assert!(scratch_run("prefixd_rehearsal_xyz_copy", "_copy").is_none());
        assert!(
            scratch_run(
                "prefixd_rehearsal_0123456789ABCDEF0123456789abcdef_copy",
                "_copy"
            )
            .is_none()
        );
        assert!(journal_run(&journal_name(run)).is_some());
        assert!(journal_run(".prefixd-rehearsal-../x.journal").is_none());
    }

    #[test]
    fn journal_must_match_its_name_and_derived_names() {
        let run = "0123456789abcdef0123456789abcdef";
        let base = Journal {
            run: run.into(),
            cluster: "123456789".into(),
            owner: "prefixd".into(),
            restore: restore_name(run),
            copy: copy_name(run),
            folder: folder_name(run),
            restore_attempted: false,
            copy_attempted: false,
        };
        let directory =
            std::env::temp_dir().join(format!("prefixd-journal-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join(journal_name(run));
        fs::write(&path, serde_json::to_vec(&base).unwrap()).unwrap();
        let parsed = parse_journal(&path).expect("valid journal parses");
        assert_eq!(parsed.copy, base.copy);
        fs::write(
            &path,
            serde_json::to_vec(&Journal {
                restore: format!("prefixd_rehearsal_{run}_other"),
                ..base
            })
            .unwrap(),
        )
        .unwrap();
        assert!(parse_journal(&path).is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&directory);
    }

    #[test]
    fn journal_update_records_attempts_and_refuses_symlinks() {
        let run = "0123456789abcdef0123456789abcdef";
        let parent = tempfile::tempdir().unwrap();
        let mut journal = Journal {
            run: run.into(),
            cluster: "123456789".into(),
            owner: "prefixd".into(),
            restore: restore_name(run),
            copy: copy_name(run),
            folder: folder_name(run),
            restore_attempted: false,
            copy_attempted: false,
        };
        create_journal(parent.path(), &journal).unwrap();
        journal.restore_attempted = true;
        write_journal(parent.path(), &journal).unwrap();
        let parsed = parse_journal(&parent.path().join(journal_name(run))).unwrap();
        assert!(parsed.restore_attempted);
        assert!(!parsed.copy_attempted);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = parent.path().join("target");
            fs::write(&target, b"keep").unwrap();
            let linked_parent = tempfile::tempdir().unwrap();
            let journal_path = linked_parent.path().join(journal_name(run));
            symlink(&target, &journal_path).unwrap();
            assert_eq!(
                write_journal(linked_parent.path(), &journal),
                Err(REHEARSAL_STATE)
            );
            assert_eq!(fs::read(&target).unwrap(), b"keep");
            assert!(
                fs::symlink_metadata(&journal_path)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn own_folder_cleanup_does_not_follow_symlinks() {
        use std::os::unix::fs::symlink;
        let run = "0123456789abcdef0123456789abcdef";
        let parent = tempfile::tempdir().unwrap();
        let outside = parent.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let marker = outside.join(DUMP_FILE);
        fs::write(&marker, b"keep").unwrap();

        let linked = parent.path().join(folder_name(run));
        symlink(&outside, &linked).unwrap();
        assert_eq!(remove_own_folder(&linked, false), Err(REHEARSAL_CLEANUP));
        assert_eq!(fs::read(&marker).unwrap(), b"keep");
        assert!(
            fs::symlink_metadata(&linked)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let folder = parent
            .path()
            .join(folder_name("11111111111111111111111111111111"));
        fs::create_dir(&folder).unwrap();
        symlink(&marker, folder.join(DUMP_FILE)).unwrap();
        fs::write(folder.join(DUMP_PARTIAL), b"part").unwrap();
        assert_eq!(remove_own_folder(&folder, false), Ok(()));
        assert_eq!(fs::read(&marker).unwrap(), b"keep");
        assert!(!folder.join(DUMP_PARTIAL).exists());
        assert!(folder.exists(), "unexpected symlink stops folder removal");

        let kept = parent
            .path()
            .join(folder_name("22222222222222222222222222222222"));
        fs::create_dir(&kept).unwrap();
        fs::write(kept.join(DUMP_FILE), b"dump").unwrap();
        fs::write(kept.join(DUMP_PARTIAL), b"part").unwrap();
        assert_eq!(remove_own_folder(&kept, true), Ok(()));
        assert_eq!(fs::read(kept.join(DUMP_FILE)).unwrap(), b"dump");
        assert!(!kept.join(DUMP_PARTIAL).exists());
    }

    #[tokio::test]
    async fn migrate_refuses_non_scratch_database_names() {
        assert_eq!(migrate("prefixd").await, Err(MIGRATE_NAME));
        assert_eq!(
            migrate("prefixd_rehearsal_xyz_copy").await,
            Err(MIGRATE_NAME)
        );
    }

    #[test]
    fn cluster_and_container_arguments_are_strict() {
        assert_eq!(
            journal_key("0123456789abcdef0123456789abcdef"),
            0x0123456789abcde
        );
        assert!(valid_cluster("728934728934"));
        assert!(!valid_cluster(""));
        assert!(!valid_cluster("-1"));
        assert!(!valid_cluster("12x"));
        assert!(valid_owner("prefixd"));
        assert!(!valid_owner("bad'owner"));
        assert!(valid_container("prefixd-postgres"));
        assert!(!valid_container("--privileged"));
        assert!(!valid_container("bad name"));
        assert!(!valid_container(""));
    }

    use testcontainers::{ImageExt, runners::AsyncRunner};
    use testcontainers_modules::postgres::Postgres;

    struct Fixture {
        _container: testcontainers::ContainerAsync<Postgres>,
        id: String,
        url: String,
    }

    async fn start_fixture() -> Fixture {
        let tag = std::env::var("PREFIXD_TEST_POSTGRES_TAG")
            .ok()
            .filter(|tag| !tag.is_empty())
            .unwrap_or_else(|| "16-alpine".into());
        let container = tokio::time::timeout(
            Duration::from_secs(120),
            Postgres::default()
                .with_user("prefixd")
                .with_password("prefixd")
                .with_db_name("prefixd")
                .with_tag(tag)
                .start(),
        )
        .await
        .expect("PostgreSQL container start timed out")
        .expect("start PostgreSQL");
        let host = container.get_host().await.expect("container host");
        let port = container
            .get_host_port_ipv4(5432)
            .await
            .expect("container port");
        let url = format!("postgres://prefixd:prefixd@{host}:{port}/prefixd");
        let id = container.id().to_string();
        let pool = sqlx::PgPool::connect(&url).await.expect("connect fixture");
        prefixd::db::migrate::run(&pool)
            .await
            .expect("migrate fixture");
        // The rehearsal must really apply a migration, but only to the copy.
        sqlx::raw_sql(
            "DROP TABLE controller_ready; DELETE FROM schema_migrations WHERE version = 46",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("CREATE TABLE rehearsal_fixture (id integer PRIMARY KEY, value text NOT NULL)")
            .execute(&pool)
            .await
            .expect("fixture table");
        sqlx::query("INSERT INTO rehearsal_fixture (id, value) VALUES (1, 'kept')")
            .execute(&pool)
            .await
            .expect("fixture row");
        pool.close().await;
        Fixture {
            _container: container,
            id,
            url,
        }
    }

    fn child_command(fixture: &Fixture, parent: &Path, pause: Option<&str>) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "rehearsal_child_entry",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, "run")
        .env(TEST_POSTGRES_ENV, &fixture.id)
        .env(TEST_PARENT_ENV, parent)
        .env(TEST_URL_ENV, &fixture.url)
        .env_remove("DATABASE_URL")
        .env_remove(TEST_RELEASE_ENV)
        .stdin(Stdio::null());
        if let Some(phase) = pause {
            cmd.env(TEST_PAUSE_ENV, phase);
        } else {
            cmd.env_remove(TEST_PAUSE_ENV);
        }
        cmd
    }

    async fn kill_at(fixture: &Fixture, parent: &Path, phase: &str) {
        let mut child = child_command(fixture, parent, Some(phase))
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn rehearsal child");
        use tokio::io::AsyncBufReadExt;
        let mut output = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
        timeout(Duration::from_secs(120), async {
            let marker = format!("phase {phase}");
            while let Some(line) = output.next_line().await.unwrap() {
                if line.ends_with(&marker) {
                    return;
                }
            }
            panic!("rehearsal exited before {phase}");
        })
        .await
        .expect("phase deadline");
        child.kill().await.expect("kill rehearsal child");
    }

    async fn run_child(fixture: &Fixture, parent: &Path) -> String {
        let output = tokio::time::timeout(
            Duration::from_secs(240),
            child_command(fixture, parent, None)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .expect("rehearsal child timed out")
        .expect("run rehearsal child");
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    fn dump_folders(parent: &Path) -> Vec<PathBuf> {
        let mut folders: Vec<PathBuf> = fs::read_dir(parent)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(FOLDER_PREFIX))
                    && path.join(DUMP_FILE).is_file()
            })
            .collect();
        folders.sort();
        folders
    }

    fn journals(parent: &Path) -> Vec<PathBuf> {
        fs::read_dir(parent)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| journal_run(name).is_some())
            })
            .collect()
    }

    async fn scratch_databases(fixture: &Fixture) -> Vec<String> {
        let out = psql(
            &fixture.id,
            "postgres",
            "SELECT datname FROM pg_database WHERE datname LIKE 'prefixd_rehearsal_%' ORDER BY datname",
        )
        .await
        .expect("list scratch databases");
        out.lines()
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect()
    }

    #[tokio::test]
    #[ignore = "invoked by the rehearsal kill test"]
    async fn rehearsal_child_entry() {
        if std::env::var(CHILD_ENV).ok().as_deref() != Some("run") {
            return;
        }
        let postgres = std::env::var(TEST_POSTGRES_ENV).expect("test postgres container");
        let parent = std::env::var(TEST_PARENT_ENV).expect("test backup parent");
        match run(&postgres, Path::new(&parent), "test-controller").await {
            Ok(timings) => println!("REHEARSAL_OK {} {}", timings.copy_ms, timings.migrate_ms),
            Err(error) => println!("REHEARSAL_ERR {error}"),
        }
    }

    #[tokio::test]
    #[ignore = "requires Docker and the PostgreSQL test image"]
    async fn rehearsal_cleans_every_killed_phase_and_refuses_extras() {
        let fixture = start_fixture().await;
        for (phase, expected_scratch) in [
            ("dump", 0usize),
            ("restore", 1),
            ("copy", 1),
            ("migrate", 2),
            ("cleanup", 2),
        ] {
            let parent = tempfile::tempdir().unwrap();
            kill_at(&fixture, parent.path(), phase).await;
            let left = scratch_databases(&fixture).await;
            if phase == "cleanup" {
                let copy = left.iter().find(|name| name.ends_with("_copy")).unwrap();
                let migrated = "SELECT to_regclass('controller_ready') IS NOT NULL";
                assert_eq!(psql(&fixture.id, copy, migrated).await.unwrap().trim(), "t");
                assert_eq!(
                    psql(&fixture.id, "prefixd", migrated).await.unwrap().trim(),
                    "f"
                );
            }
            assert_eq!(left.len(), expected_scratch, "phase {phase}: {left:?}");
            let stale_dumps = dump_folders(parent.path());
            assert_eq!(
                stale_dumps.len(),
                usize::from(phase != "dump"),
                "phase {phase} dump state"
            );
            assert_eq!(
                journals(parent.path()).len(),
                1,
                "phase {phase}: journal must be present after kill"
            );

            let output = run_child(&fixture, parent.path()).await;
            assert!(
                output.contains("REHEARSAL_OK"),
                "phase {phase} recovery failed: {output}"
            );
            assert!(
                output.contains("backup prefixd-rehearsal-"),
                "phase {phase} did not report backup path: {output}"
            );
            assert!(
                output.contains("rehearsed "),
                "phase {phase} did not report timings: {output}"
            );
            let backup_at = output.find("backup prefixd-rehearsal-").unwrap();
            let rehearsed_at = output.find("rehearsed ").unwrap();
            let ok_at = output.find("REHEARSAL_OK").unwrap();
            assert!(
                backup_at < rehearsed_at && rehearsed_at < ok_at,
                "phase {phase}: output order: {output}"
            );
            assert!(
                scratch_databases(&fixture).await.is_empty(),
                "phase {phase}: scratch database left behind"
            );
            assert!(
                journals(parent.path()).is_empty(),
                "phase {phase}: journal left behind"
            );
            let dumps_after = dump_folders(parent.path());
            assert_eq!(dumps_after.len(), 1, "phase {phase}: stale dump kept");
            assert!(
                stale_dumps.iter().all(|folder| !folder.exists()),
                "phase {phase}: stale dump was not removed"
            );
            for folder in dumps_after {
                let dump = folder.join(DUMP_FILE);
                let metadata = fs::metadata(&dump).expect("kept dump");
                assert!(metadata.is_file() && metadata.len() > 0);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    assert_eq!(
                        fs::metadata(&folder).unwrap().permissions().mode() & 0o777,
                        0o700
                    );
                    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
                }
            }
            assert_eq!(
                psql(
                    &fixture.id,
                    "prefixd",
                    "SELECT value FROM rehearsal_fixture WHERE id = 1"
                )
                .await
                .unwrap()
                .trim(),
                "kept",
                "phase {phase} touched the real database"
            );
        }

        // A stale journal is cleaned without touching an unrelated foreign
        // database; the preview then refuses that extra database before any
        // new dump starts.
        {
            let parent = tempfile::tempdir().unwrap();
            kill_at(&fixture, parent.path(), "migrate").await;
            assert_eq!(scratch_databases(&fixture).await.len(), 2);
            psql(&fixture.id, "postgres", "CREATE DATABASE prefixd_keep")
                .await
                .unwrap();
            psql(
                &fixture.id,
                "prefixd_keep",
                "CREATE TABLE keep_marker (value text NOT NULL)",
            )
            .await
            .unwrap();
            psql(
                &fixture.id,
                "prefixd_keep",
                "INSERT INTO keep_marker (value) VALUES ('keep')",
            )
            .await
            .unwrap();
            let output = run_child(&fixture, parent.path()).await;
            assert!(output.contains("REHEARSAL_ERR"), "{output}");
            assert!(
                scratch_databases(&fixture).await.is_empty(),
                "stale scratch database left after refusal"
            );
            assert!(
                journals(parent.path()).is_empty(),
                "stale journal left after refusal"
            );
            assert_eq!(
                dump_folders(parent.path()).len(),
                0,
                "unfinished stale dump must be removed"
            );
            assert_eq!(
                psql(&fixture.id, "prefixd_keep", "SELECT value FROM keep_marker")
                    .await
                    .unwrap()
                    .trim(),
                "keep"
            );
            psql(
                &fixture.id,
                "postgres",
                "DROP DATABASE prefixd_keep WITH (FORCE)",
            )
            .await
            .unwrap();
        }

        // Wrong cluster: cleanup refuses before touching the catalog and
        // migration refuses before any statement runs.
        let run_id = uuid::Uuid::new_v4().simple().to_string();
        let journal = Journal {
            run: run_id.clone(),
            cluster: "1".into(),
            owner: "prefixd".into(),
            restore: restore_name(&run_id),
            copy: copy_name(&run_id),
            folder: folder_name(&run_id),
            restore_attempted: true,
            copy_attempted: true,
        };
        let parent = tempfile::tempdir().unwrap();
        create_journal(parent.path(), &journal).unwrap();
        create_folder(&parent.path().join(&journal.folder)).unwrap();
        psql(
            &fixture.id,
            "postgres",
            &format!("CREATE DATABASE \"{}\"", journal.copy),
        )
        .await
        .unwrap();
        let cluster = server_identity(&fixture.id).await.unwrap().0;
        assert_eq!(
            cleanup_stale(&fixture.id, parent.path(), &cluster).await,
            Err(REHEARSAL_OTHER_SERVER)
        );
        assert!(scratch_databases(&fixture).await.contains(&journal.copy));
        assert!(parent.path().join(journal_name(&run_id)).is_file());
        assert_eq!(
            migrate_with(&fixture.url, &journal.copy, "1").await,
            Err(MIGRATE_BINDING)
        );
        psql(
            &fixture.id,
            "postgres",
            &format!("DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)", journal.copy),
        )
        .await
        .unwrap();
        let _ = fs::remove_file(parent.path().join(journal_name(&run_id)));
        let _ = fs::remove_dir(parent.path().join(&journal.folder));

        // A successful rehearsal keeps its dump; a second run leaves that dump
        // alone and keeps only its own fresh dump.
        {
            let parent = tempfile::tempdir().unwrap();
            let first = run_child(&fixture, parent.path()).await;
            assert!(first.contains("REHEARSAL_OK"), "{first}");
            assert!(first.contains("rehearsed "), "{first}");
            let first_dumps = dump_folders(parent.path());
            assert_eq!(first_dumps.len(), 1);
            assert!(journals(parent.path()).is_empty());
            let second = run_child(&fixture, parent.path()).await;
            assert!(second.contains("REHEARSAL_OK"), "{second}");
            let second_dumps = dump_folders(parent.path());
            assert_eq!(second_dumps.len(), 2);
            assert!(first_dumps.iter().all(|folder| folder.exists()));
            assert!(journals(parent.path()).is_empty());
            assert!(scratch_databases(&fixture).await.is_empty());
        }

        // An unmarked scratch database stops cleanup with its name and safe
        // manual guidance; the failed dump is removed and the journal stays
        // until the database is removed by hand.
        {
            let parent = tempfile::tempdir().unwrap();
            let cluster = server_identity(&fixture.id).await.unwrap().0;
            let run_id = uuid::Uuid::new_v4().simple().to_string();
            let journal = Journal {
                run: run_id.clone(),
                cluster,
                owner: "prefixd".into(),
                restore: restore_name(&run_id),
                copy: copy_name(&run_id),
                folder: folder_name(&run_id),
                restore_attempted: true,
                copy_attempted: false,
            };
            create_journal(parent.path(), &journal).unwrap();
            let folder = parent.path().join(&journal.folder);
            create_folder(&folder).unwrap();
            fs::write(folder.join(DUMP_FILE), b"dump").unwrap();
            psql(
                &fixture.id,
                "postgres",
                &format!("CREATE DATABASE \"{}\"", journal.restore),
            )
            .await
            .unwrap();
            let output = run_child(&fixture, parent.path()).await;
            assert!(output.contains("REHEARSAL_ERR"), "{output}");
            assert!(
                output.contains(&journal.restore),
                "unmarked database name missing: {output}"
            );
            assert!(
                output.contains("DROP DATABASE"),
                "safe manual guidance missing: {output}"
            );
            assert!(scratch_databases(&fixture).await.contains(&journal.restore));
            assert!(parent.path().join(journal_name(&run_id)).is_file());
            assert!(dump_folders(parent.path()).is_empty());
            psql(
                &fixture.id,
                "postgres",
                &format!("DROP DATABASE \"{}\" WITH (FORCE)", journal.restore),
            )
            .await
            .unwrap();
            let recovered = run_child(&fixture, parent.path()).await;
            assert!(recovered.contains("REHEARSAL_OK"), "{recovered}");
            assert!(journals(parent.path()).is_empty());
            assert!(dump_folders(parent.path()).len() == 1);
            assert!(scratch_databases(&fixture).await.is_empty());
        }

        // A wrong mark, a foreign owner, and a tampered journal owner are all
        // refused without dropping the database.
        {
            let cluster = server_identity(&fixture.id).await.unwrap().0;
            let run_id = uuid::Uuid::new_v4().simple().to_string();
            let mut journal = Journal {
                run: run_id.clone(),
                cluster: cluster.clone(),
                owner: "prefixd".into(),
                restore: restore_name(&run_id),
                copy: copy_name(&run_id),
                folder: folder_name(&run_id),
                restore_attempted: true,
                copy_attempted: false,
            };
            psql(
                &fixture.id,
                "postgres",
                &format!("CREATE DATABASE \"{}\"", journal.restore),
            )
            .await
            .unwrap();
            psql(
                &fixture.id,
                "postgres",
                &format!("COMMENT ON DATABASE \"{}\" IS 'tampered'", journal.restore),
            )
            .await
            .unwrap();
            assert_eq!(
                drop_scratch_databases(&fixture.id, &journal).await,
                Err(REHEARSAL_UNMARKED)
            );
            assert!(scratch_databases(&fixture).await.contains(&journal.restore));
            psql(
                &fixture.id,
                "postgres",
                &format!("DROP DATABASE \"{}\" WITH (FORCE)", journal.restore),
            )
            .await
            .unwrap();

            psql(
                &fixture.id,
                "postgres",
                "CREATE ROLE rehearsal_foreign LOGIN",
            )
            .await
            .unwrap();
            psql(
                &fixture.id,
                "postgres",
                &format!(
                    "CREATE DATABASE \"{}\" OWNER rehearsal_foreign",
                    journal.restore
                ),
            )
            .await
            .unwrap();
            assert_eq!(
                drop_scratch_databases(&fixture.id, &journal).await,
                Err(REHEARSAL_FOREIGN_DB)
            );
            assert!(scratch_databases(&fixture).await.contains(&journal.restore));
            psql(
                &fixture.id,
                "postgres",
                &format!("DROP DATABASE \"{}\" WITH (FORCE)", journal.restore),
            )
            .await
            .unwrap();
            psql(&fixture.id, "postgres", "DROP ROLE rehearsal_foreign")
                .await
                .unwrap();

            psql(
                &fixture.id,
                "postgres",
                &format!("CREATE DATABASE \"{}\"", journal.restore),
            )
            .await
            .unwrap();
            psql(
                &fixture.id,
                "postgres",
                &format!(
                    "COMMENT ON DATABASE \"{}\" IS '{}'",
                    journal.restore,
                    scratch_mark(&journal.run)
                ),
            )
            .await
            .unwrap();
            journal.owner = "someone_else".into();
            assert_eq!(
                drop_scratch_databases(&fixture.id, &journal).await,
                Err(REHEARSAL_JOURNAL)
            );
            assert!(scratch_databases(&fixture).await.contains(&journal.restore));
            psql(
                &fixture.id,
                "postgres",
                &format!("DROP DATABASE \"{}\" WITH (FORCE)", journal.restore),
            )
            .await
            .unwrap();
        }

        // A collision found after the journal exists is never dropped, even
        // when it carries the same run mark; only this run's folder and
        // journal are removed.
        {
            use tokio::io::AsyncBufReadExt;
            let parent = tempfile::tempdir().unwrap();
            let release = parent.path().join("release");
            let mut child = child_command(&fixture, parent.path(), Some("dump"))
                .env(TEST_RELEASE_ENV, &release)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .expect("spawn collision child");
            let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
            timeout(Duration::from_secs(120), async {
                while let Some(line) = lines.next_line().await.unwrap() {
                    if line.ends_with("phase dump") {
                        return;
                    }
                }
                panic!("rehearsal exited before dump pause");
            })
            .await
            .expect("dump pause deadline");
            child.stdout = Some(lines.into_inner().into_inner());
            let journal_path = journals(parent.path())
                .into_iter()
                .next()
                .expect("journal before dump");
            let journal = parse_journal(&journal_path).unwrap();
            assert!(!journal.restore_attempted && !journal.copy_attempted);
            psql(
                &fixture.id,
                "postgres",
                &format!("CREATE DATABASE \"{}\"", journal.restore),
            )
            .await
            .unwrap();
            psql(
                &fixture.id,
                "postgres",
                &format!(
                    "COMMENT ON DATABASE \"{}\" IS '{}'",
                    journal.restore,
                    scratch_mark(&journal.run)
                ),
            )
            .await
            .unwrap();
            fs::write(&release, b"go").unwrap();
            let output = timeout(Duration::from_secs(120), child.wait_with_output())
                .await
                .expect("collision child timed out")
                .expect("collision child output");
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(text.contains("REHEARSAL_ERR"), "{text}");
            assert!(text.contains(REHEARSAL_COLLISION), "{text}");
            assert!(
                scratch_databases(&fixture).await.contains(&journal.restore),
                "colliding marked database was dropped"
            );
            assert!(journals(parent.path()).is_empty());
            assert!(dump_folders(parent.path()).is_empty());
            psql(
                &fixture.id,
                "postgres",
                &format!("DROP DATABASE \"{}\" WITH (FORCE)", journal.restore),
            )
            .await
            .unwrap();
        }

        // Extra owner and extra rights are refused before any dump or journal.
        psql(&fixture.id, "postgres", "CREATE ROLE rehearsal_owner LOGIN")
            .await
            .unwrap();
        psql(
            &fixture.id,
            "postgres",
            "ALTER DATABASE prefixd OWNER TO rehearsal_owner",
        )
        .await
        .unwrap();
        let parent = tempfile::tempdir().unwrap();
        assert_eq!(
            run(&fixture.id, parent.path(), "test-controller").await,
            Err(REHEARSAL_DATABASE)
        );
        assert!(dump_folders(parent.path()).is_empty());
        assert!(journals(parent.path()).is_empty());
        psql(
            &fixture.id,
            "postgres",
            "ALTER DATABASE prefixd OWNER TO prefixd",
        )
        .await
        .unwrap();
        psql(&fixture.id, "postgres", "DROP ROLE rehearsal_owner")
            .await
            .unwrap();

        psql(
            &fixture.id,
            "postgres",
            "REVOKE ALL ON DATABASE prefixd FROM PUBLIC",
        )
        .await
        .unwrap();
        let parent = tempfile::tempdir().unwrap();
        assert_eq!(
            run(&fixture.id, parent.path(), "test-controller").await,
            Err(REHEARSAL_DATABASE)
        );
        assert!(dump_folders(parent.path()).is_empty());
        assert!(journals(parent.path()).is_empty());
    }
}
