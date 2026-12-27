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
    let directory = std::env::temp_dir().join(format!("prefixd-journal-{}", uuid::Uuid::new_v4()));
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
fn journal_rejects_missing_attempt_fields_and_has_rehearsal_creates_nothing() {
    let run = "0123456789abcdef0123456789abcdef";
    let parent = tempfile::tempdir().unwrap();
    let missing = parent.path().join("missing");
    assert_eq!(has_rehearsal(&missing), Ok(false));
    assert!(!missing.exists());
    assert_eq!(has_rehearsal(parent.path()), Ok(false));
    let journal = Journal {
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
    assert_eq!(has_rehearsal(parent.path()), Ok(true));
    let path = parent.path().join(journal_name(run));
    let mut value = serde_json::to_value(&journal).unwrap();
    let object = value.as_object_mut().unwrap();
    object.remove("restore_attempted");
    object.remove("copy_attempted");
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(parse_journal(&path).is_none());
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
    sqlx::raw_sql("DROP TABLE controller_ready; DELETE FROM schema_migrations WHERE version = 46")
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
    let controller = std::env::var("PREFIXD_REHEARSAL_TEST_CONTROLLER")
        .unwrap_or_else(|_| "test-controller".to_owned());
    match execute(&postgres, Path::new(&parent), &controller).await {
        Ok(done) => {
            assert!(Path::new(&parent).join(&done.backup).is_file());
            println!(
                "REHEARSAL_OK {} {} {}",
                done.backup, done.copy_ms, done.migrate_ms
            );
        }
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
        execute(&fixture.id, parent.path(), "test-controller").await,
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
        execute(&fixture.id, parent.path(), "test-controller").await,
        Err(REHEARSAL_DATABASE)
    );
    assert!(dump_folders(parent.path()).is_empty());
    assert!(journals(parent.path()).is_empty());
}
