#!/usr/bin/env python3
"""Use prefixdctl, its image and the cargo test --no-run --bin prefixdctl executable from the same tree.

Exercises host rehearse and docker exec migrate on PostgreSQL 16 and 18.
No speaker is needed. The controller container shares only the test server's
network namespace; the connection string is never a command-line argument.
"""

import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import upgrade_lab as helper
from upgrade_lab import docker, require


def live_state(pg):
    return pg.psql("""
        SELECT version, name FROM schema_migrations ORDER BY version;
        SELECT to_regclass('public.controller_ready');
        SELECT md5(row_to_json(m)::text) FROM mitigations m ORDER BY mitigation_id;
        SELECT datname FROM pg_database ORDER BY datname;
    """)


def run_major(ctx, pg, image):
    controller = f"prefixd-rehearsal-{uuid.uuid4().hex}"
    ctx.register_container(controller)
    env = ctx.root / "controller.env"
    env.write_text(f"DATABASE_URL=postgres://prefixd:{pg.password}@127.0.0.1/prefixd\n")
    env.chmod(0o600)
    docker(
        "run",
        "-d",
        "--name",
        controller,
        "--network",
        f"container:{pg.name}",
        "--pull=never",
        "--env-file",
        str(env),
        "--entrypoint",
        "sleep",
        image,
        "infinity",
    )
    env.unlink()
    # The migration log survives scratch cleanup and records the actual database.
    docker(
        "exec",
        pg.name,
        "sh",
        "-c",
        """cat >> /pgdata/postgresql.conf <<'END'
log_statement = 'ddl'
log_line_prefix = '%u@%d '
END""",
    )
    pg.psql("SELECT pg_reload_conf();")
    helper.wait_for("DDL logging", lambda: pg.psql("SHOW log_statement;") == "ddl", timeout=10)
    marker = uuid.uuid4().hex
    pg.psql(f"""DROP TABLE controller_ready;
        DELETE FROM schema_migrations WHERE version = 46;
        UPDATE mitigations SET reason = '{marker}' WHERE scope_hash = 'unleased-marker';""")

    def checked(*command, status=0, env=None):
        result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=180)
        require(pg.password not in result.stdout + result.stderr, "password leaked in CLI output")
        require(result.returncode == status, f"exit {result.returncode}: {result.stderr}")
        return result

    def logs():
        log = docker("logs", pg.name).stderr
        require(pg.password not in log, "password leaked in PostgreSQL log")
        return log

    def rehearse(label, status):
        parent = ctx.root / label
        parent.mkdir(mode=0o700)
        before = live_state(pg)
        offset = len(logs())
        env = dict(
            os.environ,
            PREFIXD_REHEARSAL_TEST_CHILD="run",
            PREFIXD_REHEARSAL_TEST_POSTGRES=pg.name,
            PREFIXD_REHEARSAL_TEST_PARENT=str(parent),
            PREFIXD_REHEARSAL_TEST_CONTROLLER=controller,
        )
        env.pop("PREFIXD_REHEARSAL_TEST_URL", None)
        result = checked(sys.argv[3], "rehearsal_child_entry", "--ignored", "--nocapture", env=env)
        require(
            live_state(pg) == before,
            "rehearsal changed the live database or left scratch databases",
        )
        # Attach multiline statements to their own log entry, not the next database's.
        entries = re.split(r"(?m)^(?=prefixd@)", logs()[offset:])
        ddl = [line for line in entries if "CREATE TABLE IF NOT EXISTS controller_ready" in line]
        if status:
            require(
                "REHEARSAL_ERR" in result.stdout and "migrat" in result.stdout.lower(),
                "expected migration failure",
            )
            require(not list(parent.iterdir()), "failed rehearsal kept a dump or journal")
            require(
                any(
                    re.match(r"prefixd@prefixd_rehearsal_[0-9a-f]{32}_copy ", line)
                    and "mitigations_upstreams_check" in line
                    for line in entries
                ),
                "migration 45 not attempted on copy",
            )
            return
        match = re.search(
            r"REHEARSAL_OK (prefixd-rehearsal-([0-9a-f]{32}))/prefixd.dump \d+ \d+\n",
            result.stdout,
        )
        require(match, f"unexpected rehearsal output: {result.stdout!r}")
        folder = parent / match[1]
        dump = folder / "prefixd.dump"
        require(
            list(parent.iterdir()) == [folder] and list(folder.iterdir()) == [dump],
            "unexpected backup files",
        )
        require(
            stat.S_IMODE(folder.lstat().st_mode) == 0o700
            and stat.S_IMODE(dump.lstat().st_mode) == 0o600,
            "public dump",
        )
        data = dump.read_bytes()
        restore = subprocess.run(
            ["docker", "exec", "-i", pg.name, "pg_restore", "-f", "-"],
            input=data,
            capture_output=True,
            timeout=60,
            check=True,
        )
        require(
            pg.password.encode() not in data + restore.stdout + restore.stderr, "password in dump"
        )
        require(marker.encode() in restore.stdout, "missing seeded mitigation in dump")
        require(
            len(ddl) == 1 and ddl[0].startswith(f"prefixd@prefixd_rehearsal_{match[2]}_copy "),
            "migration 46 did not run exclusively on the rehearsal copy",
        )

    rehearse("backup", 0)
    # Exercise the command directly too: inspect its output and migrated schema
    # before the host removes the database.
    cluster = pg.psql("SELECT system_identifier FROM pg_control_system();")
    run = uuid.uuid4().hex
    copy = f"prefixd_rehearsal_{run}_copy"
    pg.psql(
        f"CREATE DATABASE {copy} TEMPLATE prefixd; COMMENT ON DATABASE {copy} IS 'prefixd_rehearsal:{run}';",
        db="postgres",
    )
    try:
        cmd = [
            "docker",
            "exec",
            "-e",
            f"PREFIXD_REHEARSAL_CLUSTER_ID={cluster}",
            controller,
            "prefixdctl",
            "upgrade-helper",
            "migrate",
        ]
        checked(*cmd, "prefixd", status=1)
        require(not checked(*cmd, copy).stdout, "migrate printed unexpected output")
        require(
            pg.psql("SELECT to_regclass('controller_ready');", db=copy) == "controller_ready",
            "missing migrated table",
        )
        require(
            pg.psql("SELECT to_regclass('controller_ready');") == "", "migrated the live database"
        )
    finally:
        pg.psql(f"DROP DATABASE {copy};", db="postgres")

    # Violate migration 45's new constraint on a local discard rule.
    pg.psql("""ALTER TABLE mitigations DROP CONSTRAINT mitigations_upstreams_check;
        UPDATE mitigations SET upstreams = '{}'::jsonb WHERE scope_hash='unleased-marker';
        DELETE FROM schema_migrations WHERE version=45;""")
    rehearse("failed", 1)


def main():
    if len(sys.argv) != 4:
        sys.exit(
            "usage: test-upgrade-rehearsal.py /absolute/prefixdctl IMAGE_TAG /absolute/prefixdctl-test-binary"
        )
    for major in ("16", "18"):
        start = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="prefixd-rehearsal-") as folder:
            ctx = helper.Context(Path(sys.argv[1]).resolve(), Path(folder))
            ctx.rust = SimpleNamespace(endpoint="192.0.2.1:50051")
            try:
                pg = helper.Postgres(ctx, major, helper.pick_image(helper.PG_IMAGES[major]), None)
                run_major(ctx, pg, sys.argv[2])
            finally:
                ctx.cleanup()
        print(f"PASS PostgreSQL {major} ({time.monotonic() - start:.1f}s)", flush=True)


if __name__ == "__main__":
    main()
