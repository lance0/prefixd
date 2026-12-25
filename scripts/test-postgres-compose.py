#!/usr/bin/env python3
"""Exercise the upgrade guide against private Compose projects. Requires tag v0.30.0.

Runs two tests at a time and prints each one's output when it ends. Test names as
arguments run just those, one after the other.
"""

import http.client
import json
import os
import re
import runpy
import shlex
import shutil
import subprocess
import sys
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
checkout = runpy.run_path(str(ROOT / "scripts/test-compose.py"))["disposable_checkout"]
GUIDE = (ROOT / "docs/how-to/upgrading.md").read_text().split("## PostgreSQL 16 to 18\n")[1]
BEFORE, RESTORE, RETRY, START, RETIRE, BACK = re.findall(
    r"```bash\n(.*?)```", GUIDE.split("\n## ")[0], re.S
)


def guide(root, env, profile, *steps):
    # Reproduce the two manual .env edits between the guide's Bash blocks.
    script = "\n".join(steps).replace(
        "controller=prefixd-rustbgpd", f"controller=prefixd-{profile}"
    )
    subprocess.run(
        ["bash", "-ec", script], cwd=root, env={**env, "HOME": str(root)}, timeout=300, check=True
    )


SELECT = "echo PREFIXD_POSTGRES_MAJOR=18 >> .env"


class PostgresCompose(unittest.TestCase):
    def project(self, profile="rustbgpd", *, bootstrap=False):
        self.root, self.env = checkout(self)
        for key in (
            "PREFIXD_POSTGRES_MAJOR",
            "POSTGRES_PASSWORD",
            "PREFIXD_IMAGE",
            "PREFIXD_DASHBOARD_IMAGE",
        ):
            self.env.pop(key, None)
        self.override = self.root / "docker-compose.override.yml"
        if cpus := self.env.get("PREFIXD_TEST_CPUSET"):
            text = re.sub(
                r"^  ([\w-]+):$",
                rf'  \1:\n    cpuset: "{cpus}"',
                self.override.read_text(),
                flags=re.M,
            )
            self.override.write_text(text)
        self.dotenv = self.root / ".env"
        if bootstrap:
            subprocess.run(
                ["scripts/compose-bootstrap.sh", "env", profile],
                cwd=self.root,
                env=self.env,
                check=True,
                timeout=60,
            )
        else:
            self.dotenv.write_text(
                f"POSTGRES_PASSWORD={uuid.uuid4().hex}\nCOMPOSE_PROFILES={profile}\n"
            )
        self.addCleanup(self.cleanup_project, self.root, self.env)

    def use_tested_images(self):
        # The Compose defaults of a release commit name images that are not published yet.
        if image := os.environ.get("PREFIXD_IMAGE"):
            self.env["PREFIXD_IMAGE"] = image
            self.env["PREFIXD_DASHBOARD_IMAGE"] = "ghcr.io/lance0/prefixd-dashboard:0.30.0"

    def cleanup_project(self, root, env):
        project = env["COMPOSE_PROJECT_NAME"]

        def docker(*args):
            return subprocess.run(
                ["docker", *args],
                env=env,
                text=True,
                capture_output=True,
                timeout=60,
                check=True,
            ).stdout.split()

        containers = docker("ps", "-aq", "--filter", f"label=com.docker.compose.project={project}")
        if containers:
            docker("rm", "-fv", *containers)
        volumes = docker(
            "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"
        )
        if volumes:
            docker("volume", "rm", *volumes)
        networks = docker(
            "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"
        )
        if networks:
            docker("network", "rm", *networks)

    def compose(self, *args, root=None, env=None, check=True):
        result = subprocess.run(
            ["docker", "compose", *args],
            cwd=root or self.root,
            env=env or self.env,
            text=True,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=180,
            check=False,
        )
        if check and result.returncode:
            self.fail(f"docker compose {args}: {result.stderr}")
        return result

    def sql(self, query, database=None):
        args = [
            "exec",
            "-T",
            "postgres",
            "psql",
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "prefixd",
        ]
        if database:
            args += ["-d", database]
        return self.compose(*args, "-c", query).stdout.strip()

    def healthy(self, service):
        deadline = time.monotonic() + 90
        while self.compose("ps", "--format", "{{.Health}}", service).stdout.strip() != "healthy":
            if time.monotonic() >= deadline:
                self.fail(f"{service} did not become healthy")
            time.sleep(0.5)

    def identity(self, major):
        self.assertEqual(self.sql("show server_version_num")[:2], str(major))
        return self.sql("select system_identifier, value from pg_control_system(), proof")

    def seed(self, major):
        marker = uuid.uuid4().hex
        self.sql(f"create table proof(value text); insert into proof values ('{marker}')")
        identity = self.identity(major)
        self.assertTrue(identity.endswith(marker))
        return identity

    def refused(self, reason):
        refused = self.compose("run", "--rm", "--no-deps", "-T", "postgres", check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(reason, refused.stderr)
        self.assertIn("PostgreSQL 16 to 18", refused.stderr)

    def run_before(self, **extra_env):
        return subprocess.run(
            ["bash", "-ec", BEFORE],
            cwd=self.root,
            env={**self.env, "HOME": str(self.root), **extra_env},
            text=True,
            capture_output=True,
            timeout=300,
            check=False,
        )

    def postgres_override(self, settings):
        self.override.write_text(
            self.override.read_text().replace("  postgres:\n", f"  postgres:\n    {settings}\n")
        )

    def host_root_command(self, script, mount):
        args = ["docker", "run", "--rm", "--user", "0", "--entrypoint", "sh"]
        if cpus := os.environ.get("PREFIXD_TEST_CPUSET"):
            args += ["--cpuset-cpus", cpus]
        args += [
            "-v",
            f"{mount}:/host-target",
            "postgres:16.16-alpine",
            "-ec",
            script,
        ]
        subprocess.run(args, text=True, capture_output=True, timeout=60, check=True)

    def test_custom_command_and_init(self):
        for major in (16, 18):
            with self.subTest(major=major):
                self.project()
                with self.dotenv.open("a") as file:
                    file.write(f"PREFIXD_POSTGRES_MAJOR={major}\n")
                init = self.root / "init.sql"
                init.write_text("CREATE TABLE proof AS SELECT 'initialized' AS value;")
                init.chmod(0o644)
                self.postgres_override(
                    'command: ["postgres", "-c", "max_connections=321"]\n'
                    '    environment: {POSTGRES_INITDB_ARGS: "--encoding=UTF8 --locale=C"}\n'
                    "    shm_size: 128m\n"
                    '    volumes: ["./init.sql:/docker-entrypoint-initdb.d/proof.sql:ro"]'
                )
                self.compose("up", "-d", "--wait", "postgres")
                self.assertEqual(self.sql("show max_connections"), "321")
                self.assertEqual(
                    self.sql("select datcollate from pg_database where datname=current_database()"),
                    "C",
                )
                self.assertEqual(self.sql("select value from proof"), "initialized")
                self.assertIn(
                    "131072", self.compose("exec", "-T", "postgres", "df", "-k", "/dev/shm").stdout
                )
                self.override.write_text(
                    self.override.read_text().replace(
                        '"postgres", "-c", "max_connections=321"', '"-c", "max_connections=234"'
                    )
                )
                self.compose("up", "-d", "--wait", "postgres")
                self.assertEqual(self.sql("show max_connections"), "234")

    def legacy_compose(self):
        # 0.30.0 has no gobgp-net: GoBGP itself published the BGP port there.
        self.current_override = self.override.read_text()
        self.override.write_text(
            re.sub(
                r"  gobgp-net:\n(?:    .*\n)+  gobgp:\n",
                "  gobgp:\n    ports: !reset []\n",
                self.current_override,
            )
        )
        base = self.root / "docker-compose.yml"
        base.write_bytes(
            subprocess.check_output(
                ["git", "show", "v0.30.0:docker-compose.yml"], cwd=ROOT, timeout=10
            )
        )
        return base

    def current_compose(self, base):
        shutil.copy(ROOT / base.name, base)
        self.override.write_text(self.current_override)

    def test_legacy_bind(self):
        for subdir in ("", "/cluster"):
            with self.subTest(subdir=subdir):
                self.project()
                storage = self.root / "storage"
                storage.mkdir()
                path = "/var/lib/postgresql/data"
                self.postgres_override(
                    f'user: "{os.getuid()}:{os.getgid()}"\n'
                    f'    environment: {{PGDATA: "{path}{subdir}"}}\n'
                    f'    volumes: ["./storage:{path}"]'
                )
                base = self.legacy_compose()
                self.compose("up", "-d", "--wait", "postgres")
                old = self.seed(16)
                self.current_compose(base)
                before = self.dotenv.read_bytes()
                subprocess.run(
                    ["scripts/compose-bootstrap.sh", "env", "rustbgpd"],
                    cwd=self.root,
                    env=self.env,
                    check=True,
                    timeout=60,
                )
                self.assertEqual(self.dotenv.read_bytes(), before)
                self.use_tested_images()
                self.compose("up", "-d")
                self.healthy("postgres")
                self.assertEqual(self.identity(16), old)
                self.compose("down")
                storage.rename(self.root / "previous")
                storage.mkdir()
                self.refused("PGDATA" if subdir else "named PostgreSQL volume")

    def test_custom_18_markers(self):
        self.project(bootstrap=True)
        storage = self.root / "storage"
        storage.mkdir()
        self.postgres_override(
            f'user: "{os.getuid()}:{os.getgid()}"\n'
            '    volumes: ["./storage:/var/lib/postgresql", "./storage:/pg18:ro"]'
        )
        self.compose("up", "-d", "--wait", "postgres")
        old = self.seed(18)
        self.compose("down")
        self.override.write_text(self.override.read_text().replace(', "./storage:/pg18:ro"', ""))
        (storage / ".restoring").touch()
        self.refused("restore incomplete")
        (storage / ".restoring").rename(storage / ".restored")
        self.compose("up", "-d", "--wait", "postgres")
        self.assertEqual(self.identity(18), old)

    def test_missing_guard_keeps_running_database(self):
        self.project()
        base = self.legacy_compose()
        self.compose("up", "-d", "--wait", "postgres")
        old = self.seed(16)
        container = self.compose("ps", "-q", "postgres").stdout.strip()

        def started():
            return subprocess.check_output(
                ["docker", "inspect", "-f", "{{.State.Running}} {{.State.StartedAt}}", container],
                timeout=15,
            )

        original = started()
        self.current_compose(base)
        guard = self.root / "scripts/postgres-guard.sh"
        guard.unlink()
        result = self.compose("up", "-d", "postgres", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(guard.name, result.stderr)
        self.assertFalse(guard.exists())
        self.assertEqual(started(), original)
        self.assertEqual(self.identity(16), old)

    def test_legacy_plain_up(self):
        for profile in ("rustbgpd", "gobgp"):
            with self.subTest(profile=profile):
                self.project(profile)
                base = self.legacy_compose()
                self.compose("up", "-d", "--wait", "--no-build")
                old = self.seed(16)
                previous = self.compose("ps", "-q", "postgres").stdout
                self.current_compose(base)
                self.use_tested_images()
                self.compose("up", "-d")
                self.healthy(f"prefixd-{profile}")
                self.assertNotEqual(self.compose("ps", "-q", "postgres").stdout, previous)
                self.assertEqual(self.identity(16), old)
                self.compose("down", "-t", "2")

    def test_fresh_restart_and_lost_selector(self):
        self.project(bootstrap=True)
        self.compose("up", "-d", "--wait", "postgres")
        old = self.seed(18)
        self.compose("down")
        self.compose("up", "-d", "--wait", "postgres")
        self.assertEqual(self.identity(18), old)
        self.compose("down")
        self.dotenv.write_text(self.dotenv.read_text().replace("PREFIXD_POSTGRES_MAJOR=18", ""))
        self.refused("Restore PREFIXD_POSTGRES_MAJOR=18")

    def test_leased_controller_move(self):
        self.controller_move(leased=True)

    def test_unleased_controller_move(self):
        self.controller_move(leased=False)

    def controller_move(self, *, leased):
        self.project()
        controller = "prefixd-rustbgpd"
        self.use_tested_images()
        # Keep the lease alive through the drill without changing shipped defaults.
        config = self.root / "test.yaml"
        settings = (
            (ROOT / "configs/prefixd.yaml")
            .read_text()
            .replace("log_format: pretty", "log_format: json")
        )
        if not leased:
            settings = settings.replace("leased_flowspec: true", "leased_flowspec: false")
        config.write_text(settings + "\nblackhole:\n  lease_seconds: 900\n")
        config.chmod(0o644)
        self.override.write_text(
            self.override.read_text().replace(
                "  prefixd-rustbgpd:\n",
                '  prefixd-rustbgpd:\n    ports: ["127.0.0.1::8080"]\n'
                '    volumes: ["./test.yaml:/etc/prefixd/prefixd.yaml:ro"]\n',
            )
        )
        self.compose("up", "-d", "--wait", "--no-build", controller)
        self.assertEqual(self.sql("show server_version_num")[:2], "16")
        port = self.compose("port", controller, "8080").stdout.strip()
        token = self.compose(
            "exec",
            "-T",
            controller,
            "prefixdctl",
            "tokens",
            "create",
            "--name",
            "migration",
            "--scope",
            "operator",
        ).stdout.strip()

        def api(path, body=None, *, expected=(200,)):
            conn = http.client.HTTPConnection(port, timeout=30)
            try:
                conn.request(
                    "POST" if body else "GET",
                    "/metrics" if path == "metrics" else "/v1/" + path,
                    json.dumps(body) if body else None,
                    {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                )
                response = conn.getresponse()
                self.assertIn(response.status, expected, path)
                if path == "metrics":
                    return response.read().decode().splitlines()
                return json.loads(response.read()) if response.status < 400 else None
            finally:
                conn.close()

        def mutations():
            logs = self.compose("logs", "--no-log-prefix", "rustbgpd").stdout
            return re.findall(r'"method":\s*"((?:Add(?:Leased)?|Delete)FlowSpec)"', logs)

        def create(victim):
            return api(
                "mitigations",
                {
                    "victim_ip": victim,
                    "protocol": "udp",
                    "dst_ports": [53],
                    "ttl_seconds": 1800,
                    "reason": "migration drill",
                    "action": "discard",
                },
                expected=(201,),
            )["mitigation_id"]

        active = create("203.0.113.10")
        other = create("203.0.113.20")
        baseline = mutations()
        self.assertEqual(baseline, ["AddLeasedFlowSpec" if leased else "AddFlowSpec"] * 2)
        audit = f"select audit_id from audit_log where target_id='{active}' order by audit_id"
        original = self.sql(audit)
        self.assertTrue(original)
        pending = f"select row_to_json(w) from withdrawal_requests w where mitigation_id='{other}' and completed_at is null"
        self.compose("pause", "rustbgpd")
        try:
            # The released controller reports a failed delete; newer ones return pending.
            api(
                f"mitigations/{other}/withdraw",
                {"reason": "migration drill"},
                expected=(202, 500, 503, 504),
            )
            saved = self.sql(pending)
            self.assertTrue(saved)
            started = time.monotonic()
            guide(self.root, self.env, "rustbgpd", BEFORE, SELECT, RESTORE)
            self.assertEqual(self.sql("show server_version_num")[:2], "18")
            self.assertEqual(self.sql(pending), saved)
            self.assertEqual(self.sql(audit), original)
            self.refused_legacy_after_move()
        finally:
            self.compose("unpause", "rustbgpd")
        self.healthy("rustbgpd")
        # A paused RPC may already have reached the speaker on unpause.
        before_start = mutations()
        self.assertEqual([m for m in before_start if m.startswith("Add")], baseline)
        guide(self.root, self.env, "rustbgpd", "controller=prefixd-rustbgpd", START)
        self.healthy(controller)
        print(
            f"Controller stop through healthy (leased={leased}): {time.monotonic() - started:.1f}s",
            flush=True,
        )
        port = self.compose("port", controller, "8080").stdout.strip()
        deadline = time.monotonic() + 120
        while True:
            metrics = api("metrics")
            if any(
                re.fullmatch(
                    r'prefixd_reconciliation_runs_total\{status="success"\} [1-9]\d*', line
                )
                for line in metrics
            ) and not self.sql(pending):
                break
            if time.monotonic() >= deadline:
                self.fail("pending withdrawal did not reconcile")
            time.sleep(0.5)
        for status in ("success", "error"):
            self.assertIn(f'prefixd_reconciliation_repairs_total{{status="{status}"}} 0', metrics)
        self.assertIn(f'prefixd_lease_readds_total{{status="success"}} {int(leased)}', metrics)
        self.assertIn('prefixd_lease_readds_total{status="error"} 0', metrics)
        operation = json.loads(saved)["operation_id"]
        self.assertEqual(
            self.sql(
                f"select operation_id from withdrawal_requests where mitigation_id='{other}' and completed_at is not null"
            ),
            operation,
        )
        self.assertEqual(api(f"mitigations/{active}")["status"], "active")
        self.assertEqual(api(f"mitigations/{other}")["status"], "withdrawn")
        routes = api("speaker/routes")["routes"]
        self.assertEqual([r["nlri"]["dst_prefix"] for r in routes], ["203.0.113.10/32"])
        # Account for every speaker mutation, then attribute the sole allowed
        # re-add to the survivor. The pending ID must only be withdrawn.
        events = mutations()
        self.assertEqual(events[: len(before_start)], before_start)
        expected = ["DeleteFlowSpec"]
        if leased:
            expected.append("AddLeasedFlowSpec")
        self.assertCountEqual(events[len(before_start) :], expected)
        logs = self.compose("logs", "--no-log-prefix", controller).stdout
        readds = [
            json.loads(line)["fields"]["mitigation_id"]
            for line in logs.splitlines()
            if "re-adding leased FlowSpec rule" in line
        ]
        self.assertNotIn(other, readds)
        self.assertEqual(readds, [active] if leased else [])

    def refused_legacy_after_move(self):
        # A lost selector must not reactivate the now stale, nonempty 16 cluster.
        selected = self.dotenv.read_text()
        self.dotenv.write_text(selected.replace("PREFIXD_POSTGRES_MAJOR=18", ""))
        try:
            self.refused("Restore PREFIXD_POSTGRES_MAJOR=18")
        finally:
            self.dotenv.write_text(selected)

    def test_move_then_go_back(self):
        self.project()
        self.use_tested_images()
        self.compose("up", "-d", "--wait", "--no-build", "prefixd-rustbgpd")
        old = self.seed(16)
        guide(
            self.root,
            self.env,
            "rustbgpd",
            BEFORE,
            SELECT,
            RESTORE,
            RETIRE,
            "sed -i 's/PREFIXD_POSTGRES_MAJOR=18/PREFIXD_POSTGRES_MAJOR=16/' .env",
            BACK,
        )
        self.assertEqual(self.identity(16), old)
        self.compose("down")
        self.dotenv.write_text(self.dotenv.read_text().replace("MAJOR=16", "MAJOR=18"))
        self.refused("restore incomplete")

    def test_interrupted_restore(self):
        self.project()
        self.use_tested_images()
        self.compose("up", "-d", "--wait", "--no-build", "prefixd-rustbgpd")
        old = self.seed(16)
        guide(self.root, self.env, "rustbgpd", BEFORE, SELECT)
        self.refused("restore incomplete")
        # No archive on stdin: initdb succeeds, pg_restore must fail, normal up must not adopt it.
        failed = self.compose(
            "run", "--rm", "--no-deps", "-T", "-e", "PREFIXD_PG_RESTORE=1", "postgres", check=False
        )
        self.assertIn("pg_restore: error", failed.stderr)
        self.assertNotEqual(failed.returncode, 0)
        self.refused("restore incomplete")
        self.dotenv.write_text(self.dotenv.read_text().replace("MAJOR=18", "MAJOR=16"))
        self.compose("up", "-d", "--wait", "postgres")
        self.assertEqual(self.identity(16), old)
        self.compose("stop", "postgres")
        self.dotenv.write_text(self.dotenv.read_text().replace("MAJOR=16", "MAJOR=18"))
        rows = BEFORE[BEFORE.index("rows()") : BEFORE.index("backup=")]
        guide(
            self.root,
            self.env,
            "rustbgpd",
            rows,
            'backup=$(echo "$HOME"/prefixd-pg16.*)',
            RETRY,
            RESTORE,
        )
        self.assertEqual(self.sql("select value from proof"), old.split("|")[1])
        self.compose(
            "exec",
            "-T",
            "postgres",
            "sh",
            "-ec",
            "test -s /var/lib/postgresql/failed.*/18/docker/PG_VERSION",
        )

    def test_move_refuses_extra_cluster_state_before_dump(self):
        self.project()
        self.compose("up", "-d", "--wait", "postgres")
        self.sql("create table schema_migrations(version int primary key)")
        self.sql("insert into schema_migrations values (39)")
        self.sql("create table proof(value text)")
        self.sql("insert into proof values ('orig')")
        self.sql("create role app_reader login")
        self.sql("grant select on proof to app_reader")
        self.sql("alter role app_reader set statement_timeout = '30s'")
        self.sql("alter database prefixd set work_mem = '5555kB'")
        self.sql("alter system set maintenance_work_mem = '7777kB'")
        self.sql("create database extra")
        self.sql("create database custom_template is_template true")
        self.sql("create schema hidden")
        self.sql("create extension pgcrypto")
        self.sql("create type public.status as enum ('ready')", database="postgres")
        result = self.run_before()
        self.assertNotEqual(result.returncode, 0)
        text = result.stderr
        self.assertIn("This PostgreSQL cluster has more than the prefixd database:", text)
        for line in (
            "database extra",
            "database custom_template",
            "role app_reader",
            "ALTER SYSTEM maintenance_work_mem = '7777kB'",
            "setting role app_reader = statement_timeout=30s",
            "setting database prefixd = work_mem=5555kB",
            "extension pgcrypto",
            "schema hidden",
            "database postgres: CREATE TYPE public.status",
        ):
            self.assertIn(line, text)
        self.assertEqual(list(self.root.glob("prefixd-pg16.*/final.dump")), [])
        self.assertEqual(self.sql("select value from proof"), "orig")

    def test_move_refuses_postgres_database_table_before_dump(self):
        self.project()
        self.compose("up", "-d", "--wait", "postgres")
        self.sql("create table schema_migrations(version int primary key)")
        self.sql("insert into schema_migrations values (39)")
        self.sql("create table proof(value text)")
        self.sql("insert into proof values ('orig')")
        self.sql("create table notes(value text)", database="postgres")
        result = self.run_before()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("database postgres: CREATE TABLE public.notes", result.stderr)
        self.assertEqual(list(self.root.glob("prefixd-pg16.*/final.dump")), [])
        self.assertEqual(self.sql("select value from proof"), "orig")

    def test_extras_empty_on_fresh_clusters(self):
        extras = BEFORE[BEFORE.index("extras()") : BEFORE.index("backup=")]
        for major in (16, 18):
            with self.subTest(major=major):
                self.project()
                with self.dotenv.open("a") as file:
                    file.write(f"PREFIXD_POSTGRES_MAJOR={major}\n")
                self.compose("up", "-d", "--wait", "postgres")
                result = subprocess.run(
                    ["bash", "-ec", extras + "\nextras"],
                    cwd=self.root,
                    env={**self.env, "HOME": str(self.root)},
                    text=True,
                    capture_output=True,
                    timeout=120,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "", result.stdout)

    def test_move_carries_roles_and_settings_before_restore(self):
        self.project()
        self.compose("up", "-d", "--wait", "postgres")
        self.sql("create table schema_migrations(version int primary key)")
        self.sql("insert into schema_migrations values (39)")
        self.sql("create table proof(value text)")
        self.sql("insert into proof values ('orig')")
        self.sql("create role app_reader login")
        self.sql("grant select on proof to app_reader")
        self.sql("alter role app_reader set statement_timeout = '30s'")
        self.sql("alter database prefixd set work_mem = '5555kB'")
        self.sql("alter system set maintenance_work_mem = '7777kB'")
        result = self.run_before(PREFIXD_CARRY_EXTRAS="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        backup_lines = [
            line for line in result.stdout.splitlines() if line.startswith(str(self.root))
        ]
        self.assertTrue(backup_lines, result.stdout)
        backup = Path(backup_lines[-1])
        (backup / "pre-restore.sql").write_text(
            "CREATE ROLE app_reader LOGIN PASSWORD 'example-password';\n"
            "ALTER ROLE app_reader SET statement_timeout = '30s';\n"
            "ALTER DATABASE prefixd SET work_mem = '5555kB';\n"
            "ALTER SYSTEM SET maintenance_work_mem = '7777kB';\n"
        )
        guide(
            self.root,
            self.env,
            "rustbgpd",
            BEFORE[BEFORE.index("extras()") : BEFORE.index("backup=")],
            f"backup={shlex.quote(str(backup))}",
            SELECT,
            RESTORE,
        )
        self.assertEqual(self.sql("show server_version_num")[:2], "18")
        self.assertEqual(self.sql("select value from proof"), "orig")
        self.assertEqual(
            self.sql("select rolcanlogin from pg_roles where rolname = 'app_reader'"), "t"
        )
        self.assertEqual(
            self.sql("select has_table_privilege('app_reader', 'public.proof', 'SELECT')"), "t"
        )
        self.assertEqual(
            self.sql(
                "select array_to_string(setconfig, ',') from pg_db_role_setting s "
                "join pg_roles r on r.oid = s.setrole "
                "where r.rolname = 'app_reader' and s.setdatabase = 0"
            ),
            "statement_timeout=30s",
        )
        self.assertEqual(
            self.sql(
                "select array_to_string(setconfig, ',') from pg_db_role_setting "
                "where setdatabase = (select oid from pg_database where datname = 'prefixd') "
                "and setrole = 0"
            ),
            "work_mem=5555kB",
        )
        self.assertEqual(self.sql("show maintenance_work_mem"), "7777kB")

    def test_move_fails_cmp_when_destination_locale_differs(self):
        self.project()
        self.compose("up", "-d", "--wait", "postgres")
        self.sql("create table schema_migrations(version int primary key)")
        self.sql("insert into schema_migrations values (39)")
        self.sql("create table proof(value text)")
        self.sql("insert into proof values ('orig')")
        before = self.run_before()
        self.assertEqual(before.returncode, 0, before.stderr)
        backup_lines = [
            line for line in before.stdout.splitlines() if line.startswith(str(self.root))
        ]
        self.assertTrue(backup_lines, before.stdout)
        backup = Path(backup_lines[-1])
        self.postgres_override(
            'environment:\n      POSTGRES_INITDB_ARGS: "--encoding=UTF8 --locale=C"'
        )
        with self.dotenv.open("a") as file:
            file.write("PREFIXD_POSTGRES_MAJOR=18\n")
        script = (
            BEFORE[BEFORE.index("extras()") : BEFORE.index("backup=")]
            + f"\nbackup={shlex.quote(str(backup))}\n"
            + SELECT
            + "\n"
            + RESTORE
        )
        result = subprocess.run(
            ["bash", "-ec", script],
            cwd=self.root,
            env={**self.env, "HOME": str(self.root)},
            text=True,
            capture_output=True,
            timeout=300,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        before_lines = (backup / "before").read_text().splitlines()
        after_lines = (backup / "after").read_text().splitlines()
        self.assertIn("locale|UTF8|en_US.utf8|en_US.utf8|c", before_lines)
        self.assertIn("locale|UTF8|C|C|c", after_lines)
        self.assertNotEqual(before_lines, after_lines)
        self.assertEqual(self.sql("select value from proof"), "orig")

    def test_guide_verifies_before_staging_compose_files(self):
        guide = (ROOT / "docs/how-to/upgrading.md").read_text()
        stage = guide.split("### Stage the images\n", 1)[1].split("### Controller restart", 1)[0]
        verify = stage.index("[verify the upgrade](#verify-before-upgrading)")
        staging = stage.lower().index("stage `docker-compose.yml`")
        self.assertLess(verify, staging)
        verify_section = guide.split("## Verify before upgrading\n", 1)[1].split(
            "## Verify a signed release", 1
        )[0]
        self.assertIn("staging replacement Compose files", verify_section)

    def test_fresh_bootstrap_with_init_script_gets_18_and_runs_it(self):
        self.project()
        init = self.root / "init.sql"
        init.write_text("CREATE TABLE proof AS SELECT 'initialized' AS value;")
        init.chmod(0o644)
        self.postgres_override('volumes: ["./init.sql:/docker-entrypoint-initdb.d/proof.sql:ro"]')
        subprocess.run(
            ["scripts/compose-bootstrap.sh", "env", "rustbgpd"],
            cwd=self.root,
            env=self.env,
            check=True,
            timeout=60,
        )
        self.assertIn("PREFIXD_POSTGRES_MAJOR=18\n", self.dotenv.read_text())
        self.compose("up", "-d", "--wait", "postgres")
        self.assertEqual(self.sql("show server_version_num")[:2], "18")
        self.assertEqual(self.sql("select value from proof"), "initialized")

    def test_move_with_postgres_user_override(self):
        self.project()
        storage16 = self.root / "storage16"
        storage18 = self.root / "storage18"
        storage16.mkdir()
        storage18.mkdir()

        def remove_storage():
            self.compose("down", "-t", "2", "-v", "--remove-orphans", check=False)
            self.host_root_command(
                "rm -rf /host-target/storage16 /host-target/storage18", self.root
            )

        self.addCleanup(remove_storage)
        self.host_root_command(
            "chown -R 70:70 /host-target/storage16 /host-target/storage18", self.root
        )
        self.postgres_override(
            'user: "70:70"\n'
            '    volumes: ["./storage16:/var/lib/postgresql/data", "./storage16:/pg16:ro"]'
        )
        self.compose("up", "-d", "--wait", "postgres")
        self.sql("create table schema_migrations(version int primary key)")
        self.sql("insert into schema_migrations values (39)")
        self.sql("create table proof(value text)")
        self.sql("insert into proof values ('orig')")
        result = self.run_before()
        self.assertEqual(result.returncode, 0, result.stderr)
        backup_lines = [
            line for line in result.stdout.splitlines() if line.startswith(str(self.root))
        ]
        self.assertTrue(backup_lines, result.stdout)
        backup = Path(backup_lines[-1])
        (backup / "pre-restore.sql").write_text("CREATE ROLE app_reader LOGIN;\n")
        (backup / "pre-restore.sql").chmod(0o600)
        self.override.write_text(
            self.override.read_text().replace(
                'volumes: ["./storage16:/var/lib/postgresql/data", "./storage16:/pg16:ro"]',
                "volumes:\n"
                '      - "./storage16:/pg16:ro"\n'
                '      - "./storage18:/var/lib/postgresql"\n'
                '      - "./storage18:/pg18:ro"',
            )
        )
        with self.dotenv.open("a") as file:
            file.write("PREFIXD_POSTGRES_MAJOR=18\n")
        guide(
            self.root,
            self.env,
            "rustbgpd",
            BEFORE[BEFORE.index("extras()") : BEFORE.index("backup=")],
            f"backup={shlex.quote(str(backup))}",
            RESTORE,
        )
        self.assertEqual(self.sql("show server_version_num")[:2], "18")
        self.assertEqual(self.sql("select value from proof"), "orig")
        self.assertEqual(
            self.sql("select rolcanlogin from pg_roles where rolname = 'app_reader'"), "t"
        )

    def test_healthcheck_probes_controllers_postgres_hostname(self):
        self.project()
        self.postgres_override('command: ["postgres", "-c", "listen_addresses=postgres"]')
        self.compose("up", "-d", "--wait", "postgres")
        self.healthy("postgres")
        self.assertEqual(self.sql("show listen_addresses"), "postgres")

    def test_move_with_private_guard_and_postgres_compose_modes(self):
        self.project()
        (self.root / "scripts/postgres-guard.sh").chmod(0o700)
        (self.root / "docker-compose.postgres.yml").chmod(0o600)
        self.compose("up", "-d", "--wait", "postgres")
        self.sql("create table schema_migrations(version int primary key)")
        self.sql("insert into schema_migrations values (39)")
        self.sql("create table proof(value text)")
        self.sql("insert into proof values ('orig')")
        guide(self.root, self.env, "rustbgpd", BEFORE, SELECT, RESTORE)
        self.assertEqual(self.sql("show server_version_num")[:2], "18")
        self.assertEqual(self.sql("select value from proof"), "orig")

    def test_move_with_init_script_does_not_run_it_in_restore(self):
        self.project()
        init = self.root / "init.sql"
        init.write_text("CREATE TABLE proof(value text); INSERT INTO proof VALUES ('initialized');")
        init.chmod(0o644)
        self.postgres_override('volumes: ["./init.sql:/docker-entrypoint-initdb.d/proof.sql:ro"]')
        self.compose("up", "-d", "--wait", "postgres")
        self.assertEqual(self.sql("select value from proof"), "initialized")
        self.sql("create table schema_migrations(version int primary key)")
        self.sql("insert into schema_migrations values (39)")
        guide(self.root, self.env, "rustbgpd", BEFORE, SELECT, RESTORE)
        self.assertEqual(self.sql("show server_version_num")[:2], "18")
        self.assertEqual(self.sql("select value from proof"), "initialized")

    def test_shell_survives_failed_backup(self):
        self.project()
        self.compose("up", "-d", "--wait", "postgres")
        # No schema_migrations table yet: rows must fail without stopping postgres.
        subprocess.run(
            [
                "bash",
                "-c",
                BEFORE
                + """
status=$?
test "$status" -ne 0 && test -d "$backup" && type -t rows &&
test ! -e "$backup/final.dump" && touch "$HOME/survived"
""",
            ],
            cwd=self.root,
            env={**self.env, "HOME": str(self.root)},
            timeout=60,
            check=True,
        )
        self.assertTrue((self.root / "survived").exists())
        self.assertEqual(self.sql("select 1"), "1")

    def test_wrong_storage(self):
        self.project(bootstrap=True)
        base = self.override.read_text()
        for override, reason in [
            ("environment: {PGDATA: /data}", "PGDATA"),
            ("volumes: [postgres-data:/var/lib/postgresql]", "named PostgreSQL volume"),
            ("tmpfs: [/var/lib/postgresql/18]", "nested mounts"),
        ]:
            with self.subTest(override=override):
                self.override.write_text(
                    base.replace("  postgres:\n", f"  postgres:\n    {override}\n")
                )
                self.refused(reason)


def run_alone(name):
    started = time.monotonic()
    result = subprocess.run(
        [sys.executable, __file__, f"PostgresCompose.{name}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    verdict = "ok" if result.returncode == 0 else "FAILED"
    print(f"{result.stdout}== {name}: {verdict} in {time.monotonic() - started:.1f}s", flush=True)
    return result.returncode == 0


def run_all():
    """Every project has its own name, volumes, networks and ports, so two can run at once."""
    names = unittest.defaultTestLoader.getTestCaseNames(PostgresCompose)
    with ThreadPoolExecutor(2) as pool:
        passed = list(pool.map(run_alone, names))
    failed = [name for name, ok in zip(names, passed, strict=True) if not ok]
    print(f"Ran {len(names)} tests, {len(failed)} failed: {' '.join(failed)}".rstrip(": "))
    return bool(failed) or not names


if __name__ == "__main__":
    if len(sys.argv) > 1:
        unittest.main()
    sys.exit(run_all())
