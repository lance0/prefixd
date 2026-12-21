#!/usr/bin/env python3
"""Build a release tag and HEAD, then prove what a pre-upgrade restore loses.

Requires local Linux Docker. No production configuration, credentials, speaker,
networked database or existing container participates in this drill.
"""

import argparse
import contextlib
import datetime
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import tomllib
import urllib.parse
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DETAIL = "/v1/health/detail"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def wait_for(description, predicate):
    deadline = time.monotonic() + 60
    while not predicate():
        require(time.monotonic() < deadline, f"timeout: {description}")
        time.sleep(0.2)


class Drill:
    def __init__(self, work, evidence):
        self.work = work
        self.evidence = evidence
        self.name = f"pfx-drill-{uuid.uuid4().hex}"
        self.sock = work / "socket"
        self.sock.mkdir()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            self.port = listener.getsockname()[1]

    def note(self, message):
        line = f"{datetime.datetime.now(datetime.UTC).isoformat()} {message}"
        print(line, flush=True)
        with (self.evidence / "results.log").open("a") as log:
            print(line, file=log)

    def run(self, *args, cwd=ROOT, env=None, timeout=60, capture=True):
        # Token creation returns a secret on stdout. Never journal command output.
        with (self.evidence / "commands.log").open("a") as log:
            result = subprocess.run(
                args,
                cwd=cwd,
                env=env,
                timeout=timeout,
                check=True,
                text=True,
                stdout=subprocess.PIPE if capture else log,
                stderr=log,
            )
        return result.stdout.strip() if capture else None

    def checkout(self, name, ref):
        revision = self.run("git", "rev-parse", "--verify", f"{ref}^{{commit}}")
        tree = self.work / name
        tree.mkdir()
        archive = self.work / "source.tar"
        self.run("git", "archive", "-o", archive, revision)
        self.run("tar", "-xf", archive, "-C", tree)
        archive.unlink()
        version = tomllib.loads((tree / "Cargo.toml").read_text())["package"]["version"]
        versions = sorted(int(p.name.split("_")[0]) for p in (tree / "migrations").glob("*.sql"))
        require(versions == list(range(1, versions[-1] + 1)), "non-contiguous migrations")
        self.note(f"{name}: {revision} version={version} schema={versions[-1]}")
        return tree, version, versions[-1]

    def build(self, tree):
        target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
        self.run(
            "cargo",
            "build",
            "--locked",
            "--bin",
            "prefixd",
            "--bin",
            "prefixdctl",
            cwd=tree,
            env=dict(os.environ, CARGO_TARGET_DIR=str(target)),
            timeout=3600,
            capture=False,
        )
        for binary in ("prefixd", "prefixdctl"):
            shutil.copy2(target / "debug" / binary, tree / binary)

    @contextlib.contextmanager
    def postgres(self, tree):
        compose = (tree / "docker-compose.yml").read_text()
        pin = re.search(r"^  postgres:\n    image: (\S+@sha256:[a-f0-9]{64})$", compose, re.M)
        require(pin, "missing pinned PostgreSQL image")
        label = f"prefixd.drill={self.name}"
        self.note(f"{self.name} {pin[1]}")
        user = f"{os.getuid()}:{os.getgid()}"
        try:
            self.run(
                "docker",
                "run",
                "-d",
                "--name",
                self.name,
                "--label",
                label,
                "--network",
                "none",
                "--user",
                user,
                "-e",
                "POSTGRES_HOST_AUTH_METHOD=trust",
                "-e",
                "POSTGRES_DB=source",
                "-v",
                f"{self.sock}:/var/run/postgresql",
                "--tmpfs",
                f"/var/lib/postgresql/data:uid={os.getuid()},gid={os.getgid()},mode=0700",
                pin[1],
                "postgres",
                "-c",
                "listen_addresses=",
                "-c",
                "unix_socket_directories=/var/run/postgresql",
                timeout=180,
            )
            wait_for(
                "PostgreSQL initialization", lambda: self.pg("cat", "/proc/1/comm") == "postgres"
            )
            wait_for("private socket", lambda: (self.sock / ".s.PGSQL.5432").is_socket())
            wait_for(
                "PostgreSQL ready",
                lambda: (
                    self.pg(
                        "sh",
                        "-c",
                        "pg_isready -q -U postgres -d source && echo ready || echo starting",
                    )
                    == "ready"
                ),
            )
            yield
        finally:
            owned = self.run("docker", "ps", "-aq", "--no-trunc", "--filter", f"label={label}")
            for container in owned.splitlines():
                try:
                    self.run("docker", "logs", container, capture=False)
                finally:
                    self.run("docker", "rm", "-fv", container)
            self.note("PostgreSQL cleanup complete")

    def pg(self, *args):
        return self.run("docker", "exec", self.name, *args)

    def sql(self, database, query):
        return self.pg(
            "psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", database, "-c", query
        )

    def schema(self, database, expected):
        versions = self.sql(database, "SELECT version FROM schema_migrations ORDER BY version")
        require(
            list(map(int, versions.splitlines())) == list(range(1, expected + 1)),
            f"{database}: expected migrations through {expected}, got {versions!r}",
        )

    def env(self, database):
        host = urllib.parse.quote(str(self.sock), safe="")
        return {
            "PATH": os.environ["PATH"],
            "TOKIO_WORKER_THREADS": "2",
            "DATABASE_URL": f"postgresql://postgres@localhost/{database}?host={host}&sslmode=disable",
        }

    def token(self, tree, *args):
        return self.run(tree / "prefixdctl", "tokens", *args, cwd=self.work, env=self.env("source"))

    def api(self, path, token=None, body=None, expected=200):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        with contextlib.closing(
            http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        ) as conn:
            method = "POST" if body is not None else "GET"
            conn.request(method, path, json.dumps(body) if body is not None else None, headers)
            response = conn.getresponse()
            data = response.read()
            require(
                response.status == expected,
                f"{method} {path}: {response.status}, expected {expected}",
            )
            return json.loads(data) if expected < 300 else None

    def health(self, token):
        detail = self.api(DETAIL, token)
        require(
            detail["status"] == "healthy"
            and detail["database"] == "connected"
            and detail["mode"] == "dry-run",
            "expected healthy dry-run controller",
        )

    @contextlib.contextmanager
    def controller(self, release, database, stage, *, refuse=None):
        tree, version, schema = release
        path = self.evidence / f"{stage}.log"
        with (
            path.open("w") as log,
            subprocess.Popen(
                [tree / "prefixd", "--config", self.work / "config"],
                cwd=self.work,
                stdout=log,
                stderr=subprocess.STDOUT,
                env=self.env(database),
            ) as process,
        ):

            def ready():
                require(process.poll() is None, f"{stage}: exited before readiness, see {path}")
                try:
                    return self.api("/v1/ready")["status"] == "ready"
                except (ConnectionRefusedError, ConnectionResetError):
                    return False

            try:
                if refuse is not None:
                    code = process.wait(timeout=20)
                    diagnostic = (
                        f"database schema is newer than this binary: it records migration {refuse}, "
                        f"this binary knows up to {schema};"
                    )
                    require(
                        code > 0 and diagnostic in path.read_text(), "missing exact schema refusal"
                    )
                    self.note(f"{stage}: {diagnostic} exit={code}")
                else:
                    wait_for(stage, ready)
                    require(self.api("/v1/health")["version"] == version, "wrong binary")
                    self.schema(database, schema)
                    self.note(f"{stage}: ready version={version} schema={schema}")
                yield
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        raise
            if refuse is None:
                require(process.returncode == 0, f"{stage}: failed shutdown")

    def pause_table(self, database):
        return (
            self.sql(database, "SELECT to_regclass('public.automation_controls') IS NOT NULL")
            == "t"
        )

    def paused(self, database):
        return (
            self.pause_table(database)
            and self.sql(database, "SELECT paused FROM automation_controls WHERE pop = 'lab1'")
            == "t"
        )

    def drill(self, old, new):
        config = self.work / "config"
        config.mkdir()
        lab = new[0] / "lab/interop/configs"
        settings = (lab / "prefixd-gobgp.yaml").read_text()
        for key, value in {
            "mode: enforced": "mode: dry-run",
            "backend: gobgp": "backend: mock",
            "0.0.0.0:8080": f"127.0.0.1:{self.port}",
        }.items():
            require(settings.count(key) == 1, f"unexpected lab configuration: {key}")
            settings = settings.replace(key, value)
        (config / "prefixd.yaml").write_text(settings)
        for file in ("inventory.yaml", "playbooks.yaml"):
            shutil.copyfile(lab / file, config / file)

        with self.controller(old, "source", "baseline"):
            admin = self.token(old[0], "create", "--name", "admin", "--scope", "admin")
            probe = self.token(old[0], "create", "--name", "probe", "--scope", "operator")
            ingest = self.token(
                old[0],
                "create",
                "--name",
                "detector",
                "--scope",
                "ingest",
                "--source",
                "fastnetmon",
                "--pop",
                "lab1",
            )
            self.health(probe)
            require(not self.paused("source"), "unexpected baseline pause")
        dump = "/tmp/pre-upgrade.dump"
        self.pg("pg_dump", "-U", "postgres", "-Fc", "-f", dump, "source")
        digest = self.pg("sha256sum", dump).split()[0]
        self.note(f"stopped backup sha256={digest}")
        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
            "source": "fastnetmon",
            "action": "ban",
            "victim_ip": "203.0.113.10",
            "vector": "udp_flood",
            "confidence": 0.95,
            "pps": 50000,
            "top_dst_ports": [53],
        }
        count = (
            "SELECT count(*) FROM events WHERE source='fastnetmon' "
            f"AND external_event_id='{event['event_id']}'"
        )
        with self.controller(new, "source", "upgrade"):
            self.health(probe)
            self.api("/v1/events", ingest, event, 202)
            self.api("/v1/events", ingest, event, 409)
            self.token(new[0], "revoke", "probe")
            self.api(DETAIL, probe, expected=401)
            pause = self.pause_table("source")
            if pause:
                self.api("/v1/automation/pause", admin, {"reason": "restore drill"})
                require(self.paused("source"), "pause did not persist")
            else:
                self.note("SKIP pause: automation_controls absent on candidate")
        with self.controller(new, "source", "restart"):
            self.health(admin)
            self.api(DETAIL, probe, expected=401)
            require(self.sql("source", count) == "1", "used event ID missing")
            if pause:
                require(
                    self.paused("source")
                    and self.api("/v1/automation", admin)["state"] == "paused",
                    "restart lost active pause",
                )
                self.note("active pause survived restart")
            self.note(f"event {event['event_id']} duplicate=409 persisted; revoked token=401")
        with self.controller(old, "source", "refusal", refuse=new[2]):
            self.schema("source", new[2])

        require(self.pg("sha256sum", dump).split()[0] == digest, "backup changed")
        self.pg("createdb", "-U", "postgres", "restored")
        self.pg("pg_restore", "--exit-on-error", "-U", "postgres", "-d", "restored", dump)
        self.schema("restored", old[2])
        require(self.sql("restored", count) == "0", "event survived restore")
        require(not self.paused("restored"), "pause survived restore")
        with self.controller(old, "restored", "restored"):
            self.health(probe)
            require(not self.paused("restored"), "unexpected pause after startup")
            self.api("/v1/events", ingest, event, 202)
            require(self.sql("restored", count) == "1", "replayed ID not stored")
            self.note(
                "restored: revoked token=200; same detector ID accepted=202"
                + ("; active pause lost" if pause else "")
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="previous release tag, e.g. v0.30.0")
    args = parser.parse_args()
    require(re.fullmatch(r"v\d+\.\d+\.\d+", args.tag), "expected release tag")
    evidence = Path(tempfile.mkdtemp(prefix="pfx-drill-logs-"))
    print(f"Evidence: {evidence}", flush=True)

    def stop(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    with tempfile.TemporaryDirectory(prefix="pfx-drill-") as work:
        drill = Drill(Path(work), evidence)
        old = drill.checkout("old", f"refs/tags/{args.tag}")
        new = drill.checkout("candidate", "HEAD")
        require(args.tag == f"v{old[1]}" and new[2] > old[2], "expected an older release schema")
        drill.build(old[0])
        drill.build(new[0])
        with drill.postgres(new[0]):
            drill.drill(old, new)
        drill.note("PASS one-way database restore (dry-run, in-process speaker)")


if __name__ == "__main__":
    main()
