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
POSTGRES_LAYOUT = {
    "16": ("postgres-data", "/var/lib/postgresql/data"),
    "18": ("postgres18-data", "/var/lib/postgresql"),
}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def parse_postgres_model(model, major):
    source, target = POSTGRES_LAYOUT[major]
    service = model.get("services", {}).get("postgres", {})
    image = service.get("image", "")
    require(
        re.fullmatch(rf"postgres:{major}(?:[.-][A-Za-z0-9._-]+)?@sha256:[0-9a-f]{{64}}", image)
        is not None,
        f"unexpected PostgreSQL {major} image",
    )
    writable = [
        mount
        for mount in service.get("volumes", [])
        if mount.get("type") == "volume" and not mount.get("read_only", False)
    ]
    require(
        len(writable) == 1
        and writable[0].get("source") == source
        and writable[0].get("target") == target,
        f"unexpected PostgreSQL {major} writable mount",
    )
    return image, target


def resolve_postgres(tree, major):
    done = subprocess.run(
        ["docker", "compose", "-f", "docker-compose.yml", "config", "--format", "json"],
        cwd=tree,
        env={
            "PATH": os.environ["PATH"],
            "HOME": os.environ["HOME"],
            "POSTGRES_PASSWORD": "unused",
            "PREFIXD_POSTGRES_MAJOR": major,
        },
        capture_output=True,
        timeout=60,
        check=True,
    )
    return parse_postgres_model(json.loads(done.stdout), major)


def result_line(tree, pause):
    if not pause:
        require(
            not any((tree / "migrations").glob("*automation_controls*")),
            "candidate ships automation_controls but the pause check was skipped",
        )
    result = "verified" if pause else "SKIPPED (not evidence for a pause release)"
    return f"PASS one-way database restore (dry-run, in-process speaker) pause={result}"


def ban(victim):
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
        "source": "fastnetmon",
        "action": "ban",
        "victim_ip": victim,
        "vector": "udp_flood",
        "confidence": 0.95,
        "pps": 50000,
        "top_dst_ports": [53],
    }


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
        self.sock.mkdir(mode=0o700)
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
        target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target/restore-drill")).resolve()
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
    def postgres(self, tree, major):
        image, target = resolve_postgres(tree, major)
        cpus = os.environ.get("PREFIXD_TEST_CPUSET")
        label = f"prefixd.drill={self.name}"
        self.note(f"{self.name} PostgreSQL {major} {image} tmpfs={target}")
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
                *(["--cpuset-cpus", cpus] if cpus else []),
                "--user",
                user,
                "-e",
                "POSTGRES_HOST_AUTH_METHOD=trust",
                "-e",
                "POSTGRES_DB=source",
                "-v",
                f"{self.sock}:/var/run/postgresql",
                "--tmpfs",
                f"{target}:uid={os.getuid()},gid={os.getgid()},mode=0700",
                image,
                "postgres",
                "-c",
                "listen_addresses=",
                "-c",
                "unix_socket_directories=/var/run/postgresql",
                "-c",
                "unix_socket_permissions=0700",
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
            self.cleanup(label)

    def cleanup(self, label):
        try:
            owned = self.run("docker", "ps", "-aq", "--no-trunc", "--filter", f"label={label}")
        except subprocess.SubprocessError:
            # If listing fails, verify ownership by name, then remove by immutable ID.
            self.note("Docker listing failed; checking the drill label directly")
            identity = self.run(
                "docker",
                "container",
                "inspect",
                "--format",
                '{{.Id}} {{index .Config.Labels "prefixd.drill"}}',
                self.name,
            )
            owned, owner = identity.split()
            require(owner == self.name, "refusing to remove a container with a different label")
        for container in owned.splitlines():
            try:
                self.run("docker", "logs", container, capture=False)
            except subprocess.SubprocessError:
                self.note(f"could not collect logs for {container}")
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
                [tree / "prefixd", "--config", self.work / f"{tree.name}-config"],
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

    def configure(self, tree):
        config = self.work / f"{tree.name}-config"
        config.mkdir()
        lab = tree / "lab/interop/configs"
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

    def active_rule(self, ingest, event, admin):
        answer = self.api("/v1/events", ingest, event, 202)
        rule = f"/v1/mitigations/{uuid.UUID(answer['mitigation_id'])}"
        record = self.api(rule, admin)
        require(
            record["status"] == "active" and record["victim_ip"] == event["victim_ip"],
            "expected an active dry-run mitigation for the detector event",
        )
        return rule

    def event_outcomes(self, database, event, column="outcome"):
        return self.sql(
            database,
            f"SELECT {column} FROM events WHERE source='fastnetmon' "
            f"AND external_event_id='{event['event_id']}'",
        )

    def event_absent(self, database, event):
        return self.event_outcomes(database, event, "count(*)") == "0"

    def drill(self, old, new):
        self.configure(old[0])
        self.configure(new[0])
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
            rule = self.active_rule(ingest, ban("203.0.113.20"), admin)
            self.note(f"before backup: {rule} active")
        dump = "/tmp/pre-upgrade.dump"
        self.pg("pg_dump", "-U", "postgres", "-Fc", "-f", dump, "source")
        digest = self.pg("sha256sum", dump).split()[0]
        self.note(f"stopped backup sha256={digest}")
        event = ban("203.0.113.10")
        with self.controller(new, "source", "upgrade"):
            self.health(probe)
            expires = self.api(rule, admin)["expires_at"]
            self.note(f"withdrawing {rule}: expires_at={expires} (lab TTL 300 s)")
            self.api(f"{rule}/withdraw", admin, {"reason": "restore drill"})
            require(self.api(rule, admin)["status"] == "withdrawn", "withdrawal not committed")
            self.note(f"after upgrade: {rule} withdrawn")
            self.api("/v1/events", ingest, event, 202)
            self.api("/v1/events", ingest, event, 409)
            self.token(new[0], "revoke", "probe")
            self.api(DETAIL, probe, expected=401)
            pause = self.pause_table("source")
            if pause:
                self.api("/v1/automation/pause", admin, {"reason": "restore drill"})
                require(self.paused("source"), "pause did not persist")
                held = ban("203.0.113.30")
                response = self.api("/v1/events", ingest, held, 202)
                require(
                    response["status"] == "paused" and not response.get("mitigation_id"),
                    "paused ban was not held",
                )
            else:
                self.note("SKIP pause: automation_controls absent on candidate")
        with self.controller(new, "source", "restart"):
            self.health(admin)
            self.api(DETAIL, probe, expected=401)
            require(self.api(rule, admin)["status"] == "withdrawn", "restart lost withdrawal")
            require(self.event_outcomes("source", event) == "dry_run", "used event ID missing")
            if pause:
                require(
                    self.paused("source")
                    and self.api("/v1/automation", admin)["state"] == "paused",
                    "restart lost active pause",
                )
                require(self.event_outcomes("source", held) == "paused", "paused ID missing")
                self.note(f"active pause and paused event {held['event_id']} survived restart")
            self.note(f"event {event['event_id']} duplicate=409 persisted; revoked token=401")
        with self.controller(old, "source", "refusal", refuse=new[2]):
            self.schema("source", new[2])

        require(self.pg("sha256sum", dump).split()[0] == digest, "backup changed")
        self.pg("createdb", "-U", "postgres", "restored")
        self.pg("pg_restore", "--exit-on-error", "-U", "postgres", "-d", "restored", dump)
        self.schema("restored", old[2])
        require(self.event_absent("restored", event), "event survived restore")
        require(not self.paused("restored"), "pause survived restore")
        with self.controller(old, "restored", "restored"):
            self.health(probe)
            require(not self.paused("restored"), "unexpected pause after startup")
            require(
                self.api(rule, admin)["status"] == "active",
                "withdrawn rule not active after restore",
            )
            self.note(f"restored: {rule} active again; post-backup withdrawal lost")
            self.active_rule(ingest, event, admin)
            require(self.event_outcomes("restored", event) == "dry_run", "replayed ID not stored")
            if pause:
                require(self.event_absent("restored", held), "paused ID survived restore")
                replay = self.active_rule(ingest, held, admin)
                require(
                    self.event_outcomes("restored", held) == "dry_run", "paused replay not stored"
                )
                self.note(f"restored: previously paused event {held['event_id']} created {replay}")
            self.note(
                "restored: revoked token=200; same detector ID accepted=202"
                + ("; active pause lost" if pause else "")
            )
        return pause


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="previous release tag, e.g. v0.30.0")
    parser.add_argument(
        "--postgres-major",
        choices=("16", "18"),
        default=(os.environ.get("PREFIXD_TEST_POSTGRES_TAG") or "16").split("-")[0].split(".")[0],
        help="Use the candidate Compose pin for this major (default: test tag's major or 16)",
    )
    args = parser.parse_args()
    require(re.fullmatch(r"v\d+\.\d+\.\d+", args.tag), "expected release tag")
    major = args.postgres_major
    require(major in POSTGRES_LAYOUT, "restore drill needs a PostgreSQL 16 or 18 test tag")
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
        with drill.postgres(new[0], major):
            pause = drill.drill(old, new)
        drill.note(result_line(new[0], pause))


if __name__ == "__main__":
    main()
