#!/usr/bin/env python3
"""Live proof for `prefixdctl upgrade-helper hold` and `prepare`.

Isolated Docker containers: rustbgpd 0.90.2 and PostgreSQL 16 and 18, with real
small tmpfs volumes for the pre-copy and during-copy full-disk cases.  Only
this script's named containers and temporary folders are created; all are
removed on exit.  Run as: python3 scripts/test-upgrade-helper.py <prefixdctl>
"""

import contextlib
import hashlib
import json
import os
import queue
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROTO = ROOT / "proto" / "rustbgpd.proto"
MIGRATIONS = ROOT / "migrations"
RUSTBGPD = "ghcr.io/lance0/rustbgpd:0.90.2"
PG_IMAGES = {
    "16": ["postgres:16.16-alpine", "postgres:16-alpine"],
    "18": ["postgres:18.7-alpine", "postgres:18-alpine"],
}
POP = "drill"
TARGET_ID = "00000000-0000-4000-8000-000000000001"
UNLEASED_POP = "unleased"
UNLEASED_TARGET = "00000000-0000-4000-8000-000000000002"
GIB = 1024 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def copy_name(binary):
    name = subprocess.check_output(
        [binary, "upgrade-helper", "copy-name"], text=True, timeout=10
    ).strip()
    require(
        re.fullmatch(r"prefixd_before_[a-zA-Z0-9_]+", name) and len(name) <= 63, "invalid copy name"
    )
    return name


def migration_rows():
    rows = []
    for path in sorted(MIGRATIONS.glob("*.sql")):
        match = re.fullmatch(r"(\d+)_(.+)\.sql", path.name)
        require(match, f"unexpected migration name {path.name}")
        require(int(match.group(1)) == len(rows) + 1, f"migration version gap before {path.name}")
        rows.append((int(match.group(1)), match.group(2)))
    require(rows, "migrations folder is empty")
    return rows


MIGRATION_ROWS = migration_rows()


def controller_owner(pop, target_id):
    digest = hashlib.sha256((pop + "\0" + target_id).encode()).hexdigest()[:16]
    budget = 64 - len("prefixd.") - 1 - len(digest)
    prefix = "".join(c if c.isascii() and (c.isalnum() or c in "_-") else "-" for c in pop)[:budget]
    return f"prefixd.{prefix}.{digest}"


def fence_key(owner):
    digest = hashlib.sha256(b"prefixd-controller-fence\0" + owner.encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def fill_migrations(pg):
    pg.psql(
        "\n".join(
            (MIGRATIONS / f"{version:03d}_{name}.sql").read_text()
            for version, name in MIGRATION_ROWS
        ),
        timeout=60,
    )
    values = ",".join(f"({version},'{name}')" for version, name in MIGRATION_ROWS)
    pg.psql(
        f"INSERT INTO schema_migrations(version,name) VALUES {values} "
        "ON CONFLICT (version) DO NOTHING;"
    )


def docker(*args, timeout=60, check=True):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    if check and result.returncode != 0:
        raise RuntimeError(
            f"docker {' '.join(map(str, args))} failed ({result.returncode}): "
            f"{result.stderr.strip()}"
        )
    return result


def pick_image(candidates):
    for image in candidates:
        result = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if result.returncode == 0:
            return image
    raise RuntimeError(f"none of these local images exist: {candidates}")


def wait_for(description, predicate, timeout=30, interval=0.05):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except Exception as error:  # transient SQL/process state while starting
            last_error = error
        time.sleep(interval)
    raise AssertionError(
        f"timeout waiting for {description}" + (f": {last_error}" if last_error else "")
    )


class Helper:
    def __init__(self, binary, env, command="hold"):
        self.proc = subprocess.Popen(
            [str(binary), "upgrade-helper", command],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
        self.out = []
        self.err = []
        self.lines = queue.Queue()
        self._threads = []
        for stream, sink, feed in (
            (self.proc.stdout, self.out, True),
            (self.proc.stderr, self.err, False),
        ):
            thread = threading.Thread(target=self._read, args=(stream, sink, feed), daemon=True)
            thread.start()
            self._threads.append(thread)
        self.stdin_closed = False

    def _read(self, stream, sink, feed):
        try:
            for line in stream:
                text = line.rstrip("\n")
                sink.append(text)
                if feed:
                    self.lines.put(text)
        finally:
            if feed:
                self.lines.put(None)

    def send(self, line):
        require(not self.stdin_closed and self.proc.stdin is not None, "stdin closed")
        try:
            self.proc.stdin.write(line + "\n")
            self.proc.stdin.flush()
        except BrokenPipeError:
            pass

    def close_stdin(self):
        if not self.stdin_closed:
            with contextlib.suppress(BrokenPipeError):
                self.proc.stdin.close()
            self.stdin_closed = True

    def expect(self, pattern, timeout=15, exact=False):
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(
                    f"timeout waiting for stdout {pattern!r}; "
                    f"out={self.out!r} err={self.err!r} exit={self.proc.poll()}"
                )
            try:
                line = self.lines.get(timeout=min(remaining, 0.25))
            except queue.Empty:
                continue
            if line is None:
                raise AssertionError(
                    f"stdout ended waiting for {pattern!r}; "
                    f"out={self.out!r} err={self.err!r} exit={self.proc.poll()}"
                )
            text = line.strip()
            if exact:
                if text == pattern:
                    return text
            else:
                match = re.fullmatch(pattern, text)
                if match:
                    return match

    def expect_space(self, timeout=15):
        return int(self.expect(r"space (\d+)", timeout).group(1))

    def expect_exit(self, timeout=20):
        try:
            code = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.force_close()
            raise AssertionError(
                f"helper did not exit in {timeout}s; out={self.out!r} err={self.err!r}"
            ) from None
        for thread in self._threads:
            thread.join(timeout=2)
        return code

    def stdout_text(self):
        return "\n".join(self.out)

    def stderr_text(self):
        return "\n".join(self.err)

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self.proc.wait(timeout=5)
        self.close_stdin()
        for thread in self._threads:
            thread.join(timeout=1)

    force_close = kill


class Rustbgpd:
    def __init__(self, ctx, image):
        self.ctx = ctx
        self.name = f"prefixd-uh-rustbgpd-{uuid.uuid4().hex[:10]}"
        self.dir = ctx.root / f"rustbgpd-{uuid.uuid4().hex[:8]}"
        self.runtime = self.dir / "runtime"
        self.dir.mkdir(mode=0o700)
        self.runtime.mkdir(mode=0o700)
        socket = "/run/rustbgpd/grpc.sock"
        (self.dir / "speaker.toml").write_text(
            f"""config_epoch = 2
[global]
asn = 64500
router_id = "192.0.2.1"
listen_addresses = ["127.0.0.1"]
listen_port = 1179
runtime_state_dir = "/run/rustbgpd"
worker_threads = 2
ebgp_requires_policy = true
[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"
[global.telemetry.grpc_uds]
path = "{socket}"
mode = 0o600
[flowspec]
validation = "off"
"""
        )
        self.socket = self.runtime / "grpc.sock"
        self.endpoint = f"unix://{self.socket}"
        uid = f"{os.getuid()}:{os.getgid()}"
        ctx.register_container(self.name)
        docker(
            "run",
            "-d",
            "--name",
            self.name,
            "--pull=never",
            "--network",
            "none",
            "--user",
            uid,
            "-v",
            f"{self.dir / 'speaker.toml'}:/speaker.toml:ro",
            "-v",
            f"{self.runtime}:/run/rustbgpd",
            image,
            "rustbgpd",
            "/speaker.toml",
            timeout=60,
        )
        self.counter = 0
        self.grpc_curl = shutil.which("grpcurl")
        require(self.grpc_curl, "grpcurl is required on PATH")
        self._wait_ready()

    def _wait_ready(self):
        def ready():
            if not self.socket.is_socket():
                return False
            self.grpc("ListInjectionLeases", {"owner": "prefixd.probe.check"})
            return True

        try:
            wait_for("rustbgpd socket and gRPC", ready, timeout=10)
        except AssertionError:
            log = docker("logs", "--tail", "20", self.name, check=False)
            print(log.stdout, log.stderr, file=sys.stderr)
            raise

    def grpc(self, method, payload):
        result = subprocess.run(
            [
                self.grpc_curl,
                "-plaintext",
                "-max-time",
                "10",
                "-import-path",
                str(PROTO.parent),
                "-proto",
                PROTO.name,
                "-d",
                json.dumps(payload),
                self.endpoint,
                f"rustbgpd.v1.InjectionService/{method}",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if result.returncode != 0:
            raise RuntimeError(f"grpcurl {method} failed: {result.stderr.strip()}")
        return json.loads(result.stdout) if result.stdout.strip() else {}

    @staticmethod
    def _gen(value):
        return {
            "incarnation": int(value["incarnation"]),
            "sequence": int(value["sequence"]),
        }

    def lease(self, owner):
        result = self.grpc("ListInjectionLeases", {"owner": owner})
        for entry in result.get("leases", []):
            if entry.get("owner") == owner:
                return {
                    "generation": self._gen(entry["generation"]),
                    "lease_seconds": int(entry.get("leaseSeconds", 0)),
                    "remaining_ms": int(entry.get("leaseRemainingMs", 0)),
                }
        return None

    def renew(self, owner, generation, seconds):
        result = self.grpc(
            "RenewLease",
            {
                "owner": owner,
                "generation": {
                    "incarnation": str(generation["incarnation"]),
                    "sequence": str(generation["sequence"]),
                },
                "lease_seconds": seconds,
            },
        )
        return self._gen(result["generation"])

    def add_lease(self, owner, seconds):
        self.counter += 1
        third = self.counter // 250
        fourth = self.counter % 250 + 1
        require(third < 250, "too many leased test routes")
        result = self.grpc(
            "AddLeasedPath",
            {
                "path": {
                    "prefix": f"198.51.{100 + third}.{fourth}",
                    "prefix_length": 32,
                    "next_hop": "192.0.2.1",
                },
                "lease": {"owner": owner, "lease_seconds": seconds},
            },
        )
        return self._gen(result["generation"])

    def reset_lease(self, owner, seconds):
        entry = self.lease(owner)
        if entry and entry["remaining_ms"] > 0:
            try:
                return self.renew(owner, entry["generation"], seconds)
            except RuntimeError:
                pass
        return self.add_lease(owner, seconds)

    def deadline_ms(self, owner):
        started_ms = int(time.time() * 1000)
        entry = self.lease(owner)
        require(entry, "speaker has no lease for owner")
        return started_ms + entry["remaining_ms"], entry

    def pause(self):
        docker("pause", self.name, timeout=20)

    def unpause(self):
        docker("unpause", self.name, timeout=20, check=False)


class Postgres:
    def __init__(self, ctx, major, image, tmpfs_mb):
        self.ctx = ctx
        self.major = major
        self.name = f"prefixd-uh-pg{major}-{uuid.uuid4().hex[:10]}"
        self.password = uuid.uuid4().hex
        self.tmpfs_mb = tmpfs_mb
        ctx.register_container(self.name)
        self.env_file = ctx.root / f"{self.name}.env"
        self.env_file.write_text(
            "POSTGRES_USER=prefixd\n"
            f"POSTGRES_PASSWORD={self.password}\n"
            "POSTGRES_DB=prefixd\n"
            "PGDATA=/pgdata\n"
        )
        os.chmod(self.env_file, 0o600)
        args = [
            "run",
            "-d",
            "--name",
            self.name,
            "--pull=never",
            "--env-file",
            str(self.env_file),
            "-p",
            "127.0.0.1::5432",
        ]
        if tmpfs_mb:
            args += ["--tmpfs", f"/pgdata:rw,size={tmpfs_mb}m"]
        args.append(image)
        docker(*args, timeout=60)
        port_text = docker("port", self.name, "5432/tcp", timeout=15).stdout.strip()
        require(port_text, "docker port returned no map")
        self.port = int(port_text.splitlines()[0].rsplit(":", 1)[1])

        def ready():
            running = docker(
                "inspect", "-f", "{{.State.Running}}", self.name, timeout=10
            ).stdout.strip()
            if running != "true":
                logs = docker("logs", "--tail", "30", self.name, check=False).stdout
                raise RuntimeError(f"PostgreSQL {major} stopped: {logs}")
            result = docker(
                "exec",
                self.name,
                "pg_isready",
                "-h",
                "127.0.0.1",
                "-U",
                "prefixd",
                "-d",
                "prefixd",
                timeout=10,
                check=False,
            )
            return result.returncode == 0 and "accepting connections" in result.stdout

        wait_for(f"PostgreSQL {major} ready", ready, timeout=60)
        wait_for(
            f"PostgreSQL {major} query",
            lambda: self.psql("SELECT 1;") == "1",
            timeout=20,
        )
        major_seen = self.psql("SELECT current_setting('server_version_num')::int / 10000;")
        require(major_seen == major, f"expected PostgreSQL {major}, got {major_seen}")
        fill_migrations(self)
        self.endpoint = ctx.rust.endpoint
        self.reset(leased=0)

    def psql(self, sql, db="prefixd", timeout=45):
        result = subprocess.run(
            [
                "docker",
                "exec",
                "-i",
                self.name,
                "psql",
                "-XqAt",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                "prefixd",
                "-d",
                db,
            ],
            input=sql,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if result.returncode != 0:
            raise RuntimeError(f"psql failed ({result.returncode}): {result.stderr.strip()}")
        return result.stdout.strip()

    def df_free(self, path="/pgdata"):
        result = docker("exec", self.name, "df", "-Pk", path, timeout=15)
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        require(len(lines) >= 2, f"unexpected df output: {result.stdout!r}")
        return int(lines[1].split()[3]) * 1024

    def reset(self, leased=1, row_owner=None, target_id=TARGET_ID, endpoint=None, pop=POP):
        endpoint = endpoint or self.endpoint
        owner = controller_owner(pop, target_id)
        self.psql(
            f'DROP DATABASE IF EXISTS "{self.ctx.target_name}" WITH (FORCE);',
            db="postgres",
        )
        self.psql(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname='prefixd' AND pid<>pg_backend_pid();",
            db="postgres",
        )
        self.psql(
            "TRUNCATE TABLE controller_ready, withdrawal_requests, scrubber_diversions, "
            "flowspec_announcements, mitigations, events, audit_log, safelist, "
            "config_snapshots, speaker_pop_bindings, speaker_targets RESTART IDENTITY CASCADE;"
        )
        self.psql(
            f"INSERT INTO speaker_targets(target_id,backend,endpoint,routing_namespace) "
            f"VALUES ('{target_id}','rustbgpd','{endpoint}','GLOBAL');"
            f"INSERT INTO speaker_pop_bindings(pop,target_id) VALUES ('{pop}','{target_id}');"
        )
        # One unleased marker row proves the copy carries ordinary data too.
        self.psql(
            "INSERT INTO mitigations(mitigation_id,scope_hash,pop,victim_ip,vector,"
            "match_json,action_type,action_params_json,status,created_at,updated_at,"
            "expires_at,triggering_event_id,last_event_id,reason,origin_mode) VALUES "
            f"(gen_random_uuid(),'unleased-marker','{pop}','203.0.113.200','udp_flood',"
            '\'{"dst_prefix":"203.0.113.200/32","protocol":"udp","dst_ports":[53]}\','
            "'discard','{}','active',now(),now(),now()+interval '300 seconds',"
            "gen_random_uuid(),gen_random_uuid(),'hold marker','enforced');"
        )
        for index in range(leased):
            row = row_owner if row_owner is not None else owner
            victim = f"203.0.113.{10 + index}"
            self.psql(
                "INSERT INTO mitigations(mitigation_id,scope_hash,pop,victim_ip,vector,"
                "match_json,action_type,action_params_json,status,created_at,updated_at,"
                "expires_at,triggering_event_id,last_event_id,reason,origin_mode) VALUES "
                f"(gen_random_uuid(),'leased-{index}','{pop}','{victim}','udp_flood',"
                f'\'{{"dst_prefix":"{victim}/32","protocol":"udp","dst_ports":[53]}}\','
                f'\'blackhole\',\'{{"blackhole":{{"owner":"{row}","next_hop":"192.0.2.66"}}}}\','
                "'active',now(),now(),now()+interval '300 seconds',"
                "gen_random_uuid(),gen_random_uuid(),'hold leased row','enforced');"
            )
        return owner

    def database_exists(self, name):
        return self.psql(f"SELECT count(*) FROM pg_database WHERE datname='{name}';", db="postgres")

    def cleanup(self):
        docker("rm", "-fv", self.name, timeout=30, check=False)
        self.ctx.unregister_container(self.name)
        with contextlib.suppress(OSError):
            self.env_file.unlink()


class FenceHolder:
    def __init__(self, ctx, pg, key):
        self.ctx = ctx
        self.pg = pg
        self.key = key
        self.marker = f"uh-holder-{uuid.uuid4().hex}"
        ctx.track(self)
        self.proc = subprocess.Popen(
            [
                "docker",
                "exec",
                "-i",
                "-e",
                f"PGAPPNAME={self.marker}",
                pg.name,
                "psql",
                "-XqAt",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                "prefixd",
                "-d",
                "prefixd",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.proc.stdin.write(f"SELECT pg_advisory_lock({self.key});\n")
        self.proc.stdin.flush()
        wait_for(
            "fence holder lock",
            lambda: pg.psql(f"SELECT pg_try_advisory_lock({self.key});", db="prefixd") == "f",
            timeout=10,
        )

    def release(self):
        if self.proc.poll() is None:
            self.pg.psql(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                f"WHERE application_name='{self.marker}' AND pid<>pg_backend_pid();",
                db="postgres",
            )
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)

    def force_close(self):
        self.release()


class CopyFault:
    """Drop one reply on the disposable PostgreSQL loopback connection.

    The second connection is the helper's independent read-back. Keep the
    original backend open in the unknown case, even though the client saw EOF.
    """

    def __init__(self, pg, fault):
        self.port = pg.port
        self.fault = fault
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(25)
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self.listener.getsockname()[1]

    def __exit__(self, *_):
        self.done.set()
        self.listener.close()
        self.thread.join(5)

    def relay(self, client, server, fault=None):
        tail = b""
        while not self.done.is_set():
            for stream in select.select([client, server], [], [], 1)[0]:
                data = stream.recv(65536)
                if not data:
                    return
                if stream is client:
                    if fault == "before" and b"CREATE DATABASE " in tail + data:
                        return
                    if fault == "before":
                        tail = data[-16:]
                    server.sendall(data)
                else:
                    if (
                        fault in ("after", "unknown", "timeout")
                        and b"CREATE DATABASE\x00" in tail + data
                    ):
                        if fault == "timeout":
                            # Wait for the client deadline rather than answering.
                            client.settimeout(20)
                            client.recv(1)
                        return
                    if fault != "before":
                        tail = data[-16:]
                    client.sendall(data)

    def run(self):
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=20) as first:
                with self.listener.accept()[0] as client:
                    self.relay(client, first, self.fault)
                if self.fault != "unknown":
                    first.close()
                with (
                    self.listener.accept()[0] as client,
                    socket.create_connection(("127.0.0.1", self.port), timeout=15) as second,
                ):
                    self.relay(client, second)
        except OSError:
            if not self.done.is_set():
                raise


class ExtraSession:
    def __init__(self, ctx, pg, database="prefixd"):
        self.ctx = ctx
        self.pg = pg
        self.marker = f"uh-session-{uuid.uuid4().hex}"
        ctx.track(self)
        self.proc = subprocess.Popen(
            [
                "docker",
                "exec",
                "-i",
                "-e",
                f"PGAPPNAME={self.marker}",
                pg.name,
                "psql",
                "-XqAt",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                "prefixd",
                "-d",
                database,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.proc.stdin.write("SELECT 1;\n")
        self.proc.stdin.flush()
        wait_for(
            "extra database session",
            lambda: (
                pg.psql(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname='prefixd' "
                    f"AND application_name='{self.marker}';",
                    db="postgres",
                )
                == "1"
            ),
            timeout=10,
        )

    def close(self):
        if self.proc.poll() is None:
            self.pg.psql(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                f"WHERE application_name='{self.marker}' AND pid<>pg_backend_pid();",
                db="postgres",
            )
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)

    force_close = close


class Context:
    def __init__(self, pctl, root):
        self.pctl = pctl
        self.target_name = copy_name(pctl)
        self.root = root
        self.containers = []
        self.active = []
        self.config_dir = root / "config"
        self.config_dir.mkdir(mode=0o700)
        self.rust = None

    def register_container(self, name):
        self.containers.append(name)

    def unregister_container(self, name):
        if name in self.containers:
            self.containers.remove(name)

    def track(self, item):
        self.active.append(item)
        return item

    def write_config(self, lease_seconds=20, mode="enforced", endpoint=None, pop=POP):
        endpoint = endpoint or self.rust.endpoint
        (self.config_dir / "prefixd.yaml").write_text(
            f"""pop: {pop}
mode: {mode}
http:
  listen: "127.0.0.1:0"
  auth:
    mode: none
bgp:
  backend: rustbgpd
  rustbgpd:
    endpoint: "{endpoint}"
    leased_flowspec: true
  local_asn: 64500
  router_id: "192.0.2.1"
  neighbors: []
blackhole:
  lease_seconds: {lease_seconds}
guardrails:
  require_ttl: true
  dst_prefix_minlen: 32
  dst_prefix_maxlen: 32
  max_ports: 5
quotas:
  max_active_per_customer: 20
  max_active_per_pop: 200
  max_active_global: 500
  max_new_per_minute: 30
timers:
  default_ttl_seconds: 120
  min_ttl_seconds: 30
  max_ttl_seconds: 1800
  reconciliation_interval_seconds: 30
storage:
  connection_string: "postgres://prefixd:unused@127.0.0.1:1/prefixd"
observability:
  log_format: pretty
  log_level: info
"""
        )
        files = list(self.config_dir.iterdir())
        require(files == [self.config_dir / "prefixd.yaml"], f"config dir has extras: {files}")

    def env(self, pg):
        env = os.environ.copy()
        env["PREFIXD_CONFIG_DIR"] = str(self.config_dir)
        env["DATABASE_URL"] = f"postgres://prefixd:{pg.password}@127.0.0.1:{pg.port}/prefixd"
        return env

    def helper(self, env, command="hold"):
        helper = Helper(self.pctl, env, command)
        self.active.append(helper)
        return helper

    def start(
        self,
        pg,
        owner,
        lease_seconds,
        generation,
        latest_offset_ms=None,
        lease_none=False,
        owner_for_request=None,
        generation_for_request=None,
        latest_ms=None,
        pop=POP,
        port=None,
    ):
        self.write_config(lease_seconds=lease_seconds, pop=pop)
        env = self.env(pg)
        if port is not None:
            env["DATABASE_URL"] = (
                f"postgres://prefixd:{pg.password}@127.0.0.1:{port}/prefixd?sslmode=disable"
            )
        helper = self.helper(env)
        if latest_ms is None:
            offset = (
                latest_offset_ms
                if latest_offset_ms is not None
                else (230_000 if lease_seconds <= 20 else 280_000)
            )
            latest_ms = int(time.time() * 1000) + offset
        lease = None
        if not lease_none:
            gen = generation_for_request or generation
            lease = {
                "seconds": lease_seconds,
                "incarnation": int(gen["incarnation"]),
                "sequence": int(gen["sequence"]),
                "latest_ms": int(latest_ms),
            }
        request = {
            "owner": owner_for_request or owner,
            "lease": lease,
            "copy_ms": 5000,
            "migration_ms": 5000,
        }
        helper.send(json.dumps(request))
        return helper, int(latest_ms)

    def cleanup_test(self):
        for item in reversed(self.active):
            with contextlib.suppress(Exception):
                item.force_close()
        self.active.clear()

    def cleanup(self):
        self.cleanup_test()
        for name in list(self.containers):
            docker("unpause", name, timeout=10, check=False)
            docker("rm", "-fv", name, timeout=30, check=False)
        self.containers.clear()


def assert_fence_free(pg, owner, timeout=10):
    key = fence_key(owner)
    wait_for(
        "fence free",
        lambda: pg.psql(f"SELECT pg_try_advisory_lock({key});") == "t",
        timeout=timeout,
    )


def assert_no_secret(helper, pg):
    text = helper.stdout_text() + "\n" + helper.stderr_text()
    require(pg.password not in text, "database password appeared in helper output")


def assert_copy_complete(pg):
    target = pg.ctx.target_name
    require(pg.database_exists(target) == "1", "backup database missing")
    source = pg.psql("SELECT count(*) FROM mitigations;")
    copied = pg.psql("SELECT count(*) FROM mitigations;", db=target)
    require(source == copied, f"mitigation rows differ: {source} vs {copied}")
    expected = ",".join(f"{version}:{name}" for version, name in MIGRATION_ROWS)
    actual = pg.psql(
        "SELECT string_agg(version::text || ':' || name, ',' ORDER BY version) "
        "FROM schema_migrations;",
        db=target,
    )
    require(actual == expected, "backup schema_migrations differs from migrations")


def run_tests(ctx):
    target = ctx.target_name
    failures = []
    passed = []

    def run(name, fn):
        started = time.monotonic()
        try:
            fn()
        except Exception as error:
            failures.append((name, error))
            print(f"FAIL {name}: {error}", flush=True)
        else:
            passed.append(name)
            print(f"PASS {name} ({time.monotonic() - started:.2f}s)", flush=True)
        finally:
            ctx.cleanup_test()

    owner = controller_owner(POP, TARGET_ID)

    def test_prepare_speaker_only():
        gen = ctx.rust.reset_lease(owner, 60)
        ctx.write_config(lease_seconds=20)
        env = os.environ.copy()
        env["PREFIXD_CONFIG_DIR"] = str(ctx.config_dir)
        env["DATABASE_URL"] = "postgres://prefixd:unwanted@127.0.0.1:1/prefixd"
        helper = ctx.helper(env, "prepare")
        request = {
            "owner": owner,
            "lease": {
                "seconds": 20,
                "incarnation": gen["incarnation"],
                "sequence": gen["sequence"],
                "latest_ms": int(time.time() * 1000) + 230_000,
            },
            "copy_ms": 5000,
            "migration_ms": 5000,
        }
        helper.send(json.dumps(request))
        helper.expect("prepared", exact=True)
        require(helper.expect_exit(10) == 0, f"prepare failed: {helper.stderr_text()}")
        require(
            not any(line in ("waiting", "fenced") for line in helper.out),
            f"prepare printed hold state: {helper.out}",
        )
        before = ctx.rust.lease(owner)
        require(before and before["remaining_ms"] > 30_000, "prepare changed lease unexpectedly")

    def test_dry_run_config_refused():
        gen = ctx.rust.reset_lease(owner, 60)
        ctx.write_config(lease_seconds=20, mode="dry-run")
        env = os.environ.copy()
        env["PREFIXD_CONFIG_DIR"] = str(ctx.config_dir)
        helper = ctx.helper(env)
        helper.send(
            json.dumps(
                {
                    "owner": owner,
                    "lease": {
                        "seconds": 20,
                        "incarnation": gen["incarnation"],
                        "sequence": gen["sequence"],
                        "latest_ms": int(time.time() * 1000) + 230_000,
                    },
                    "copy_ms": 5000,
                    "migration_ms": 5000,
                }
            )
        )
        code = helper.expect_exit(10)
        require(code == 1, f"dry-run config exit {code}")
        require(
            "upgrade configuration mismatch" in helper.stderr_text(),
            f"missing configuration refusal: {helper.stderr_text()}",
        )
        require("waiting" not in helper.out, "dry-run reached waiting")

    def test_latest_over_budget_refused():
        gen = ctx.rust.reset_lease(owner, 60)
        ctx.write_config(lease_seconds=20)
        env = os.environ.copy()
        env["PREFIXD_CONFIG_DIR"] = str(ctx.config_dir)
        env["DATABASE_URL"] = "postgres://prefixd:unwanted@127.0.0.1:1/prefixd"
        helper = ctx.helper(env)
        helper.send(
            json.dumps(
                {
                    "owner": owner,
                    "lease": {
                        "seconds": 20,
                        "incarnation": gen["incarnation"],
                        "sequence": gen["sequence"],
                        "latest_ms": int(time.time() * 1000) + (240 + 20 + 20) * 1000,
                    },
                    "copy_ms": 5000,
                    "migration_ms": 5000,
                }
            )
        )
        code = helper.expect_exit(10)
        require(code == 1, f"over-budget exit {code}")
        require(
            "upgrade hold window expired" in helper.stderr_text(),
            f"missing window refusal: {helper.stderr_text()}",
        )
        require("waiting" not in helper.out, "expired window reached waiting")

    run("prepare_speaker_only", test_prepare_speaker_only)
    run("dry_run_config_refused", test_dry_run_config_refused)
    run("latest_over_budget_refused", test_latest_over_budget_refused)

    def major_tests(pg):
        def test_happy_release_ready():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, latest = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            require(required >= 2 * GIB, f"required space too small: {required}")
            require(pg.database_exists(target) == "0", "copy exists before copied")
            require(
                pg.psql(f"SELECT pg_try_advisory_lock({fence_key(owner)});") == "f",
                "helper does not hold fence at space prompt",
            )
            end_ms, entry = ctx.rust.deadline_ms(owner)
            require(end_ms <= latest, f"lease end {end_ms} over latest {latest}")
            require(
                end_ms >= latest - 15_000, f"lease not extended to latest: {end_ms} vs {latest}"
            )
            helper.send(f"space {required}")
            helper.expect("copied", exact=True)
            assert_copy_complete(pg)
            helper.send("release")
            helper.expect("released", exact=True)
            require(helper.proc.poll() is None, "leased helper exited on release")
            assert_fence_free(pg, owner)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, f"ready failed: {helper.stderr_text()}")
            require(
                ctx.rust.lease(owner)["generation"] == entry["generation"],
                "lease generation changed",
            )
            assert_no_secret(helper, pg)

        def test_unleased_release_exits():
            unleased_owner = controller_owner(UNLEASED_POP, UNLEASED_TARGET)
            require(
                ctx.rust.lease(unleased_owner) is None, "unleased fixture owner has a speaker lease"
            )
            pg.reset(leased=0, pop=UNLEASED_POP, target_id=UNLEASED_TARGET)
            helper, _ = ctx.start(pg, unleased_owner, 20, None, lease_none=True, pop=UNLEASED_POP)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            helper.send(f"space {required}")
            helper.expect("copied", exact=True)
            assert_copy_complete(pg)
            helper.send("release")
            helper.expect("released", exact=True)
            code = helper.expect_exit(10)
            require(code == 0, f"unleased release exit {code}: {helper.stderr_text()}")
            assert_fence_free(pg, unleased_owner)
            assert_no_secret(helper, pg)

        def test_eof_closes_fence():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            helper.send(f"space {required}")
            helper.expect("copied", exact=True)
            helper.close_stdin()
            code = helper.expect_exit(10)
            require(code == 0, f"EOF exit {code}: {helper.stderr_text()}")
            assert_fence_free(pg, owner)
            require(pg.database_exists(target) == "1", "copy missing after EOF")

        def test_running_controller_waits_then_takeover():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            holder = FenceHolder(ctx, pg, fence_key(owner))
            before_end, _ = ctx.rust.deadline_ms(owner)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            # While the controller fence is held nothing may change.
            require(helper.out == ["waiting"], f"helper advanced while fenced: {helper.out}")
            require(pg.database_exists(target) == "0", "copy while controller runs")
            after_end, _ = ctx.rust.deadline_ms(owner)
            require(
                abs(after_end - before_end) < 2000,
                f"lease changed while waiting: {before_end} -> {after_end}",
            )
            holder.release()
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            helper.send(f"space {required}")
            helper.expect("copied", exact=True)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            assert_fence_free(pg, owner)

        def test_process_kill_frees_fence():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            helper.expect_space()
            helper.kill()
            assert_fence_free(pg, owner)
            require(pg.database_exists(target) == "0", "killed helper left a copy")

        def test_latest_bound():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, latest = ctx.start(pg, owner, 20, gen, latest_offset_ms=120_000)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            end_ms, entry = ctx.rust.deadline_ms(owner)
            require(end_ms <= latest, f"renewal past latest: {end_ms} > {latest}")
            require(end_ms >= latest - 15_000, f"renewal fell short: {end_ms} vs {latest}")
            helper.send(f"space {required}")
            helper.expect("copied", exact=True)
            helper.send("release")
            helper.expect("released", exact=True)
            end_now, _ = ctx.rust.deadline_ms(owner)
            require(end_now <= latest, f"watching renewal past latest: {end_now} > {latest}")
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            require(
                ctx.rust.lease(owner)["generation"] == entry["generation"],
                "lease generation changed",
            )

        def test_longer_lease_stays():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 180)
            seed_end, _ = ctx.rust.deadline_ms(owner)
            helper, _latest = ctx.start(pg, owner, 20, gen, latest_offset_ms=120_000)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            end_ms, entry = ctx.rust.deadline_ms(owner)
            require(
                end_ms > seed_end - 5000, f"helper shortened a longer lease: {seed_end} -> {end_ms}"
            )
            require(
                entry["remaining_ms"] > 150_000,
                f"longer lease was cut: remaining {entry['remaining_ms']} ms",
            )
            helper.send(f"space {required}")
            helper.expect("copied", exact=True)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())

        def test_late_old_renewal_repaired():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, latest = ctx.start(pg, owner, 60, gen, latest_offset_ms=280_000)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            seed_end, _ = ctx.rust.deadline_ms(owner)
            require(seed_end <= latest, "initial lease past latest")
            require(seed_end > latest - 15_000, "initial lease not extended")
            helper.send(f"space {required}")
            helper.expect("copied", exact=True)
            helper.send("release")
            helper.expect("released", exact=True)
            # A late old-process renewal shortens the live lease to 60 s.
            ctx.rust.renew(owner, gen, 60)
            cut_at = time.monotonic()
            _cut_end, cut_entry = ctx.rust.deadline_ms(owner)
            require(
                cut_entry["remaining_ms"] <= 65_000, f"old renewal did not cut lease: {cut_entry}"
            )
            wait_for(
                "lease repaired after late old renewal",
                lambda: ctx.rust.deadline_ms(owner)[1]["remaining_ms"] > 120_000,
                timeout=6.0,
                interval=0.05,
            )
            elapsed = time.monotonic() - cut_at
            require(elapsed <= 4.5, f"lease repair took {elapsed:.2f}s")
            repaired_end, repaired = ctx.rust.deadline_ms(owner)
            require(repaired_end <= latest, f"repair past latest: {repaired_end} > {latest}")
            require(repaired["generation"] == cut_entry["generation"], "repair changed generation")
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())

        def test_owner_mismatch_input():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            before_end, _ = ctx.rust.deadline_ms(owner)
            fake = "prefixd.other.0123456789abcdef"
            helper, _ = ctx.start(
                pg, owner, 20, gen, owner_for_request=fake, generation_for_request=gen
            )
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            code = helper.expect_exit(10)
            require(code == 1, f"owner mismatch exit {code}")
            require(
                "owner mismatch or changed leased intent" in helper.stderr_text(),
                f"missing owner refusal: {helper.stderr_text()}",
            )
            require("space" not in helper.stdout_text(), "space printed after owner mismatch")
            require(pg.database_exists(target) == "0", "copy exists after owner mismatch")
            assert_fence_free(pg, owner)
            after_end, _ = ctx.rust.deadline_ms(owner)
            require(abs(after_end - before_end) < 2000, "owner mismatch renewed lease")

        def test_leased_intent_and_row_owner():
            cases = [
                ("null lease with leased row", None, None),
                ("leased lease without rows", 0, None),
                ("row owned by another owner", 1, "prefixd.drill.foreign0000000000"),
            ]
            for label, leased, row_owner in cases:
                gen = ctx.rust.reset_lease(owner, 60) if leased is not None else None
                pg.reset(leased=0 if leased == 0 else 1, row_owner=row_owner)
                if leased is None:
                    helper, _ = ctx.start(pg, owner, 20, None, lease_none=True)
                else:
                    if leased == 0:
                        gen = ctx.rust.reset_lease(owner, 60)
                    helper, _ = ctx.start(pg, owner, 20, gen)
                helper.expect("waiting", exact=True)
                helper.expect("fenced", exact=True)
                code = helper.expect_exit(10)
                require(code == 1, f"{label}: exit {code}")
                require(
                    "owner mismatch or changed leased intent" in helper.stderr_text(),
                    f"{label}: wrong stderr {helper.stderr_text()}",
                )
                require(pg.database_exists(target) == "0", f"{label}: copy exists")
                assert_fence_free(pg, owner)
                ctx.cleanup_test()

        def test_another_generation():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            before_end, entry = ctx.rust.deadline_ms(owner)
            wrong = {"incarnation": gen["incarnation"], "sequence": gen["sequence"] + 1}
            helper, _ = ctx.start(pg, owner, 20, gen, generation_for_request=wrong)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            code = helper.expect_exit(10)
            require(code == 1, f"wrong generation exit {code}")
            require(
                "lease unavailable" in helper.stderr_text(),
                f"missing lease refusal: {helper.stderr_text()}",
            )
            require("space" not in helper.stdout_text(), "space printed for wrong generation")
            require(pg.database_exists(target) == "0", "copy exists after wrong generation")
            assert_fence_free(pg, owner)
            after_end, after = ctx.rust.deadline_ms(owner)
            require(abs(after_end - before_end) < 2000, "wrong generation changed lease")
            require(after["generation"] == entry["generation"], "generation changed")

        def test_silent_speaker():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            holder = FenceHolder(ctx, pg, fence_key(owner))
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            ctx.rust.pause()
            try:
                holder.release()
                helper.expect("fenced", exact=True)
                code = helper.expect_exit(12)
            finally:
                ctx.rust.unpause()
            require(code == 1, f"silent speaker exit {code}")
            require(
                "lease unavailable" in helper.stderr_text(),
                f"missing silent-speaker refusal: {helper.stderr_text()}",
            )
            require(pg.database_exists(target) == "0", "copy exists with silent speaker")
            assert_fence_free(pg, owner)

        def insert_withdrawal():
            pg.psql(
                "INSERT INTO withdrawal_requests(operation_id,mitigation_id,pop,nlri_hash,"
                "rule_json,mitigation_updated_at,terminal_status,actor_type,actor,reason,"
                "requested_at,speaker_delete_required) SELECT gen_random_uuid(), mitigation_id,"
                "'drill','','{}',updated_at,'withdrawn','operator','test','pending',now(),true "
                "FROM mitigations WHERE scope_hash='leased-0';"
            )

        def test_recheck():
            for change in ("withdrawal", "growth"):
                pg.reset(leased=1)
                gen = ctx.rust.reset_lease(owner, 60)
                helper, _ = ctx.start(pg, owner, 20, gen)
                required = helper.expect_space()
                if change == "withdrawal":
                    insert_withdrawal()
                    reason = "pending withdrawal"
                else:
                    pg.psql("CREATE TABLE new_rows AS SELECT generate_series(1, 100000) AS i;")
                    reason = "insufficient space"
                helper.send(f"space {required}")
                require(helper.expect_exit(10) == 1, f"stale guard accepted {change}")
                require(reason in helper.stderr_text(), helper.stderr_text())
                require(pg.database_exists(target) == "0", f"copy after {change}")
                assert_fence_free(pg, owner)
                ctx.cleanup_test()

        def test_pending_withdrawal():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            insert_withdrawal()
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            code = helper.expect_exit(10)
            require(code == 1, f"pending withdrawal exit {code}")
            require(
                "pending withdrawal" in helper.stderr_text(),
                f"missing withdrawal refusal: {helper.stderr_text()}",
            )
            require("space" not in helper.stdout_text(), "space after pending withdrawal")
            require(pg.database_exists(target) == "0", "copy after pending withdrawal")
            assert_fence_free(pg, owner)

        def test_enforced_diversion_and_dry_run_control():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            pg.psql(
                "INSERT INTO scrubber_diversions(id,pop,victim,customer_id,profile_id,"
                "profile_revision,admission_revision,status,created_at,snapshot_json) VALUES "
                "(gen_random_uuid(),'drill','203.0.113.50','c','p','r',1,'active',now(),"
                "'{\"dry_run\":false}');"
            )
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            code = helper.expect_exit(10)
            require(code == 1, f"diversion exit {code}")
            require(
                "enforced diversion" in helper.stderr_text(),
                f"missing diversion refusal: {helper.stderr_text()}",
            )
            require(pg.database_exists(target) == "0", "copy after diversion")
            assert_fence_free(pg, owner)
            ctx.cleanup_test()
            pg.psql("UPDATE scrubber_diversions SET snapshot_json='{\"dry_run\":true}';")
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            helper.send(f"space {required}")
            helper.expect("copied", exact=True)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            require(pg.database_exists(target) == "1", "dry-run diversion blocked copy")

        def test_insufficient_space_and_boundary():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            helper.send("space 0")
            code = helper.expect_exit(10)
            require(code == 1, f"insufficient space exit {code}")
            require(
                "insufficient space" in helper.stderr_text(),
                f"missing insufficient-space error: {helper.stderr_text()}",
            )
            require("copied" not in helper.out, "copied printed without space")
            require(pg.database_exists(target) == "0", "copy made without space")
            assert_fence_free(pg, owner)
            ctx.cleanup_test()
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            helper.send(f"space {required}")
            helper.expect("copied", exact=True)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            assert_copy_complete(pg)

        def test_unclear_copy(fault, expected):
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            with CopyFault(pg, fault) as port:
                helper, _ = ctx.start(pg, owner, 20, gen, port=port)
                required = helper.expect_space()
                helper.send(f"space {required}")
                require(helper.expect_exit(25) == 1, "lost fence reported success")
                require(helper.out[-1] == expected, f"{fault}: {helper.out} {helper.stderr_text()}")
                stderr = helper.stderr_text()
                require("recovering" not in stderr and "bytes free" not in stderr, stderr)
                require("released" not in helper.out, "lost session handed off")
                if fault == "unknown":
                    require("do not start" in stderr and "rerun" in stderr, stderr)
                elif fault == "timeout":
                    require("timed out" in stderr, stderr)
                else:
                    require("connection lost" in stderr, stderr)
                assert_no_secret(helper, pg)
            assert_fence_free(pg, owner)
            if fault == "before":
                require(pg.database_exists(target) == "0", "late copy after not copied")
            else:
                assert_copy_complete(pg)

        def test_extra_session_during_copy_and_control():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            session = ExtraSession(ctx, pg)
            try:
                helper.send(f"space {required}")
                code = helper.expect_exit(20)
            finally:
                session.close()
            require(code == 1, f"extra session exit {code}")
            require(
                "database busy" in helper.stderr_text()
                and "not copied" in helper.out
                and "recovering" not in helper.stderr_text()
                and "bytes free" not in helper.stderr_text(),
                f"missing busy refusal: {helper.stderr_text()}",
            )
            require("copied" not in helper.out, "copied with another session")
            require(pg.database_exists(target) == "0", "copy with another session")
            assert_fence_free(pg, owner)
            ctx.cleanup_test()
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            helper.send(f"space {required}")
            helper.expect("copied", exact=True)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            assert_copy_complete(pg)

        def test_full_tmpfs_before_and_negative_control():
            small = Postgres(ctx, pg.major, pick_image(PG_IMAGES[pg.major]), 128)
            try:
                small.reset(leased=1)
                gen = ctx.rust.reset_lease(owner, 60)
                helper, _ = ctx.start(small, owner, 20, gen)
                helper.expect("waiting", exact=True)
                helper.expect("fenced", exact=True)
                required = helper.expect_space()
                actual_free = small.df_free("/pgdata")
                require(
                    actual_free < required,
                    f"tmpfs unexpectedly large: free {actual_free} required {required}",
                )
                helper.send(f"space {actual_free}")
                code = helper.expect_exit(10)
                require(code == 1, f"real tmpfs pre-copy exit {code}")
                require(
                    "insufficient space" in helper.stderr_text(),
                    f"missing pre-copy refusal: {helper.stderr_text()}",
                )
                require(small.database_exists(target) == "0", "copy made on full tmpfs")
                assert_fence_free(small, owner)
                ctx.cleanup_test()
                gen = ctx.rust.reset_lease(owner, 60)
                helper, _ = ctx.start(small, owner, 20, gen)
                helper.expect("waiting", exact=True)
                helper.expect("fenced", exact=True)
                required = helper.expect_space()
                helper.send(f"space {required}")
                helper.expect("copied", exact=True)
                helper.send("ready")
                require(helper.expect_exit(10) == 0, helper.stderr_text())
                assert_copy_complete(small)
            finally:
                small.cleanup()

        def test_full_tmpfs_during_copy():
            small = Postgres(ctx, pg.major, pick_image(PG_IMAGES[pg.major]), 128)
            try:
                small.reset(leased=1)
                small.psql(
                    "CREATE TABLE hold_fill(data text);"
                    "ALTER TABLE hold_fill ALTER COLUMN data SET STORAGE EXTERNAL;"
                )
                for _ in range(100):
                    free = small.df_free("/pgdata")
                    db = int(small.psql("SELECT pg_database_size('prefixd');"))
                    if free <= 6 * 1024 * 1024 or free + 3 * 1024 * 1024 <= db:
                        break
                    small.psql(
                        "INSERT INTO hold_fill SELECT repeat('x', 20000) "
                        "FROM generate_series(1, 50);"
                    )
                free = small.df_free("/pgdata")
                db = int(small.psql("SELECT pg_database_size('prefixd');"))
                require(free <= db, f"could not fill tmpfs enough: db={db} free={free}")
                gen = ctx.rust.reset_lease(owner, 60)
                helper, _ = ctx.start(small, owner, 20, gen)
                helper.expect("waiting", exact=True)
                helper.expect("fenced", exact=True)
                required = helper.expect_space()
                helper.send(f"space {required + 20 * GIB}")
                needed = helper.expect_space(25)
                actual = small.df_free()
                helper.send(f"space {actual}")
                code = helper.expect_exit(25)
                require(code == 1, f"full-during exit {code}")
                stderr = helper.stderr_text()
                require("disk full" in stderr or "the database is recovering" in stderr, stderr)
                require("not copied" in helper.out or "unknown" in helper.out, helper.out)
                require(f"{actual} bytes free, {needed} bytes needed" in stderr, stderr)
                require(f"free at least {needed - actual} more bytes" in stderr, stderr)
                require("copied" not in helper.out, "copied despite full tmpfs")
                assert_fence_free(small, owner)
                require(small.database_exists(target) == "0", "partial copy database remained")
            finally:
                small.cleanup()

        def test_extra_rights_and_owner_refused_last():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            pg.psql("CREATE ROLE uh_extra_owner;", db="postgres")
            pg.psql("ALTER DATABASE prefixd OWNER TO uh_extra_owner;", db="postgres")
            try:
                helper, _ = ctx.start(pg, owner, 20, gen)
                helper.expect("waiting", exact=True)
                helper.expect("fenced", exact=True)
                code = helper.expect_exit(10)
                require(code == 1, f"other db owner exit {code}")
                require(
                    "database not eligible for upgrade" in helper.stderr_text(),
                    f"missing eligibility refusal: {helper.stderr_text()}",
                )
            finally:
                pg.psql("ALTER DATABASE prefixd OWNER TO prefixd;", db="postgres")
                pg.psql("DROP ROLE uh_extra_owner;", db="postgres")
            assert_fence_free(pg, owner)
            ctx.cleanup_test()
            gen = ctx.rust.reset_lease(owner, 60)
            pg.psql("REVOKE CONNECT ON DATABASE prefixd FROM PUBLIC;", db="postgres")
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            helper.expect("fenced", exact=True)
            code = helper.expect_exit(10)
            require(code == 1, f"extra db right exit {code}")
            require(
                "database not eligible for upgrade" in helper.stderr_text(),
                f"missing right refusal: {helper.stderr_text()}",
            )
            require(pg.database_exists(target) == "0", "copy with extra rights")
            assert_fence_free(pg, owner)

        return [
            ("hold_happy_release_ready", test_happy_release_ready),
            ("hold_unleased_release_exits", test_unleased_release_exits),
            ("hold_eof_closes_fence", test_eof_closes_fence),
            ("hold_waiting_controller_then_takeover", test_running_controller_waits_then_takeover),
            ("hold_process_kill_frees_fence", test_process_kill_frees_fence),
            ("hold_latest_bound", test_latest_bound),
            ("hold_longer_lease_stays", test_longer_lease_stays),
            ("hold_late_old_renewal_repaired", test_late_old_renewal_repaired),
            ("hold_owner_mismatch_input", test_owner_mismatch_input),
            ("hold_leased_intent_and_row_owner", test_leased_intent_and_row_owner),
            ("hold_another_generation", test_another_generation),
            ("hold_silent_speaker", test_silent_speaker),
            ("hold_pending_withdrawal", test_pending_withdrawal),
            ("hold_recheck", test_recheck),
            ("lost_before_create", lambda: test_unclear_copy("before", "not copied")),
            ("lost_after_commit", lambda: test_unclear_copy("after", "copied")),
            ("timeout_after_commit", lambda: test_unclear_copy("timeout", "copied")),
            ("backend_still_present", lambda: test_unclear_copy("unknown", "unknown")),
            (
                "hold_enforced_diversion_and_dry_run_control",
                test_enforced_diversion_and_dry_run_control,
            ),
            ("hold_insufficient_space_and_boundary", test_insufficient_space_and_boundary),
            (
                "hold_extra_session_during_copy_and_control",
                test_extra_session_during_copy_and_control,
            ),
            ("full_tmpfs_before_and_negative_control", test_full_tmpfs_before_and_negative_control),
            ("full_tmpfs_during_copy", test_full_tmpfs_during_copy),
            ("database_extra_rights_and_owner_refused", test_extra_rights_and_owner_refused_last),
        ]

    for major in ("16", "18"):
        pg = Postgres(ctx, major, pick_image(PG_IMAGES[major]), None)
        try:
            for name, fn in major_tests(pg):
                run(f"pg{major}_{name}", fn)
        finally:
            pg.cleanup()

    return passed, failures


def main():
    if len(sys.argv) != 2:
        print("usage: test-upgrade-helper.py <path-to-prefixdctl>", file=sys.stderr)
        return 2
    pctl = Path(sys.argv[1]).resolve()
    if not pctl.is_file():
        print(f"prefixdctl not found: {pctl}", file=sys.stderr)
        return 2
    require(
        controller_owner("fra1", "00000000-0000-4000-8000-000000000001")
        == "prefixd.fra1.6bec5166e567c666",
        "owner derivation mismatch",
    )
    with tempfile.TemporaryDirectory(prefix="prefixd-uh-") as folder:
        ctx = Context(pctl, Path(folder))
        try:
            ctx.rust = Rustbgpd(ctx, pick_image([RUSTBGPD]))
            passed, failures = run_tests(ctx)
        finally:
            ctx.cleanup()
        print(f"\n{len(passed)} passed, {len(failures)} failed", flush=True)
        for name, error in failures:
            print(f"FAILED {name}: {error}", flush=True)
        return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
