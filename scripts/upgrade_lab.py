"""Shared command, timing, PostgreSQL and speaker fixtures for upgrade drills."""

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
import threading
import time
import uuid
from pathlib import Path


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def boot_ms():
    return int(float(Path("/proc/uptime").read_text().split()[0]) * 1000)


def clean_env(extra=None, path_prefix=None):
    env = {}
    for key in (
        "HOME",
        "PATH",
        "TMPDIR",
        "XDG_RUNTIME_DIR",
        "USER",
        "LANG",
        "LC_ALL",
        "TERM",
    ):
        if key in os.environ:
            env[key] = os.environ[key]
    env.setdefault("TERM", "xterm")
    if path_prefix:
        env["PATH"] = str(path_prefix) + os.pathsep + env.get("PATH", "/usr/bin:/bin")
    if extra:
        env.update(extra)
    return env


def run(args, cwd=None, env=None, timeout=120, input=None, check=True, text=True):
    result = subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        env=env,
        input=input,
        capture_output=True,
        text=text,
        timeout=timeout,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {args[:6]}...\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def docker(*args, input=None, timeout=120, check=True, env=None, text=True):
    if env is None:
        env = clean_env()
    return run(["docker", *args], env=env, timeout=timeout, input=input, check=check, text=text)


def wait_for(description, predicate, timeout=60, interval=0.05):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except AssertionError:
            raise
        except Exception as error:  # transient state during startup or stop
            last = error
        time.sleep(interval)
    raise AssertionError(f"timeout waiting for {description}" + (f": {last}" if last else ""))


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


def boot_id():
    value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(value, "empty kernel boot_id")
    return value


def copy_name(binary):
    result = subprocess.check_output([binary, "-f", "json", "version"], text=True, timeout=10)
    name = "prefixd_before_" + re.sub("[^a-zA-Z0-9]", "_", json.loads(result)["version"])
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

    def send(self, *lines):
        require(not self.stdin_closed and self.proc.stdin is not None, "stdin closed")
        try:
            self.proc.stdin.write("\n".join(lines) + "\n")
            self.proc.stdin.flush()
        except BrokenPipeError:
            pass

    def request(self, owner, seconds, gen, *, latest=None, boot=None):
        lease = None
        if gen is not None:
            lease = {
                "seconds": seconds,
                "incarnation": int(gen["incarnation"]),
                "sequence": int(gen["sequence"]),
            }
            if latest is not None:
                lease.update(latest_boot_ms=int(latest), boot_id=boot or boot_id())
        self.send(
            json.dumps({"owner": owner, "lease": lease, "copy_ms": 5000, "migration_ms": 5000})
        )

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

    def fenced(self):
        self.expect("waiting", exact=True)
        self.expect("fenced", exact=True)

    def accept_copy(self, required):
        self.send(f"space {required}")
        self.expect("copy ready", exact=True)
        self.send("copy")
        self.expect("copied", exact=True)

    def release(self):
        self.send("release")
        self.expect("released", exact=True)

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
        entry = self.lease(owner)
        require(entry, "speaker has no lease for owner")
        return boot_ms() + entry["remaining_ms"], entry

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

    def database_oid(self, name):
        return self.psql(f"SELECT oid FROM pg_database WHERE datname='{name}';", db="postgres")

    def create_copy(self):
        self.psql(
            f'CREATE DATABASE "{self.ctx.target_name}" TEMPLATE prefixd;',
            db="postgres",
            timeout=60,
        )

    def terminate_helper(self):
        pids = self.psql(
            "SELECT coalesce(string_agg(pid::text, ','), '') FROM pg_stat_activity "
            "WHERE datname='prefixd' AND usename='prefixd' AND pid<>pg_backend_pid() "
            "AND backend_type='client backend' AND application_name NOT LIKE 'uh-%';",
            db="postgres",
        )
        require(pids, "helper database session not found")
        return self.psql(
            f"SELECT pg_terminate_backend(unnest(ARRAY[{pids}]::int[]));", db="postgres"
        )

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

    Only the first session creates the copy. Let fence probes and catalog
    read-back run independently, even while the first reply is withheld.
    """

    def __init__(self, pg, fault):
        self.port = pg.port
        self.fault = fault
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.listener.settimeout(0.5)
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

    def connection(self, client, fault):
        with socket.create_connection(("127.0.0.1", self.port), timeout=20) as server:
            with client, contextlib.suppress(ConnectionError):
                self.relay(client, server, fault)
            if fault == "unknown":
                # Client saw EOF but the original backend is still present.
                self.done.wait(25)

    def run(self):
        connections = []
        try:
            while not self.done.is_set():
                try:
                    client, _ = self.listener.accept()
                except TimeoutError:
                    continue
                fault = None if connections else self.fault
                thread = threading.Thread(target=self.connection, args=(client, fault), daemon=True)
                connections.append(thread)
                thread.start()
        except OSError:
            if not self.done.is_set():
                raise
        finally:
            for thread in connections:
                thread.join(timeout=2)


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
        latest_boot_ms=None,
        lease_none=False,
        owner_for_request=None,
        generation_for_request=None,
        boot_id_for_request=None,
        pop=POP,
        port=None,
        command="hold",
    ):
        self.write_config(lease_seconds=lease_seconds, pop=pop)
        env = self.env(pg)
        if port is not None:
            env["DATABASE_URL"] = (
                f"postgres://prefixd:{pg.password}@127.0.0.1:{port}/prefixd?sslmode=disable"
            )
        helper = self.helper(env, command)
        offset = (
            latest_offset_ms
            if latest_offset_ms is not None
            else (230_000 if lease_seconds <= 20 else 280_000)
        )
        if latest_boot_ms is None:
            latest_boot_ms = boot_ms() + offset
        helper.request(
            owner_for_request or owner,
            lease_seconds,
            None if lease_none else (generation_for_request or generation),
            latest=latest_boot_ms,
            boot=boot_id_for_request,
        )
        return helper, int(latest_boot_ms)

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
