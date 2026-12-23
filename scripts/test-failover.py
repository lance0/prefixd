#!/usr/bin/env python3
"""Opt-in, local active/standby drill. See docs/how-to/failover-and-backup.md."""

import http.client
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEASE = 18
INTERVAL = 2
PORTS = {"a": 21000, "b": 21001}
KEEP = "203.0.113.10/32"
REMOVE = "203.0.113.11/32"


def command(*args, cwd=ROOT, data=None):
    result = subprocess.run(args, cwd=cwd, input=data, capture_output=True, timeout=60)
    if result.returncode:
        raise RuntimeError(f"{args}: {result.stderr.decode()}")
    return result.stdout


class Failover(unittest.TestCase):
    def compose(self, *args, data=None):
        return command(
            "docker",
            "compose",
            "-p",
            self.project,
            "-f",
            "compose.json",
            *args,
            cwd=self.root,
            data=data,
        )

    def setUp(self):
        self.project = "prefixd-failover-" + uuid.uuid4().hex[:10]
        print(self.project, flush=True)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        runtime = self.root / "runtime"
        runtime.mkdir(mode=0o700)
        config = self.root / "config"
        config.mkdir()
        for name in ("inventory.yaml", "playbooks.yaml"):
            shutil.copyfile(ROOT / "configs" / name, config / name)
        socket = "/run/rustbgpd/grpc.sock"
        (self.root / "speaker.toml").write_text(f"""config_epoch = 2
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
""")
        password = uuid.uuid4().hex
        settings = {
            "pop": "drill",
            "mode": "enforced",
            "http": {"listen": "0.0.0.0:8080", "auth": {"mode": "none"}},
            "bgp": {
                "backend": "rustbgpd",
                "local_asn": 64500,
                "router_id": "192.0.2.1",
                "neighbors": [],
                "rustbgpd": {"endpoint": f"unix://{socket}", "leased_flowspec": True},
            },
            "blackhole": {"lease_seconds": LEASE},
            "guardrails": {
                "require_ttl": True,
                "dst_prefix_minlen": 32,
                "dst_prefix_maxlen": 32,
                "max_ports": 5,
            },
            "quotas": {
                "max_active_per_customer": 20,
                "max_active_per_pop": 200,
                "max_active_global": 500,
                "max_new_per_minute": 30,
            },
            "timers": {
                "default_ttl_seconds": 120,
                "min_ttl_seconds": 30,
                "max_ttl_seconds": 1800,
                "reconciliation_interval_seconds": INTERVAL,
            },
            "storage": {"connection_string": f"postgres://prefixd:{password}@writer/prefixd"},
            "observability": {"log_format": "json", "log_level": "info"},
        }
        (config / "prefixd.yaml").write_text(json.dumps(settings))
        user = f"{os.getuid()}:{os.getgid()}"
        pg = "postgres:16.16-alpine"
        services = {
            "db": {
                "image": pg,
                "environment": {"POSTGRES_USER": "prefixd", "POSTGRES_PASSWORD": password},
                "networks": {"default": {"aliases": ["writer"]}, "replication": {}},
            },
            "replica": {
                "image": pg,
                "networks": ["replication"],
                "user": "postgres",
                "environment": {"PGPASSWORD": password},
                "entrypoint": [
                    "sh",
                    "-ec",
                    'pg_basebackup -h db -U prefixd -D "$$PGDATA/data" -R -X stream -c fast; '
                    'exec postgres -D "$$PGDATA/data"',
                ],
            },
            "speaker": {
                "image": "ghcr.io/lance0/rustbgpd:0.89.1",
                "user": user,
                "command": ["rustbgpd", "/speaker.toml"],
                "volumes": ["./speaker.toml:/speaker.toml:ro", "./runtime:/run/rustbgpd"],
            },
        }
        for node, port in PORTS.items():
            services[node] = {
                "image": os.environ["PREFIXD_IMAGE"],
                "user": user,
                "ports": [f"127.0.0.1:{port}:8080"],
                "volumes": ["./config:/etc/prefixd:ro", "./runtime:/run/rustbgpd:ro"],
            }
        if cpus := os.environ.get("PREFIXD_TEST_CPUSET"):
            for service in services.values():
                service["cpuset"] = cpus
        (self.root / "compose.json").write_text(
            json.dumps({"services": services, "networks": {"replication": {}}})
        )
        self.addCleanup(self.compose, "down", "-v", "-t", "1")
        self.db = "db"
        self.compose("up", "-d", "db", "speaker")
        self.wait(
            "PostgreSQL",
            lambda: self.compose(
                "exec", "-T", "db", "sh", "-c", "pg_isready -h 127.0.0.1 -U prefixd || true"
            ).endswith(b"accepting connections\n"),
        )
        self.wait("speaker socket", (runtime / "grpc.sock").is_socket)
        self.assertEqual(self.rules(), {})
        self.compose("up", "-d", "a")
        self.wait("first owner", lambda: self.ready("a"))

    def wait(self, label, condition, timeout=30):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if value := condition():
                return value
            time.sleep(0.15)
        self.fail(f"timeout: {label}\n" + self.compose("logs", "--tail", "6").decode())

    def sql(self, query, database="prefixd"):
        return (
            self.compose(
                "exec",
                "-T",
                self.db,
                "psql",
                "-XqAt",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                "prefixd",
                "-d",
                database,
                "-c",
                query,
            )
            .decode()
            .strip()
        )

    def api(self, node, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", PORTS[node], timeout=8)
        try:
            conn.request(
                "GET" if body is None else "POST",
                "/v1/" + path,
                None if body is None else json.dumps(body),
                {"Content-Type": "application/json"},
            )
            response = conn.getresponse()
            return response.status, json.load(response)
        finally:
            conn.close()

    def ready(self, node):
        try:
            status, body = self.api(node, "ready")
        except ConnectionError:
            return None
        self.assertIn((status, body["status"]), [(200, "ready"), (503, "standby")])
        return status == 200

    def elected(self):
        states = {node: self.ready(node) for node in PORTS}
        self.assertLessEqual(sum(v is True for v in states.values()), 1, states)
        if None not in states.values():
            return next((node for node, active in states.items() if active), None)

    def holder(self):
        active = self.wait("one ready", self.elected)
        other = "b" if active == "a" else "a"
        self.assertEqual(self.api(other, "health")[0], 200)
        self.assertEqual(self.api(other, "health/detail")[1]["status"], "standby")
        status, body = self.api(other, "mitigations", self.payload(REMOVE, 60))
        self.assertEqual((status, body.get("code")), (503, "standby"), body)
        ip = (
            command(
                "docker",
                "inspect",
                "-f",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                self.compose("ps", "-q", active).decode().strip(),
            )
            .decode()
            .strip()
        )
        self.assertEqual(
            self.sql("""SELECT host(client_addr) FROM pg_locks JOIN pg_stat_activity USING(pid)
            WHERE datname=current_database() AND locktype='advisory' AND granted
            AND application_name='prefixd-controller-fence'"""),
            ip,
        )
        return active

    def rules(self):
        inventory = json.loads(
            command(
                "grpcurl",
                "-plaintext",
                "-max-time",
                "3",
                "-proto",
                "proto/rustbgpd.proto",
                "-d",
                '{"receivedPeerAddress":"0.0.0.0"}',
                f"unix://{self.root}/runtime/grpc.sock",
                "rustbgpd.v1.RibService/ListFlowSpecRoutes",
            )
        )
        self.assertTrue(inventory["receivedView"])
        self.assertFalse(inventory.get("nextPageToken"))
        rules = {}
        for row in inventory.get("receivedRoutes", []):
            route = row["route"]
            prefix = route["components"][0]["prefix"]
            self.assertNotIn(prefix, rules)
            rules[prefix] = (route["injectionOwner"], route["leaseGeneration"])
        return rules

    @staticmethod
    def payload(prefix, ttl):
        return {
            "victim_ip": prefix.split("/")[0],
            "protocol": "udp",
            "dst_ports": [53],
            "action": "discard",
            "ttl_seconds": ttl,
            "reason": "failover drill",
        }

    def add(self, node, prefix, ttl):
        status, body = self.api(node, "mitigations", self.payload(prefix, ttl))
        self.assertEqual(status, 201, body)
        return body["mitigation_id"]

    def takeover(self):
        self.add("a", KEEP, 60)
        remove = self.add("a", REMOVE, 30)
        before = self.rules()
        self.assertEqual(set(before), {KEEP, REMOVE})
        self.assertEqual(before[KEEP], before[REMOVE])
        self.compose("up", "-d", "b")
        self.assertEqual(self.holder(), "a")
        # Block the speaker between durable intent and terminal commit.
        self.compose("pause", "speaker")
        try:
            with ThreadPoolExecutor(1) as pool:
                request = pool.submit(
                    self.api, "a", f"mitigations/{remove}/withdraw", {"reason": "drill"}
                )
                query = (
                    f"SELECT operation_id FROM withdrawal_requests WHERE mitigation_id='{remove}'"
                )
                op = self.wait(
                    "durable request", lambda: self.sql(query + " AND completed_at IS NULL")
                )
                start = time.monotonic()
                self.compose("kill", "-s", "SIGKILL", "a")
                try:
                    status, body = request.result()
                except ConnectionError:
                    pass  # The killed HTTP worker did not send a reply.
                else:
                    self.assertEqual((status, body["operation_id"]), (202, op))
        finally:
            self.compose("unpause", "speaker")
        survivor = {KEEP: before[KEEP]}

        def promoted():
            self.assertEqual(self.rules().get(KEEP), before[KEEP])
            return self.ready("b")

        self.wait("standby promotion", promoted, LEASE)
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, LEASE)
        self.wait(
            "withdrawal completion", lambda: self.sql(query + " AND completed_at IS NOT NULL") == op
        )
        self.assertEqual(
            self.sql(f"SELECT status FROM mitigations WHERE mitigation_id='{remove}'"), "withdrawn"
        )
        self.assertEqual(self.rules(), survivor)
        self.assertEqual(
            self.sql(
                f"SELECT count(*) FROM audit_log WHERE target_id='{remove}' "
                f"AND details_json::jsonb->>'operation_id'='{op}' AND action='withdraw'"
            ),
            "1",
        )
        print(
            f"a killed; b ready {elapsed:.2f}s; {op} completed {time.monotonic() - start:.2f}s",
            flush=True,
        )
        self.compose("start", "a")
        self.assertEqual(self.holder(), "b")
        return survivor

    def outage(self, survivor, long):
        expiry = float(
            self.sql(
                "SELECT extract(epoch FROM max(expires_at)) FROM mitigations WHERE status='active'"
            )
        )
        bound = expiry + max(LEASE, INTERVAL + LEASE / 3) + LEASE
        previous = self.holder()
        self.compose("stop", "-t", "2", "db")
        start = time.time()
        self.wait("both standby", lambda: all(self.ready(n) is False for n in PORTS))
        self.assertEqual(self.rules(), survivor)
        if not long:
            # Staying present longer than one lease requires a renewal.
            while time.time() < start + LEASE + 1:
                self.assertEqual(self.rules(), survivor)
                time.sleep(0.25)
            self.assertLess(time.time(), expiry)
        else:

            def expired():
                current = self.rules()
                if current:
                    self.assertEqual(current, survivor)
                return not current

            self.wait("lease removal", expired, max(0, bound - time.time()) + 3)
            gone = time.time()
            self.assertGreaterEqual(gone, expiry)
            self.assertLessEqual(gone, bound)
            print(
                f"gone {gone - start:.2f}s after stop, TTL+{gone - expiry:.2f}s; bound {bound - start:.2f}s",
                flush=True,
            )
            self.wait("past bound", lambda: time.time() > bound, 2 * LEASE + 2)
            self.assertEqual(self.rules(), {})
        restart = time.time()
        self.compose("start", "db")
        active = self.holder()
        print(
            f"db down {restart - start:.2f}s; {previous} -> {active} ready within {time.time() - restart:.2f}s",
            flush=True,
        )
        if long:
            self.wait(
                "expiry recorded",
                lambda: self.sql("SELECT count(*) FROM mitigations WHERE status='expired'") == "1",
            )
            self.assertEqual(self.rules(), {})
        else:
            self.assertEqual(self.rules(), survivor)
        return active

    def restore(self, active):
        saved = self.add(active, KEEP, 120)
        dump = self.compose("exec", "-T", "db", "pg_dump", "-Fc", "-U", "prefixd", "prefixd")
        later = self.add(active, REMOVE, 120)
        before = self.rules()
        self.assertEqual(set(before), {KEEP, REMOVE})
        # Stage an isolated copy before cutover. Never attach a second controller
        # to the speaker through the copy while the original writers run.
        self.sql("CREATE DATABASE recovery TEMPLATE template0", "postgres")
        self.compose(
            "exec",
            "-T",
            "db",
            "pg_restore",
            "--exit-on-error",
            "-U",
            "prefixd",
            "-d",
            "recovery",
            data=dump,
        )
        self.assertEqual(
            self.sql("SELECT mitigation_id FROM mitigations WHERE status='active'", "recovery"),
            saved,
        )
        self.assertEqual(
            self.sql(f"SELECT count(*) FROM mitigations WHERE mitigation_id='{later}'", "recovery"),
            "0",
        )
        self.compose("kill", "-s", "SIGKILL", "a", "b")
        start = time.monotonic()
        self.sql("ALTER DATABASE prefixd RENAME TO original", "postgres")
        self.sql("ALTER DATABASE recovery RENAME TO prefixd", "postgres")
        self.assertEqual(self.rules(), before)
        self.compose("start", "a")
        self.wait(
            "startup refusal", lambda: self.compose("ps", "-aq", "--status", "exited", "a"), LEASE
        )
        logs = self.compose("logs", "a").decode()
        self.assertIn(f"speaker holds FlowSpec rules for {REMOVE} under injection owner", logs)
        self.assertEqual(self.rules(), before)
        print(
            f"restore refused after {time.monotonic() - start:.2f}s; both rules retained",
            flush=True,
        )
        self.wait("owner lapse", lambda: not self.rules(), LEASE + 3)
        self.compose("start", "a", "b")
        active = self.holder()
        self.wait("repaired saved rule", lambda: set(self.rules()) == {KEEP})
        self.assertNotEqual(self.rules()[KEEP], before[KEEP])
        print(f"only saved rule repaired after {time.monotonic() - start:.2f}s", flush=True)
        return active

    def promote(self, previous):
        # Keep the standby off the writer network until the old primary stops.
        self.compose(
            "exec",
            "-T",
            "db",
            "sh",
            "-ec",
            'echo "host replication prefixd all scram-sha-256" >> "$PGDATA/pg_hba.conf"',
        )
        self.sql("SELECT pg_reload_conf()")
        self.compose("up", "-d", "replica")
        lsn = self.sql("SELECT pg_current_wal_flush_lsn()")
        self.wait(
            "streaming replay",
            lambda: (
                self.sql(
                    f"SELECT count(*) FROM pg_stat_replication WHERE state='streaming' AND replay_lsn >= '{lsn}'"
                )
                == "1"
            ),
        )
        before = self.rules()
        start = time.monotonic()
        self.compose("stop", "-t", "2", "db")
        self.wait("loss before promotion", lambda: all(self.ready(n) is False for n in PORTS))
        self.db = "replica"
        self.assertEqual(self.sql("SELECT pg_promote(true, 10)"), "t")
        command(
            "docker",
            "network",
            "connect",
            "--alias",
            "writer",
            self.project + "_default",
            self.compose("ps", "-q", "replica").decode().strip(),
        )
        active = self.holder()
        self.assertEqual(self.rules(), before)
        self.add(active, REMOVE, 30)
        self.assertEqual(set(self.rules()), {KEEP, REMOVE})
        print(
            f"replica promoted; {previous} -> {active}, write checked {time.monotonic() - start:.2f}s",
            flush=True,
        )

    def test_failover(self):
        survivor = self.takeover()
        self.outage(survivor, long=False)
        active = self.outage(survivor, long=True)
        self.promote(self.restore(active))


if __name__ == "__main__":
    unittest.main()
