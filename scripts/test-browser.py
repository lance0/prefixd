#!/usr/bin/env python3
"""Own an isolated stack for the existing authenticated withdrawal browser smoke."""

import argparse
import contextlib
import hashlib
import http.cookiejar
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
VICTIM = "203.0.113.10"
KEYBOARD_VICTIM = "203.0.113.11"
UNLISTED_VICTIM = "198.51.100.77"
SILENT_DETECTOR = "fastnetmon"
SENDER = "203.0.113.30"
UNLISTED_SENDER = "2001:db8:1234:5678:9abc:def0:1234:5678"


def command(*args, combined=False, **kwargs):
    result = subprocess.run(args, check=True, capture_output=True, text=True, timeout=60, **kwargs)
    return (result.stdout + result.stderr if combined else result.stdout).strip()


def interrupted(signum, _frame):
    raise RuntimeError(f"received signal {signum}")


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def tcp_ready(port):
    with socket.create_connection(("127.0.0.1", port), timeout=1):
        return True


def wait_ready(probe, processes=()):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        assert all(process.poll() is None for process in processes), "owned process exited"
        try:
            if probe():
                return
        except (OSError, urllib.error.URLError, subprocess.SubprocessError):
            pass
        time.sleep(0.2)
    raise TimeoutError("owned service did not become ready")


def expected_rule(victim):
    return {
        "nlri": {"dst_prefix": f"{victim}/32", "protocol": 17, "dst_ports": [53]},
        "actions": [{"action_type": "discard"}],
    }


def assert_routes(snapshot, present, victims=(VICTIM,)):
    assert snapshot["backend"] == "rustbgpd"
    assert snapshot["observation_scope"] == "retained_local_flow_spec_intent"
    routes = snapshot["routes"]
    assert isinstance(routes, list)
    expected = (
        sorted(
            (expected_rule(victim) for victim in victims),
            key=lambda rule: rule["nlri"]["dst_prefix"],
        )
        if present
        else []
    )
    actual = sorted(routes, key=lambda rule: rule["nlri"]["dst_prefix"])
    assert actual == expected, "unexpected retained local FlowSpec inventory"


def stop_process_group(process):
    for requested_signal in (signal.SIGTERM, signal.SIGKILL):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, requested_signal)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            process.poll()  # Reap the leader without mistaking its exit for descendant completion.
            try:
                os.killpg(process.pid, 0)
            except ProcessLookupError:
                process.wait(timeout=10)
                return
            time.sleep(0.05)
    raise TimeoutError("owned process group survived SIGKILL")


class Stack(contextlib.ExitStack):
    def __init__(self, output):
        super().__init__()
        self.output = output
        self.secrets = []
        self.logs = Path(
            self.enter_context(tempfile.TemporaryDirectory(prefix="prefixd-browser-logs-"))
        )

    def retain(self, name, content):
        for secret in self.secrets:
            content = content.replace(secret, "[redacted]")
        (self.output / name).write_text(content)

    def container(self, name, *args):
        def cleanup():
            try:
                owner = command(
                    "docker",
                    "inspect",
                    "--format",
                    '{{index .Config.Labels "io.prefixd.browser-smoke"}}',
                    name,
                )
            except subprocess.CalledProcessError as error:
                if "No such object" in (error.stderr or ""):
                    return  # Creation failed before a container existed.
                raise
            assert owner == name, "refusing to remove an unowned container"
            try:
                self.retain(
                    f"{name.rsplit('-', 1)[-1]}.log", command("docker", "logs", name, combined=True)
                )
            finally:
                command("docker", "rm", "-fv", name)

        # Register before create so a CLI timeout after daemon acceptance still cleans up.
        self.callback(cleanup)
        command(
            "docker", "create", "--name", name, "--label", f"io.prefixd.browser-smoke={name}", *args
        )
        command("docker", "start", name)
        return name

    def process(self, name, args, cwd, env):
        path = self.logs / f"{name}.log"
        with path.open("w") as log:
            process = subprocess.Popen(
                args, cwd=cwd, env=env, stdout=log, stderr=log, start_new_session=True
            )

        def cleanup():
            try:
                stop_process_group(process)
            finally:
                self.retain(f"{name}.log", path.read_text())

        self.callback(cleanup)
        return process


def run(binary_dir, output):
    os.umask(0o077)
    output.mkdir(parents=True)  # Refuse to overwrite earlier evidence.
    stage = "validate build outputs"
    receipt = {"status": "failed", "started_at": time.time()}
    try:
        binaries = [binary_dir / name for name in ("prefixd", "prefixdctl")]
        assert all(path.is_file() and os.access(path, os.X_OK) for path in binaries)
        assert (ROOT / "frontend/.next/BUILD_ID").is_file(), "run just frontend first"
        revision = command("git", "rev-parse", "HEAD", cwd=ROOT)
        # Compose ships the newest qualified release, which is the last entry.
        releases = json.loads((ROOT / "tests/fixtures/rustbgpd/releases.json").read_text())
        release = list(releases.values())[-1]
        receipt.update(
            candidate_revision=revision,
            binary_sha256={
                path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in binaries
            },
            ui_build_id=(ROOT / "frontend/.next/BUILD_ID").read_text().strip(),
            speaker_release=release,
        )
        with Stack(output) as stack:
            temporary = stack.enter_context(tempfile.TemporaryDirectory(prefix="prefixd-browser-"))
            private = Path(temporary)
            identity = f"prefixd-browser-{uuid.uuid4().hex}"
            password, token, db_password = (secrets.token_hex(32) for _ in range(3))
            stack.secrets.extend((password, token, db_password))
            affinity = (
                ["--cpuset-cpus", os.environ["PREFIXD_TEST_CPUSET"]]
                if os.environ.get("PREFIXD_TEST_CPUSET")
                else []
            )
            postgres_tag = os.environ.get("PREFIXD_TEST_POSTGRES_TAG") or "16-alpine"
            stage = "start PostgreSQL"
            postgres = stack.container(
                f"{identity}-postgres",
                *affinity,
                "--publish",
                "127.0.0.1::5432",
                "--env",
                "POSTGRES_DB=prefixd",
                "--env",
                "POSTGRES_USER=prefixd",
                "--env",
                f"POSTGRES_PASSWORD={db_password}",
                f"postgres:{postgres_tag}",
            )
            wait_ready(
                lambda: (
                    command(
                        "docker",
                        "exec",
                        postgres,
                        "pg_isready",
                        "--host",
                        "127.0.0.1",
                        "-U",
                        "prefixd",
                        "-d",
                        "prefixd",
                    )
                    is not None
                )
            )
            pg_port = command("docker", "port", postgres, "5432/tcp").rsplit(":", 1)[1]
            database = f"postgres://prefixd:{db_password}@127.0.0.1:{pg_port}/prefixd"
            (private / "token").write_text(token)
            (private / "runtime").mkdir()
            (private / "speaker.toml").write_text("""config_epoch = 2
[global]
asn = 64512
router_id = "192.0.2.1"
listen_addresses = ["127.0.0.1"]
listen_port = 1179
runtime_state_dir = "/fixture/runtime"
worker_threads = 2
ebgp_requires_policy = true
[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "text"
[global.telemetry.grpc_uds]
enabled = false
[global.telemetry.grpc_tcp]
address = "0.0.0.0:50051"
max_tier = "operator_only"
token_file = "/fixture/token"
principal = "prefixd-browser"
[security.grpc.roles]
prefixd-browser = "operator"
""")
            stage = "start pinned speaker"
            speaker = stack.container(
                f"{identity}-speaker",
                *affinity,
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--publish",
                "127.0.0.1::50051",
                "--volume",
                f"{private}:/fixture",
                release["image"],
                "rustbgpd",
                "/fixture/speaker.toml",
            )
            rpc_port = command("docker", "port", speaker, "50051/tcp").rsplit(":", 1)[1]
            wait_ready(lambda: tcp_ready(int(rpc_port)))
            endpoint = f"http://127.0.0.1:{rpc_port}"
            receipt["speaker_endpoint"] = endpoint
            config = private / "config"
            config.mkdir()
            for name in ("inventory.yaml", "playbooks.yaml"):
                (config / name).write_bytes((ROOT / "configs" / name).read_bytes())
            # JSON is valid YAML; keep this isolated fixture independent of a YAML dependency.
            settings = {
                "pop": "browser-smoke",
                "mode": "enforced",
                # urllib's cookie jar withholds Secure cookies over plain HTTP.
                "http": {
                    "listen": f"127.0.0.1:{free_port()}",
                    "auth": {"mode": "credentials"},
                    "secure_cookies": False,
                },
                "bgp": {
                    "backend": "rustbgpd",
                    "rustbgpd": {"endpoint": endpoint, "bearer_token_env": "PREFIXD_BROWSER_TOKEN"},
                    "local_asn": 64512,
                    "router_id": "192.0.2.1",
                    "neighbors": [],
                },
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
                    "default_ttl_seconds": 1800,
                    "min_ttl_seconds": 30,
                    "max_ttl_seconds": 1800,
                    "reconciliation_interval_seconds": 30,
                },
                # Blackholes need one.
                "safelist": {"prefixes": ["192.0.2.1/32"]},
                # No session leads to a provider, so their state stays unknown.
                "blackhole": {
                    "enabled": True,
                    "leased": True,
                    "next_hop_ipv4": "192.0.2.66",
                    "upstreams": [
                        {
                            "name": "transit-a",
                            "marker": "64500:900:1",
                            "prefixes": ["203.0.113.0/24"],
                            "edge_routers": ["198.51.100.2"],
                            "tested_ipv4": "2026-12-01",
                        },
                        {
                            "name": "transit-b",
                            "marker": "64500:900:2",
                            "prefixes": ["203.0.113.0/24"],
                            "edge_routers": ["198.51.100.3"],
                        },
                    ],
                },
                "storage": {"connection_string": database},
                "observability": {"log_format": "json", "log_level": "info"},
            }
            (config / "prefixd.yaml").write_text(json.dumps(settings))
            source = {"weight": 1.0, "type": "detector", "reports_end": True}
            (config / "correlation.yaml").write_text(
                json.dumps({"enabled": False, "sources": {SILENT_DETECTOR: source}})
            )
            env = {**os.environ, "DATABASE_URL": database, "PREFIXD_BROWSER_TOKEN": token}
            stage = "start controller"
            backend = stack.process(
                "controller", [str(binaries[0]), "--config", str(config)], ROOT, env
            )
            api = f"http://{settings['http']['listen']}"
            client = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
            )

            def request(path, data=None):
                payload = None if data is None else json.dumps(data).encode()
                req = urllib.request.Request(
                    f"{api}/v1{path}", payload, {"Content-Type": "application/json"}
                )
                with client.open(req, timeout=5) as response:
                    return json.load(response)

            wait_ready(lambda: request("/health")["auth_mode"] == "credentials", [backend])
            stage = "check dashboard API types"
            with urllib.request.urlopen(f"{api}/openapi.json", timeout=5) as response:
                schema_path = private / "openapi.json"
                schema_path.write_bytes(response.read())
            check = stack.process(
                "api-types",
                ["bun", "scripts/check-api-types.mjs", str(schema_path)],
                ROOT / "frontend",
                env,
            )
            if check.wait(timeout=60) != 0:
                log = (stack.logs / "api-types.log").read_text()
                for secret in stack.secrets:
                    log = log.replace(secret, "[redacted]")
                print(log, file=sys.stderr)
                raise AssertionError("dashboard API types do not match the controller")
            stage = "create ephemeral operators and active fixture"
            # The layout checks need an admin, or the pages for admins stay empty.
            for username, role in (
                ("browser-smoke", "operator"),
                ("browser-layout", "admin"),
                ("browser-viewer", "viewer"),
            ):
                command(
                    str(binaries[1]),
                    "operators",
                    "create",
                    "--username",
                    username,
                    "--password",
                    password,
                    "--role",
                    role,
                    env=env,
                )
            request("/auth/login", {"username": "browser-smoke", "password": password})
            assert_routes(request("/speaker/routes"), False)
            mitigation = request(
                "/mitigations",
                {
                    "victim_ip": VICTIM,
                    "protocol": "udp",
                    "dst_ports": [53],
                    "action": "discard",
                    "ttl_seconds": 1800,
                    "reason": "isolated browser fixture",
                },
            )
            assert mitigation["status"] == "active"
            keyboard_mitigation = request(
                "/mitigations",
                {
                    "victim_ip": KEYBOARD_VICTIM,
                    "protocol": "udp",
                    "dst_ports": [53],
                    "action": "discard",
                    "ttl_seconds": 600,
                    "reason": "isolated keyboard browser fixture",
                },
            )
            assert keyboard_mitigation["status"] == "active"
            assert keyboard_mitigation["mitigation_id"] != mitigation["mitigation_id"]
            before = request("/speaker/routes")
            assert_routes(before, True, (VICTIM, KEYBOARD_VICTIM))
            stack.retain("speaker-before.json", json.dumps(before, indent=2) + "\n")
            detector = command(
                *(str(binaries[1]), "tokens", "create", "--name", "silent-detector"),
                *("--scope", "ingest", "--source", SILENT_DETECTOR),
                env=env,
            )
            stack.secrets.append(detector)

            def report(event):
                req = urllib.request.Request(
                    f"{api}/v1/events",
                    json.dumps(event).encode(),
                    {"Content-Type": "application/json", "Authorization": f"Bearer {detector}"},
                )
                with urllib.request.urlopen(req, timeout=5) as response:
                    assert response.status == 202

            def sql(statement):
                command(
                    *("docker", "exec", postgres, "psql", "-U", "prefixd", "-d", "prefixd"),
                    *("-v", "ON_ERROR_STOP=1", "-c", statement),
                )

            stage = "report attacks that own addresses sent"
            for hours, sender in ((1, SENDER), (49, SENDER), (30, UNLISTED_SENDER)):
                event_id = f"sent-{hours}"
                report(
                    {
                        "event_id": event_id,
                        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "source": SILENT_DETECTOR,
                        "victim_ip": sender,
                        "vector": "udp_flood",
                        "action": "ban",
                        "bps": 0,
                        "pps": 0,
                        "direction": "outgoing",
                        "outgoing_bps": 100_000_000,
                        "outgoing_pps": 200_000,
                        "confidence": 0.9,
                    }
                )
                sql(
                    f"UPDATE events SET ingested_at = ingested_at - interval '{hours} hours'"
                    f" WHERE external_event_id = '{event_id}'"
                )
            port = free_port()
            origin = f"http://127.0.0.1:{port}"
            stage = "start production dashboard"
            frontend = stack.process(
                "dashboard",
                ["bun", "run", "start", "--hostname", "127.0.0.1", "--port", str(port)],
                ROOT / "frontend",
                {**env, "PREFIXD_API": api},
            )

            def dashboard_ready():
                with urllib.request.urlopen(f"{origin}/login", timeout=5) as response:
                    return response.status == 200

            wait_ready(dashboard_ready, [backend, frontend])
            stage = "accessibility, keyboard and tab order checks"
            layout_env = {
                **env,
                "PREFIXD_LAYOUT_URL": origin,
                "PREFIXD_LAYOUT_USERNAME": "browser-layout",
                "PREFIXD_LAYOUT_PASSWORD": password,
            }
            layout = stack.process(
                "layout",
                ["bun", "scripts/check-layout.ts", "--accessibility"],
                ROOT / "frontend",
                layout_env,
            )
            if layout.wait(timeout=180) != 0:
                log = (stack.logs / "layout.log").read_text()
                for secret in stack.secrets:
                    log = log.replace(secret, "[redacted]")
                print(log, file=sys.stderr)
                raise AssertionError("accessibility, keyboard or tab order checks failed")
            stage = "authenticated browser withdrawal"
            browser_env = {
                **env,
                "PREFIXD_SMOKE_URL": origin,
                "PREFIXD_SMOKE_USERNAME": "browser-smoke",
                "PREFIXD_SMOKE_PASSWORD": password,
                "PREFIXD_SMOKE_MITIGATION_ID": mitigation["mitigation_id"],
                "PREFIXD_SMOKE_KEYBOARD_MITIGATION_ID": keyboard_mitigation["mitigation_id"],
                "PREFIXD_SMOKE_OUTPUT_DIR": str(output / "browser"),
                "PREFIXD_SMOKE_UI_SOURCE": f"candidate-local {revision}",
            }
            browser = stack.process(
                "browser", ["bun", "scripts/smoke-withdraw.ts"], ROOT / "frontend", browser_env
            )
            if browser.wait(timeout=180) != 0:
                log = (stack.logs / "browser.log").read_text()
                for secret in stack.secrets:
                    log = log.replace(secret, "[redacted]")
                print(log, file=sys.stderr)
                raise AssertionError("browser smoke failed")
            assert json.loads((output / "browser/receipt.json").read_text())["status"] == "passed"
            stage = "outgoing attacks and what to pass on"
            outgoing = stack.process(
                "outgoing",
                ["bun", "scripts/smoke-outgoing.ts"],
                ROOT / "frontend",
                {**browser_env, "PREFIXD_SMOKE_USERNAME": "browser-viewer"},
            )
            if outgoing.wait(timeout=120) != 0:
                log = (stack.logs / "outgoing.log").read_text()
                for secret in stack.secrets:
                    log = log.replace(secret, "[redacted]")
                print(log, file=sys.stderr)
                raise AssertionError("the outgoing attacks could not be read and passed on")
            stage = "verify retained local intent absent"
            after = request("/speaker/routes")
            assert_routes(after, False)
            stack.retain("speaker-after.json", json.dumps(after, indent=2) + "\n")
            # It reports an attack once and is silent until the end. The address is no customer's.
            attack = {
                "event_id": "silent-attack",
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "source": SILENT_DETECTOR,
                "victim_ip": UNLISTED_VICTIM,
                "vector": "udp_flood",
                "bps": 2_000_000_000,
                "confidence": 0.9,
            }
            for state, action in (("open", "ban"), ("closed", "unban")):
                stage = f"wall with the attack of a silent detector {state}"
                report({**attack, "action": action})
                sql(
                    "UPDATE events SET ingested_at = ingested_at - interval '2 hours'"
                    " WHERE action = 'ban'"
                )
                wall = stack.process(
                    f"wall-{state}",
                    ["bun", "scripts/smoke-wall.ts", state],
                    ROOT / "frontend",
                    browser_env,
                )
                if wall.wait(timeout=120) != 0:
                    log = (stack.logs / f"wall-{state}.log").read_text()
                    for secret in stack.secrets:
                        log = log.replace(secret, "[redacted]")
                    print(log, file=sys.stderr)
                    raise AssertionError("the wall does not say what the controller holds open")
            stage = "pause and resume automation"
            automation = stack.process(
                "automation",
                ["bun", "scripts/smoke-automation.ts"],
                ROOT / "frontend",
                {**browser_env, "PREFIXD_SMOKE_ADMIN": "browser-layout"},
            )
            if automation.wait(timeout=120) != 0:
                log = (stack.logs / "automation.log").read_text()
                for secret in stack.secrets:
                    log = log.replace(secret, "[redacted]")
                print(log, file=sys.stderr)
                raise AssertionError("automation could not be paused and resumed in the browser")
            stage = "blackhole at transit providers"
            blackhole = stack.process(
                "blackhole",
                ["bun", "scripts/smoke-blackhole.ts"],
                ROOT / "frontend",
                {**browser_env, "PREFIXD_SMOKE_USERNAME": "browser-layout"},
            )
            if blackhole.wait(timeout=120) != 0:
                log = (stack.logs / "blackhole.log").read_text()
                for secret in stack.secrets:
                    log = log.replace(secret, "[redacted]")
                print(log, file=sys.stderr)
                raise AssertionError("a blackhole could not be created, read and changed")
        receipt["status"] = "passed"
    except (Exception, KeyboardInterrupt) as error:
        receipt.update(failed_stage=stage, error_type=type(error).__name__)
        raise RuntimeError(
            f"Browser lifecycle failed at: {stage} ({type(error).__name__})"
        ) from None
    finally:
        receipt["finished_at"] = time.time()
        (output / "lifecycle.json").write_text(json.dumps(receipt, indent=2) + "\n")


class SelfTests(unittest.TestCase):
    def test_observation_rejects_extra_match_components_and_actions(self):
        rule = {
            "nlri": {"dst_prefix": f"{VICTIM}/32", "protocol": 17, "dst_ports": [53]},
            "actions": [{"action_type": "discard"}],
        }
        observed = {
            "backend": "rustbgpd",
            "observation_scope": "retained_local_flow_spec_intent",
            "routes": [rule],
        }
        assert_routes(observed, True)
        for extra in (
            {"src_prefix": "198.51.100.0/24"},
            {"src_ports": [123]},
            {"fragment": "non_first"},
            {"packet_length": {"min": 1000, "max": 1500}},
        ):
            with self.subTest(extra=extra), self.assertRaises(AssertionError):
                assert_routes(
                    {**observed, "routes": [{**rule, "nlri": {**rule["nlri"], **extra}}]}, True
                )
        for actions in (
            [{"action_type": "discard", "rate_bps": 1000}],
            [*rule["actions"], {"action_type": "police", "rate_bps": 1000}],
        ):
            with self.subTest(actions=actions), self.assertRaises(AssertionError):
                assert_routes({**observed, "routes": [{**rule, "actions": actions}]}, True)

    def test_observation_refuses_unknown_failed_or_wrong_scope(self):
        empty = {
            "backend": "rustbgpd",
            "observation_scope": "retained_local_flow_spec_intent",
            "routes": [],
        }
        assert_routes(empty, False)
        for bad in (
            {},
            {**empty, "routes": None},
            {**empty, "backend": "gobgp"},
            {**empty, "observation_scope": "adapter_local_flow_spec"},
        ):
            with self.assertRaises((AssertionError, KeyError)):
                assert_routes(bad, False)
        with self.assertRaises(AssertionError):
            assert_routes(empty, True)

    def test_creation_timeout_or_start_failure_cleans_owned_container_and_redacts_logs(self):
        for failure in ("create", "start"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                calls = []

                def fake(*args, failure=failure, calls=calls, **kwargs):
                    calls.append(args)
                    if args[1] == failure:
                        if failure == "create":
                            raise subprocess.TimeoutExpired(args, 60)
                        raise subprocess.CalledProcessError(1, args)
                    if args[1] == "inspect":
                        return "owned-fixture-speaker"
                    return "private-token"

                with (
                    patch(f"{__name__}.command", side_effect=fake),
                    self.assertRaises(subprocess.SubprocessError),
                    Stack(Path(directory)) as stack,
                ):
                    stack.secrets.append("private-token")
                    stack.container("owned-fixture-speaker", "image")
                self.assertEqual(calls[-1], ("docker", "rm", "-fv", "owned-fixture-speaker"))
                self.assertEqual((Path(directory) / "speaker.log").read_text(), "[redacted]")

    def test_cleanup_refuses_an_unowned_container(self):
        with tempfile.TemporaryDirectory() as directory:
            with (
                patch(f"{__name__}.command", return_value="foreign-label") as mocked,
                self.assertRaises(AssertionError),
                Stack(Path(directory)) as stack,
            ):
                stack.container("owned-fixture-speaker", "image")
            self.assertFalse(any(call.args[1] == "rm" for call in mocked.call_args_list))

    def test_sigterm_unwinds_owned_cleanup(self):
        old = signal.signal(signal.SIGTERM, interrupted)
        try:
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                with self.assertRaises(RuntimeError), Stack(output) as stack:
                    process = stack.process(
                        "child",
                        [sys.executable, "-c", "import time; time.sleep(60)"],
                        ROOT,
                        os.environ.copy(),
                    )
                    wait_ready(lambda: os.kill(os.getpid(), signal.SIGTERM), [process])
                self.assertIsNotNone(process.poll())
                self.assertTrue((output / "child.log").is_file())
                self.assertFalse(stack.logs.exists())
        finally:
            signal.signal(signal.SIGTERM, old)

    def test_cleanup_kills_descendant_after_launcher_exits_on_term(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            ready = output / "descendant.pid"
            launcher = None
            descendant = None
            try:
                with Stack(output) as stack:
                    launcher = stack.process(
                        "launcher",
                        [
                            sys.executable,
                            "-c",
                            "import signal, subprocess, sys, time; "
                            "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); "
                            "subprocess.Popen([sys.executable, '-c', "
                            "'import os, pathlib, signal, sys, time; "
                            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                            "pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); "
                            "time.sleep(60)', sys.argv[1]]); time.sleep(60)",
                            str(ready),
                        ],
                        ROOT,
                        os.environ.copy(),
                    )
                    wait_ready(ready.is_file, [launcher])
                    descendant = int(ready.read_text())
                    self.assertEqual(os.getpgid(descendant), launcher.pid)
                self.assertEqual(launcher.returncode, 0)
                with self.assertRaises(ProcessLookupError):
                    os.kill(descendant, 0)
            finally:
                # Even the intentionally failing old-cleanup control must reap its descendant.
                if launcher:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(launcher.pid, signal.SIGKILL)
                    launcher.wait(timeout=10)
                if descendant:
                    deadline = time.monotonic() + 10
                    while Path(f"/proc/{descendant}").exists():
                        assert time.monotonic() < deadline, "self-test descendant was not reaped"
                        time.sleep(0.05)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--binary-dir",
        type=Path,
        default=Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "release",
    )
    parser.add_argument(
        "--output-dir", type=Path, default=ROOT / "target/qualification/browser-smoke"
    )
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=[__file__])
    else:
        signal.signal(signal.SIGTERM, interrupted)
        try:
            run(args.binary_dir.resolve(), args.output_dir.resolve())
        except RuntimeError as error:
            parser.exit(1, f"{error}\n")
        print("Authenticated browser lifecycle passed; owned stack removed")
