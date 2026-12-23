#!/usr/bin/env python3
"""Interrupt a running prefixd Compose stack and check that rules survive.

Not for production. Every service operation goes through Compose with an
explicit project and service name, so another stack on the host is untouched.
The target is the project rendered in the repository root; PREFIXD_API must
address a port that project publishes for nginx. Never point it at a live
deployment.

Credentials mode uses PREFIXD_TOKEN (operator) and PREFIXD_INGEST_TOKEN
(ingest, source chaos-test). Mint them in the selected controller:
  docker compose exec -T prefixd-<profile> prefixdctl tokens create --name chaos-operator --scope operator
  docker compose exec -T prefixd-<profile> prefixdctl tokens create --name chaos-ingest --scope ingest --source chaos-test

Usage: python3 scripts/chaos-test.py [all|postgres|speaker|prefixd|network]
"""

import http.client
import json
import os
import signal
import subprocess
import sys
import time
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_API = "http://localhost"
ADDRESSES = ("203.0.113.10", "203.0.113.11", "203.0.113.20")
SETUP_IP = ADDRESSES[0]
MARGIN = 5.0
TARGETS = ("all", "postgres", "speaker", "prefixd", "network")


class Fail(Exception):
    pass


class ApiUnreachable(Fail):
    pass


class ApiError(Fail):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def text(payload):
    if isinstance(payload, dict) and isinstance(payload.get("error"), str):
        return payload["error"]
    return "request failed"


def scope_key(prefix, protocol, ports):
    return (prefix, protocol, tuple(sorted(ports or [])))


class Api:
    def __init__(self, base, operator, ingest):
        parts = urllib.parse.urlsplit(base)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise Fail(f"PREFIXD_API is not an http(s) URL: {base}")
        if parts.username or parts.password or parts.path not in ("", "/"):
            raise Fail("PREFIXD_API must be a root URL without userinfo")
        if parts.query or parts.fragment:
            raise Fail("PREFIXD_API must not have a query or fragment")
        self.scheme, self.host = parts.scheme, parts.hostname
        self.port = parts.port or (443 if self.scheme == "https" else 80)
        self.base = f"{self.scheme}://{self.host}:{self.port}"
        self.operator, self.ingest = operator, ingest

    def request(self, method, path, body=None, token=None, timeout=15):
        cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        conn = cls(self.host, self.port, timeout=timeout)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, data, headers)
            response = conn.getresponse()
            raw, status = response.read(), response.status
        except (OSError, http.client.HTTPException) as error:
            raise ApiUnreachable(f"{self.base}{path}: {error}") from error
        finally:
            conn.close()
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
        return status, payload

    def get(self, path, token=None):
        status, payload = self.request("GET", path, token=token)
        if status != 200 or not isinstance(payload, dict):
            raise ApiError(status, f"GET {path}: HTTP {status}: {text(payload)}")
        return payload

    def post(self, path, body, token=None):
        return self.request("POST", path, body=body, token=token)


def interrupt(_signum, _frame):
    raise KeyboardInterrupt


class Chaos:
    def __init__(self):
        self.project = self.controller = self.speaker = self.profile = None
        self.api = None
        self.interval, self.setup_ttl, self.passed = 30, 900, 0
        self.operator = os.environ.get("PREFIXD_TOKEN", "")
        self.ingest = os.environ.get("PREFIXD_INGEST_TOKEN", "")
        self.own, self.disturbed = {}, set()
        self.namespace_broken = False

    def check(self, condition, message):
        if not condition:
            raise Fail(message)
        print(f"  PASS {message}", flush=True)
        self.passed += 1

    def compose(self, *args, timeout=120):
        try:
            result = subprocess.run(
                ["docker", "compose", "--project-name", self.project, *args],
                cwd=ROOT,
                env=os.environ.copy(),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise Fail(f"docker compose {' '.join(args)}: {error}") from error
        if result.returncode:
            lines = result.stderr.strip().splitlines()
            raise Fail(
                f"docker compose {' '.join(args)}: {lines[-1] if lines else result.returncode}"
            )
        return result.stdout

    def resolve(self):
        try:
            result = subprocess.run(
                ["docker", "compose", "config", "--format", "json"],
                cwd=ROOT,
                env=os.environ.copy(),
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise Fail(f"cannot run docker compose config: {error}") from error
        if result.returncode:
            lines = result.stderr.strip().splitlines()
            raise Fail(f"cannot render Compose stack: {lines[-1] if lines else result.returncode}")
        try:
            model = json.loads(result.stdout)
        except ValueError as error:
            raise Fail("docker compose config returned invalid JSON") from error
        project, services = model.get("name"), model.get("services")
        if not isinstance(project, str) or not project.strip() or not isinstance(services, dict):
            raise Fail("Compose did not report a project name and services; refusing to guess")
        controllers = [s for s in ("prefixd-rustbgpd", "prefixd-gobgp") if s in services]
        if len(controllers) != 1:
            raise Fail(f"Compose must select one speaker profile; found {controllers or 'none'}")
        self.controller = controllers[0]
        self.profile = "rustbgpd" if self.controller == "prefixd-rustbgpd" else "gobgp"
        self.speaker = self.profile
        for service in ("nginx", "postgres", self.controller, self.speaker):
            if service not in services:
                raise Fail(f"Compose service '{service}' is not selected")
        base = os.environ.get("PREFIXD_API", DEFAULT_API)
        parts = urllib.parse.urlsplit(base)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        matched = False
        for entry in services["nginx"].get("ports") or []:
            if not isinstance(entry, dict) or not entry.get("published"):
                continue
            host_ip = entry.get("host_ip") or ""
            host = parts.hostname or ""
            host_ok = (
                not host_ip
                or host_ip in ("0.0.0.0", "::")
                or host_ip == host
                or (host == "localhost" and host_ip in ("127.0.0.1", "::1"))
            )
            matched |= str(entry["published"]) == str(port) and host_ok
        if not matched:
            raise Fail(
                f"PREFIXD_API port {port} is not this Compose project's nginx port "
                f"({project}); refusing to disturb a stack whose API does not match"
            )
        self.api, self.project = Api(base, self.operator, self.ingest), project

    def wait(self, label, condition, timeout, interval=0.2):
        deadline, last_error = time.monotonic() + timeout, None
        while True:
            try:
                value = condition()
            except (ApiError, ApiUnreachable) as error:
                last_error = error
            else:
                if value:
                    return value
            if time.monotonic() >= deadline:
                reason = f": {last_error}" if last_error else ""
                raise Fail(f"timed out after {timeout:g}s waiting for {label}{reason}")
            time.sleep(interval)

    def running(self, service):
        output = self.compose("ps", "--status", "running", "-q", service, timeout=15)
        ids = [line.strip() for line in output.splitlines() if line.strip()]
        if len(ids) > 1:
            raise Fail(f"multiple containers for service '{service}'; refusing to guess")
        return bool(ids)

    def disturb(self, service):
        self.disturbed.add(service)

    def stop(self, service, timeout=120):
        self.disturb(service)
        if service == self.speaker and self.profile == "gobgp":
            self.namespace_broken = True
        self.compose("stop", service, timeout=timeout)
        self.wait(f"{service} stopped", lambda: not self.running(service), 15)

    def start(self, service, timeout=180):
        self.disturb(service)
        self.compose("start", service, timeout=timeout)

    def healthy(self):
        try:
            status, payload = self.api.request("GET", "/v1/health", timeout=5)
        except ApiUnreachable:
            return False
        return status == 200 and isinstance(payload, dict) and payload.get("status") == "ok"

    def ready(self):
        try:
            status, payload = self.api.request("GET", "/v1/ready", timeout=5)
        except ApiUnreachable:
            return False
        return status == 200 and isinstance(payload, dict) and payload.get("status") == "ready"

    def service_healthy(self, service):
        output = self.compose("ps", "--format", "{{.State}}|{{.Health}}", service, timeout=15)
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        if len(lines) > 1:
            raise Fail(f"multiple containers for service '{service}'")
        return bool(lines and lines[0] == "running|healthy")

    def active_count(self):
        value = self.api.get("/v1/stats", token=self.operator).get("total_active")
        if not isinstance(value, int) or isinstance(value, bool):
            raise ApiError(200, "stats response has no integer total_active")
        return value

    def routes(self):
        payload = self.api.get("/v1/speaker/routes", token=self.operator)
        routes = payload.get("routes")
        if not isinstance(routes, list):
            raise ApiError(200, "speaker routes response has no routes list")
        try:
            return {
                scope_key(
                    r["nlri"]["dst_prefix"], r["nlri"].get("protocol"), r["nlri"].get("dst_ports")
                )
                for r in routes
            }
        except (KeyError, TypeError) as error:
            raise ApiError(200, "speaker routes response has a malformed route") from error

    def readable(self):
        self.routes()
        return True

    def status_of(self, mitigation_id):
        status = self.api.get(f"/v1/mitigations/{mitigation_id}", token=self.operator).get("status")
        if not isinstance(status, str):
            raise ApiError(200, "mitigation response has no status")
        return status

    def event_raw(self, victim_ip):
        body = {
            "source": "chaos-test",
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "victim_ip": victim_ip,
            "vector": "udp_flood",
            "bps": 1_000_000_000,
            "pps": 1_000_000,
            "top_dst_ports": [53],
            "confidence": 0.95,
        }
        return self.api.post("/v1/events", body, token=self.ingest)

    def event(self, victim_ip):
        status, payload = self.event_raw(victim_ip)
        if status not in (200, 201, 202) or not isinstance(payload, dict):
            raise ApiError(status, f"event for {victim_ip}: HTTP {status}: {text(payload)}")
        outcome, rules = payload.get("status"), payload.get("rules")
        if outcome not in ("accepted", "extended") or not isinstance(rules, list) or not rules:
            raise Fail(f"event for {victim_ip} returned {outcome!r} without rules")
        ids = []
        for rule in rules:
            scope = rule.get("scope") if isinstance(rule, dict) else None
            mid = rule.get("mitigation_id") if isinstance(rule, dict) else None
            if not isinstance(mid, str) or not isinstance(scope, dict):
                raise Fail(f"event for {victim_ip} rule has no mitigation ID or scope")
            key = scope_key(scope.get("dst_prefix"), scope.get("protocol"), scope.get("dst_ports"))
            if not isinstance(key[0], str) or key[1] is None:
                raise Fail(f"event for {victim_ip} rule has an incomplete scope")
            self.own[mid], ids = key, [*ids, mid]
        return status, outcome, ids

    def create_setup(self):
        body = {
            "reason": "chaos test setup",
            "victim_ip": SETUP_IP,
            "protocol": "udp",
            "dst_ports": [53],
            "action": "police",
            "rate_bps": 5_000_000,
            "ttl_seconds": self.setup_ttl,
        }
        status, payload = self.api.post("/v1/mitigations", body, token=self.operator)
        if status not in (201, 202) or not isinstance(payload, dict):
            raise ApiError(status, f"create setup rule: HTTP {status}: {text(payload)}")
        mid = payload.get("mitigation_id")
        key = scope_key(
            payload.get("dst_prefix"), payload.get("protocol"), payload.get("dst_ports")
        )
        if not isinstance(mid, str) or not isinstance(key[0], str) or not isinstance(key[1], int):
            raise Fail("create setup rule returned an incomplete rule")
        self.own[mid] = key
        print(f"  PASS created setup rule {key[0]} ({mid})", flush=True)
        self.passed += 1

    def preflight(self):
        for service in ("nginx", "postgres", self.controller, self.speaker):
            if not self.running(service):
                raise Fail(f"service '{service}' is not running in project '{self.project}'")
        mode = self.api.get("/v1/health").get("auth_mode")
        if mode == "credentials" and not (self.operator and self.ingest):
            raise Fail("credentials mode needs PREFIXD_TOKEN and PREFIXD_INGEST_TOKEN")
        if mode not in ("credentials", "none"):
            raise Fail(f"authentication mode {mode!r} is not supported by this script")
        if not self.ready():
            raise Fail("controller is not ready (standby or draining); refusing to start")
        self.active_count()
        settings = self.api.get("/v1/config/settings", token=self.operator).get("settings")
        timers = settings.get("timers") if isinstance(settings, dict) else None
        if not isinstance(timers, dict):
            raise ApiError(200, "settings response has no timers")
        interval = timers.get("reconciliation_interval_seconds")
        if not isinstance(interval, int) or isinstance(interval, bool) or interval <= 0:
            raise ApiError(200, "settings response has no reconciliation interval")
        self.interval = interval
        low, high = timers.get("min_ttl_seconds", 30), timers.get("max_ttl_seconds", 1800)
        if isinstance(low, int) and isinstance(high, int) and low <= high:
            self.setup_ttl = max(low, min(900, high))
        payload = self.api.get("/v1/speaker/routes", token=self.operator)
        if payload.get("backend") != self.profile or not isinstance(payload.get("routes"), list):
            raise Fail(f"API speaker backend does not match {self.profile!r}")
        self.routes()
        for address in ADDRESSES:
            query = urllib.parse.urlencode({"status": "active", "victim_ip": address, "limit": 1})
            rows = self.api.get(f"/v1/mitigations?{query}", token=self.operator).get("mitigations")
            if not isinstance(rows, list):
                raise ApiError(200, "mitigation listing has no mitigations list")
            if rows:
                raise Fail(f"an active mitigation already uses {address}; refusing to touch it")
        self.check(True, f"preflight clear (profile={self.profile}, interval={self.interval}s)")

    def wait_routes(self, expected, label):
        start = time.monotonic()
        self.wait(label, lambda: expected <= self.routes(), self.interval + MARGIN)
        elapsed = time.monotonic() - start
        self.check(
            elapsed <= self.interval + MARGIN,
            f"{label} after {elapsed:.2f}s (reconciliation interval {self.interval}s)",
        )

    def test_postgres(self):
        print("=== PostgreSQL outage ===", flush=True)
        setup_id, setup_key = next(iter(self.own.items()))
        self.check(setup_key in self.routes(), "setup rule is at the speaker")
        before = self.active_count()
        self.stop("postgres", timeout=60)
        self.check(self.healthy(), "API liveness answers with PostgreSQL stopped")
        try:
            self.active_count()
        except ApiError as error:
            self.check(error.status >= 400, f"stats read fails with PostgreSQL stopped ({error})")
        else:
            raise Fail("stats read returned a value while PostgreSQL was stopped")
        status, payload = self.event_raw("203.0.113.11")
        self.check(
            status >= 400,
            f"event ingestion fails gracefully with PostgreSQL stopped (HTTP {status}: {text(payload)})",
        )
        self.check(
            self.running(self.controller), "controller stays running with PostgreSQL stopped"
        )
        self.start("postgres", timeout=60)
        self.wait("PostgreSQL healthy after start", lambda: self.service_healthy("postgres"), 60)
        self.wait("controller ready after PostgreSQL start", self.ready, 60)

        def recovered():
            try:
                return self.active_count()
            except (ApiError, ApiUnreachable):
                return None

        after = self.wait("stats read after PostgreSQL start", recovered, 60)
        self.check(after >= before, f"active count readable after recovery ({before} -> {after})")
        status, outcome, _ = self.event("203.0.113.11")
        self.check(True, f"event ingestion works after recovery (HTTP {status}, status {outcome})")
        before_restart = self.active_count()
        self.disturb("postgres")
        self.compose("restart", "postgres", timeout=60)
        self.wait("PostgreSQL healthy after restart", lambda: self.service_healthy("postgres"), 60)
        self.wait("controller ready after PostgreSQL restart", self.ready, 60)
        after_restart = self.wait("stats read after PostgreSQL restart", recovered, 60)
        self.check(
            after_restart >= before_restart,
            f"active count preserved after PostgreSQL restart ({before_restart} -> {after_restart})",
        )
        self.check(
            self.status_of(setup_id) == "active",
            "setup mitigation remains active after PostgreSQL restart",
        )
        self.wait(
            "setup rule present after PostgreSQL restart",
            lambda: setup_key in self.routes(),
            self.interval + MARGIN,
        )
        self.check(True, "speaker reports the setup rule after PostgreSQL restart")

    def test_speaker(self):
        print(f"=== Speaker outage ({self.profile}) ===", flush=True)
        setup_id, setup_key = next(iter(self.own.items()))
        self.check(setup_key in self.routes(), f"setup rule {setup_key[0]} is at the speaker")
        if self.profile == "rustbgpd":
            self.stop(self.speaker)
            self.check(
                self.running(self.controller), "controller keeps running with rustbgpd stopped"
            )
            self.check(self.healthy(), "API answers with rustbgpd stopped")
            try:
                self.routes()
            except ApiError as error:
                self.check(
                    error.status == 502,
                    f"speaker route read fails instead of returning no rules ({error})",
                )
            else:
                raise Fail("speaker route read succeeded while rustbgpd was stopped")
            for address in ("203.0.113.11", "203.0.113.20"):
                status, outcome, ids = self.event(address)
                self.check(
                    bool(ids) and all(self.own[mid][0].startswith(address + "/") for mid in ids),
                    f"event for {address} accepted with rustbgpd stopped (HTTP {status}, status {outcome})",
                )
            count = self.active_count()
            self.check(count >= len(self.own), f"stats read works with rustbgpd stopped ({count})")
            self.start(self.speaker)
            self.wait_routes(set(self.own.values()), "rustbgpd rules returned")
            self.check(
                self.status_of(setup_id) == "active",
                "setup mitigation remains active after rustbgpd outage",
            )
            return
        self.stop(self.speaker)
        self.wait(
            "controller API unavailable after GoBGP stop (shared network namespace)",
            lambda: not self.healthy(),
            10,
        )
        self.check(True, "GoBGP stop removes the shared network space and the controller API route")
        self.compose(
            "up", "-d", "--no-build", "--force-recreate", self.speaker, self.controller, timeout=180
        )
        self.namespace_broken = False
        self.disturb(self.speaker)
        self.disturb(self.controller)
        self.wait("controller ready after GoBGP pair recreation", self.ready, 90)
        self.check(True, "recreated GoBGP and controller pair together")
        self.wait_routes({setup_key}, "GoBGP setup rule returned after pair recreation")
        status, outcome, ids = self.event("203.0.113.11")
        self.check(True, f"event ingestion works after recovery (HTTP {status}, status {outcome})")
        self.wait_routes({self.own[mid] for mid in ids}, "GoBGP event rule present")
        self.check(
            self.status_of(setup_id) == "active",
            "setup mitigation remains active after GoBGP outage",
        )

    def test_prefixd(self):
        print("=== Controller restarts ===", flush=True)
        setup_id, setup_key = next(iter(self.own.items()))
        self.check(setup_key in self.routes(), "setup rule is at the speaker")
        self.check(self.active_count() >= 1, "stats read reports active intent before restart")
        self.disturb(self.controller)
        self.compose("restart", self.controller, timeout=120)
        self.wait("controller ready after restart", self.ready, 90)
        self.check(
            self.status_of(setup_id) == "active",
            "setup mitigation remains active after controller restart",
        )
        self.wait(
            "setup rule present after controller restart",
            lambda: setup_key in self.routes(),
            self.interval + MARGIN,
        )
        self.check(True, f"controller restart preserved {setup_key[0]}")
        self.check(self.active_count() >= 1, "stats read works after controller restart")
        for attempt in range(1, 4):
            self.disturb(self.controller)
            self.compose("restart", self.controller, timeout=120)
            self.wait(f"controller ready after restart {attempt}/3", self.ready, 90)
        self.wait(
            "setup rule present after rapid restarts",
            lambda: setup_key in self.routes(),
            self.interval + MARGIN,
        )
        self.check(
            self.status_of(setup_id) == "active", "setup mitigation remains active after 3 restarts"
        )
        self.disturb(self.controller)
        self.compose("kill", "-s", "SIGKILL", self.controller, timeout=30)
        self.wait("controller stopped after SIGKILL", lambda: not self.running(self.controller), 10)
        self.start(self.controller)
        self.wait("controller ready after SIGKILL recovery", self.ready, 90)
        self.check(
            self.status_of(setup_id) == "active", "setup mitigation remains active after SIGKILL"
        )
        self.wait(
            "setup rule present after SIGKILL recovery",
            lambda: setup_key in self.routes(),
            self.interval + MARGIN,
        )
        status, outcome, ids = self.event("203.0.113.11")
        self.check(
            True, f"event ingestion works after SIGKILL recovery (HTTP {status}, status {outcome})"
        )
        self.wait_routes(
            {self.own[mid] for mid in ids}, "event rule present after SIGKILL recovery"
        )

    def test_network(self):
        print("=== nginx outage ===", flush=True)
        _, setup_key = next(iter(self.own.items()))
        self.check(setup_key in self.routes(), "setup rule is at the speaker")
        self.stop("nginx", timeout=60)
        self.wait("API unreachable with nginx stopped", lambda: not self.healthy(), 10)
        self.check(True, "API is unreachable through nginx while nginx is stopped")
        self.start("nginx", timeout=60)
        self.wait("controller ready after nginx restart", self.ready, 30)
        self.check(
            setup_key in self.routes(), "speaker still reports the setup rule after nginx recovery"
        )

    def withdraw(self, mitigation_id):
        if self.status_of(mitigation_id) in ("withdrawn", "expired"):
            return
        status, payload = self.api.post(
            f"/v1/mitigations/{mitigation_id}/withdraw",
            {"reason": "chaos test cleanup"},
            token=self.operator,
        )
        if status == 200:
            return
        if status == 202:
            self.wait(
                f"withdrawal of {mitigation_id}",
                lambda: self.status_of(mitigation_id) in ("withdrawn", "expired"),
                self.interval + 15,
            )
            return
        if (
            status == 409
            and isinstance(payload, dict)
            and payload.get("code") == "mitigation_not_active"
            and self.status_of(mitigation_id) in ("withdrawn", "expired")
        ):
            return
        raise ApiError(status, f"withdraw {mitigation_id}: HTTP {status}: {text(payload)}")

    def cleanup(self):
        errors = []
        if self.project is None:
            return errors
        if self.namespace_broken:
            try:
                self.compose(
                    "up",
                    "-d",
                    "--no-build",
                    "--force-recreate",
                    self.speaker,
                    self.controller,
                    timeout=180,
                )
                self.namespace_broken = False
            except Exception as error:
                errors.append(f"restore GoBGP/controller pair: {error}")
        for service in sorted(self.disturbed):
            try:
                self.compose("start", service, timeout=180)
            except Exception as error:
                errors.append(f"start {service}: {error}")
        if not self.own:
            return errors
        try:
            if "postgres" in self.disturbed:
                self.wait(
                    "PostgreSQL healthy for cleanup",
                    lambda: self.service_healthy("postgres"),
                    90,
                )
            self.wait("controller ready for cleanup", self.ready, 120)
            self.wait("speaker routes readable for cleanup", self.readable, 120)
        except Exception as error:
            errors.append(f"reach controller and speaker for cleanup: {error}")
            return errors
        for mitigation_id in sorted(self.own):
            try:
                self.withdraw(mitigation_id)
            except Exception as error:
                errors.append(f"withdraw {mitigation_id}: {error}")
        own_keys = set(self.own.values())
        if not errors:
            try:
                self.wait(
                    "own rules removed from the speaker",
                    lambda: not (own_keys & self.routes()),
                    self.interval + 15,
                )
                self.check(True, f"withdrew {len(self.own)} own mitigation(s)")
            except Exception as error:
                errors.append(f"own rules remain at the speaker: {error}")
        return errors

    def run(self, target):
        self.resolve()
        print(
            f"Target Compose project '{self.project}' (profile {self.profile}), API {self.api.base}",
            flush=True,
        )
        print("This interrupts the stack; never run it against production.", flush=True)
        self.preflight()
        self.create_setup()
        tests = [
            ("postgres", self.test_postgres),
            ("speaker", self.test_speaker),
            ("prefixd", self.test_prefixd),
            ("network", self.test_network),
        ]
        for _, test in tests if target == "all" else [(target, dict(tests)[target])]:
            test()


def main(argv):
    if len(argv) > 1 or (argv and argv[0] not in TARGETS):
        print(f"Usage: {sys.argv[0]} [{'|'.join(TARGETS)}]", file=sys.stderr)
        return 2
    target = argv[0] if argv else "all"
    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    chaos, code = Chaos(), 0
    try:
        chaos.run(target)
    except KeyboardInterrupt:
        print("INTERRUPTED", file=sys.stderr)
        code = 130
    except Fail as error:
        print(f"FAIL: {error}", file=sys.stderr)
        code = 1
    except Exception:
        import traceback

        traceback.print_exc()
        code = 1
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        for error in chaos.cleanup():
            print(f"CLEANUP FAILED: {error}", file=sys.stderr)
            code = 1
    if code == 0:
        print(f"PASS: {chaos.passed} checks", flush=True)
    else:
        print(f"FAILED after {chaos.passed} passing checks", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
