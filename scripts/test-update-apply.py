#!/usr/bin/env python3
"""Isolated live lab for `prefixdctl update apply` and `update back`.

Requires the debug `test-utils` prefixdctl build and a controller/dashboard
image built from the same tree.  Every case creates its own Compose project
under a private temporary folder and removes only containers, volumes and
images it recorded for that project.  The published v0.31.1 Compose files are
used with .env pins, operator comments, an isolated FlowSpec peer and, for
the disk cases, a pre-created tmpfs data volume. The forward drills include
nginx, Grafana and Prometheus without binding their ports on the host.

Run:
  cargo build --locked --features test-utils --bin prefixdctl --example update_sampler
  python3 scripts/test-update-apply.py \
      --pctl target/debug/prefixdctl \
      --controller-image prefixd:apply-lab \
      --dashboard-image prefixd-dashboard:apply-lab
For the 0.32.0 -> 0.33.0 next-* cases, build the isolated target with
`python3 scripts/update_apply_next.py build --tree . --out <dir> --controller-base
<controller-image> --dashboard-base <dashboard-image>` and pass
`--next-pctl <dir>/prefixdctl`.
Use --case happy --postgres 16 for the smallest real upgrade.
"""

import argparse
import contextlib
import copy
import datetime
import itertools
import json
import os
import pty
import re
import secrets
import select
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import termios
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from types import SimpleNamespace

import update_apply_cases
import update_apply_copy
import update_apply_failures
import update_apply_next
from upgrade_lab import boot_ms, clean_env, docker, require, run, wait_for

ROOT = Path(__file__).resolve().parents[1]
TARGET = "0.32.0"
SOURCE = "0.31.1"
COPY = "prefixd_before_0_32_0"
RUSTBGPD = "ghcr.io/lance0/rustbgpd:0.90.2@sha256:e0eb1e0639eea17dd4e17e3350a724b078d41a12d4c3bab6412f12e00d3f17f1"
REGISTRY_IMAGE = "registry:2"

# Exact published v0.31.1 manifest.  The release policy parser validates every
# field; tests never edit this copy.
PUBLISHED_SOURCE = {
    "schema": "prefixd.release-manifest/v1",
    "release": {
        "repository": "lance0/prefixd",
        "version": "0.31.1",
        "tag": "v0.31.1",
        "commit": "bba568915cd548d4481c49a97825213da13c1905",
        "channel": "stable",
    },
    "signing": {
        "kind": "sigstore-keyless",
        "issuer": "https://token.actions.githubusercontent.com",
        "repository": "lance0/prefixd",
        "workflow": ".github/workflows/release.yml",
    },
    "images": {
        "controller": {
            "repository": "ghcr.io/lance0/prefixd",
            "index_digest": "sha256:b71c505de159f3834b6a0ba4a847f65c718e68f907ce87d404c73e457ae85109",
        },
        "dashboard": {
            "repository": "ghcr.io/lance0/prefixd-dashboard",
            "index_digest": "sha256:f0edec65e30f4d98be27ba3b856e3da55f3c27e44a8523b72c2ecc28f7dde1f9",
        },
    },
    "platforms": ["linux/amd64", "linux/arm64"],
    "artifacts": {
        "prefixd-linux-amd64.tar.gz": "sha256:7ac242ee253fca6aa7e73e20a1c46e0373dad9c838210c523f4908b018cc44b6",
        "prefixd-linux-arm64.tar.gz": "sha256:c1b453c5048013608b2730f61ca43bfad9026ee4c5c7793f3c0091a7c0d5c57c",
        "prefixd-sbom.cdx.json": "sha256:19c4b7ad8d85fd5fdb42ea78a407ba9b19787b1204c0337602b620d17e7adeb4",
    },
    "speaker": {
        "rustbgpd": {"minimum_version": "0.88.0", "qualified_versions": ["0.88.0", "0.90.0"]}
    },
    "upgrades": [
        {
            "from": "0.31.0",
            "guide": "https://github.com/lance0/prefixd/blob/v0.31.1/docs/how-to/upgrading.md#v0310--0311",
            "migration": {"kind": "none", "schema_before": 39, "schema_after": 39},
        },
        {
            "from": "0.30.0",
            "guide": "https://github.com/lance0/prefixd/blob/v0.31.1/docs/how-to/upgrading.md#v0300--0311",
            "migration": {"kind": "one_way", "schema_before": 28, "schema_after": 39},
        },
    ],
}
OLD_CONTROLLER = (
    PUBLISHED_SOURCE["images"]["controller"]["repository"]
    + "@"
    + PUBLISHED_SOURCE["images"]["controller"]["index_digest"]
)
OLD_DASHBOARD = (
    PUBLISHED_SOURCE["images"]["dashboard"]["repository"]
    + "@"
    + PUBLISHED_SOURCE["images"]["dashboard"]["index_digest"]
)

# Published v0.32.0 source manifest. Digests and commit are read from the
# locally verified published images; artifacts are not fetched by the lab.
NEXT_SOURCE = "0.32.0"
NEXT_TARGET = "0.33.0"
NEXT_SOURCE_SCHEMA = 46
NEXT_TARGET_SCHEMA = 47
NEXT_COPY = "prefixd_before_0_33_0"
PUBLISHED_SOURCE_032 = {
    "schema": "prefixd.release-manifest/v1",
    "release": {
        "repository": "lance0/prefixd",
        "version": NEXT_SOURCE,
        "tag": f"v{NEXT_SOURCE}",
        "commit": "44b079cc794f485840aa2f957a5da7f546c248f3",
        "channel": "stable",
    },
    "signing": {
        "kind": "sigstore-keyless",
        "issuer": "https://token.actions.githubusercontent.com",
        "repository": "lance0/prefixd",
        "workflow": ".github/workflows/release.yml",
    },
    "images": {
        "controller": {
            "repository": "ghcr.io/lance0/prefixd",
            "index_digest": "sha256:13880a0a9fe95a6686139cdd3a73178d350d1947776e981fcf7bc85e1bc1d93c",
        },
        "dashboard": {
            "repository": "ghcr.io/lance0/prefixd-dashboard",
            "index_digest": "sha256:3a853b1038fc2e2fa6e7de6b8e9c91a70f9e576782a3194557129d5d476bf293",
        },
    },
    "platforms": ["linux/amd64", "linux/arm64"],
    "artifacts": {
        "prefixd-linux-amd64.tar.gz": "sha256:c982e06f77add5e639af36863ebd921fa8ab43acaaca7bdf29354380751c38ac",
        "prefixd-linux-arm64.tar.gz": "sha256:84da9b24b81f07113aad58897c98f5a1e8094b1fa6bd5a53388dfa4409d4dcf6",
        "prefixd-sbom.cdx.json": "sha256:0646d5b0b7093e144267671eccbb79651e71de4f47ac2ac423a0a00e61ddc4c6",
    },
    "speaker": {
        "rustbgpd": {
            "minimum_version": "0.88.0",
            "qualified_versions": ["0.88.0", "0.90.0", "0.90.2"],
        }
    },
    "upgrades": [
        {
            "from": "0.31.1",
            "guide": "https://github.com/lance0/prefixd/blob/v0.32.0/docs/how-to/upgrading.md#v0311--0320",
            "migration": {"kind": "one_way", "schema_before": 39, "schema_after": 46},
        },
        {
            "from": "0.31.0",
            "guide": "https://github.com/lance0/prefixd/blob/v0.32.0/docs/how-to/upgrading.md#v0310--0320",
            "migration": {"kind": "one_way", "schema_before": 28, "schema_after": 46},
        },
    ],
}
NEXT_OLD_CONTROLLER = (
    PUBLISHED_SOURCE_032["images"]["controller"]["repository"]
    + "@"
    + PUBLISHED_SOURCE_032["images"]["controller"]["index_digest"]
)
NEXT_OLD_DASHBOARD = (
    PUBLISHED_SOURCE_032["images"]["dashboard"]["repository"]
    + "@"
    + PUBLISHED_SOURCE_032["images"]["dashboard"]["index_digest"]
)

FIXED_NAMES = [
    "prefixd",
    "prefixd-nginx",
    "prefixd-postgres",
    "prefixd-rustbgpd",
    "prefixd-dashboard",
    "prefixd-prometheus",
    "prefixd-grafana",
    "prefixd-gobgp",
    "prefixd-gobgp-net",
]
OVERRIDE_ENV = {
    "COMPOSE_PROJECT_NAME",
    "COMPOSE_FILE",
    "COMPOSE_PROFILES",
    "COMPOSE_ENV_FILES",
    "COMPOSE_DISABLE_ENV_FILE",
    "COMPOSE_PATH_SEPARATOR",
    "PREFIXD_IMAGE",
    "PREFIXD_DASHBOARD_IMAGE",
    "PREFIXD_RUSTBGPD_IMAGE",
    "PREFIXD_POSTGRES_MAJOR",
    "POSTGRES_PASSWORD",
    "DOCKER_CONTEXT",
    "DOCKER_HOST",
    "DOCKER_DEFAULT_PLATFORM",
    "PREFIXD_API",
    "PREFIXD_TOKEN",
    "PREFIXD_TOKEN_FILE",
    "PREFIXD_SESSION_COOKIE",
}


def port_in_use(port):
    hex_port = f"{port:04X}"
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) > 3 and fields[3] == "0A":
                local = fields[1].rsplit(":", 1)[-1]
                if local.upper() == hex_port:
                    return True
    return False


def image_id(ref, env=None):
    result = docker(
        "image", "inspect", "--format", "{{.Id}}", ref, timeout=30, check=False, env=env
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


def ensure_image(ref, env=None, timeout=900):
    if image_id(ref, env=env):
        return
    docker("pull", ref, timeout=timeout, env=env)


def http_get(url, token=None, timeout=5):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, response.read().decode("utf-8", "replace")


def http_post_json(url, payload, token=None, timeout=15):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, json.dumps(payload).encode(), headers, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read().decode()
        return response.status, json.loads(body) if body.strip() else {}


def http_try_post_json(url, payload, token=None, timeout=15):
    try:
        return http_post_json(url, payload, token, timeout)
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(body) if body.strip() else {}
        except ValueError:
            parsed = body
        return error.code, parsed


def find_uuid(value):
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except Exception:
            parsed = None
        if isinstance(parsed, (dict, list)):
            found = find_uuid(parsed)
            if found:
                return found
        match = re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value)
        return match.group(0) if match else None
    if isinstance(value, dict):
        for key in ("mitigation_id", "id", "mitigationId"):
            if key in value:
                found = find_uuid(value[key])
                if found:
                    return found
        for item in value.values():
            found = find_uuid(item)
            if found:
                return found
    if isinstance(value, list):
        for item in value:
            found = find_uuid(item)
            if found:
                return found
    return None


# --------------------------------------------------------------------------
# Manifests and owned registry
# --------------------------------------------------------------------------


class Registry:
    def __init__(self, run_id, log=print):
        self.run_id = run_id
        self.log = log
        self.container = None
        self.host = None
        self.port = None
        self.tags = []

    def start(self):
        ensure_image(REGISTRY_IMAGE)
        name = f"prefixd-ua-registry-{self.run_id}"
        self.log(f"Starting {name}", flush=True)
        result = docker(
            "run",
            "-d",
            "--name",
            name,
            "--label",
            f"prefixd.update-apply.run={self.run_id}",
            "-p",
            "127.0.0.1::5000",
            REGISTRY_IMAGE,
            timeout=90,
        )
        self.container = result.stdout.strip()
        require(len(self.container) == 64, f"unexpected registry container id: {self.container!r}")
        port_text = docker("port", self.container, "5000/tcp", timeout=30).stdout.strip()
        match = re.search(r":(\d+)\s*$", port_text.splitlines()[0])
        require(match, f"cannot read registry port from {port_text!r}")
        self.host = "127.0.0.1"
        self.port = int(match.group(1))
        wait_for(
            "owned registry",
            lambda: http_get(f"http://{self.host}:{self.port}/v2/", timeout=2)[0] == 200,
            timeout=30,
        )

    @property
    def authority(self):
        return f"{self.host}:{self.port}"

    def push(self, local_tag, repository, tag):
        target = f"{self.authority}/{repository}:{tag}"
        docker("tag", local_tag, target, timeout=60)
        self.tags.append(target)
        result = docker("push", target, timeout=300)
        match = re.search(r"digest:\s*(sha256:[0-9a-f]{64})", result.stdout + result.stderr)
        require(match, f"docker push printed no digest: {result.stdout}\n{result.stderr}")
        digest = match.group(1)
        # Register the digest reference in the local image store: apply starts
        # containers with --pull=never after verify inspects the reference.
        reference = f"{self.authority}/{repository}@{digest}"
        docker("pull", reference, timeout=120)
        self.tags.append(reference)
        return digest

    def stop(self):
        for tag in self.tags:
            docker("image", "rm", tag, timeout=30, check=False)
        if self.container:
            docker("rm", "-fv", self.container, timeout=60, check=False)
            self.container = None


class Lab:
    def __init__(
        self,
        root,
        registry,
        commit,
        controller_tag,
        dashboard_tag,
        next_controller_tag=None,
        next_dashboard_tag=None,
    ):
        self.root = root
        self.dir = root / "manifests"
        self.dir.mkdir(mode=0o700, parents=True)
        self.next_dir = root / "next-manifests"
        self.next_dir.mkdir(mode=0o700, parents=True)
        self.registry = registry
        self.commit = commit
        self.controller_tag = controller_tag
        self.dashboard_tag = dashboard_tag
        self.next_controller_tag = next_controller_tag
        self.next_dashboard_tag = next_dashboard_tag
        self.reached = self.dir / "reached"

    def build(self):
        controller_digest = self.registry.push(
            self.controller_tag, "prefixd", f"apply-lab-{self.registry.run_id}"
        )
        dashboard_digest = self.registry.push(
            self.dashboard_tag, "prefixd-dashboard", f"apply-lab-{self.registry.run_id}"
        )
        self.controller_ref = f"{self.registry.authority}/prefixd@{controller_digest}"
        self.dashboard_ref = f"{self.registry.authority}/prefixd-dashboard@{dashboard_digest}"
        self.controller_digest = controller_digest
        self.dashboard_digest = dashboard_digest
        if self.next_controller_tag:
            next_controller_digest = self.registry.push(
                self.next_controller_tag, "prefixd", f"apply-lab-next-{self.registry.run_id}"
            )
            next_dashboard_digest = self.registry.push(
                self.next_dashboard_tag,
                "prefixd-dashboard",
                f"apply-lab-next-{self.registry.run_id}",
            )
            self.next_controller_ref = f"{self.registry.authority}/prefixd@{next_controller_digest}"
            self.next_dashboard_ref = (
                f"{self.registry.authority}/prefixd-dashboard@{next_dashboard_digest}"
            )
            next_source = copy.deepcopy(PUBLISHED_SOURCE_032)
            (self.next_dir / f"v{NEXT_SOURCE}.json").write_text(
                json.dumps(next_source, indent=2) + "\n"
            )
            next_target = copy.deepcopy(PUBLISHED_SOURCE_032)
            next_target["release"]["version"] = NEXT_TARGET
            next_target["release"]["tag"] = f"v{NEXT_TARGET}"
            next_target["release"]["commit"] = self.commit
            next_target["images"]["controller"]["index_digest"] = next_controller_digest
            next_target["images"]["dashboard"]["index_digest"] = next_dashboard_digest
            next_target["speaker"]["rustbgpd"]["qualified_versions"] = [
                "0.88.0",
                "0.90.0",
                "0.90.2",
            ]
            next_target["upgrades"] = [
                {
                    "from": NEXT_SOURCE,
                    "guide": f"https://github.com/lance0/prefixd/blob/v{NEXT_TARGET}/docs/how-to/upgrading.md#v0320--0330",
                    "migration": {
                        "kind": "one_way",
                        "schema_before": NEXT_SOURCE_SCHEMA,
                        "schema_after": NEXT_TARGET_SCHEMA,
                    },
                }
            ]
            (self.next_dir / f"v{NEXT_TARGET}.json").write_text(
                json.dumps(next_target, indent=2) + "\n"
            )
            self.next_old_controller_id = image_id(NEXT_OLD_CONTROLLER)
            self.next_old_dashboard_id = image_id(NEXT_OLD_DASHBOARD)
            self.next_controller_id = image_id(self.next_controller_ref)
            self.next_dashboard_id = image_id(self.next_dashboard_ref)
            require(self.next_old_controller_id, "published v0.32.0 controller image is not local")
            require(self.next_old_dashboard_id, "published v0.32.0 dashboard image is not local")
            require(self.next_controller_id, "pushed next controller image is not local")
            require(self.next_dashboard_id, "pushed next dashboard image is not local")
        source = copy.deepcopy(PUBLISHED_SOURCE)
        (self.dir / "v0.31.1.json").write_text(json.dumps(source, indent=2) + "\n")
        target = copy.deepcopy(PUBLISHED_SOURCE)
        target["release"]["version"] = TARGET
        target["release"]["tag"] = f"v{TARGET}"
        target["release"]["commit"] = self.commit
        target["images"]["controller"]["index_digest"] = controller_digest
        target["images"]["dashboard"]["index_digest"] = dashboard_digest
        target["speaker"]["rustbgpd"]["qualified_versions"] = ["0.88.0", "0.90.0", "0.90.2"]
        target["upgrades"] = [
            {
                "from": SOURCE,
                "guide": f"https://github.com/lance0/prefixd/blob/v{TARGET}/docs/how-to/upgrading.md#v0311--0320",
                "migration": {"kind": "one_way", "schema_before": 39, "schema_after": 46},
            }
        ]
        (self.dir / "v0.32.0.json").write_text(json.dumps(target, indent=2) + "\n")
        self.old_controller_id = image_id(OLD_CONTROLLER)
        self.old_dashboard_id = image_id(OLD_DASHBOARD)
        self.new_controller_id = image_id(self.controller_ref)
        self.new_dashboard_id = image_id(self.dashboard_ref)
        require(self.old_controller_id, "published v0.31.1 controller image is not local")
        require(self.old_dashboard_id, "published v0.31.1 dashboard image is not local")
        require(self.new_controller_id, "pushed branch controller image is not local")
        require(self.new_dashboard_id, "pushed branch dashboard image is not local")

    def env(self, barrier=None, next_lab=False):
        env = clean_env()
        env["PREFIXD_UPDATE_LAB"] = str(self.next_dir if next_lab else self.dir)
        env["PREFIXD_UPDATE_REGISTRY"] = self.registry.authority
        if barrier:
            env["PREFIXD_UPDATE_BARRIER"] = barrier
        return env

    def reached_path(self):
        next_lab = getattr(getattr(self, "current", None), "next_lab", False)
        return (self.next_dir if next_lab else self.dir) / "reached"

    def clear_reached(self):
        for path in (self.dir / "reached", self.next_dir / "reached"):
            with contextlib.suppress(FileNotFoundError):
                path.unlink()

    def wait_reached(self, step, timeout=90):
        def check():
            if self.current.proc.poll() is not None:
                code = self.current.wait()
                raise AssertionError(
                    f"exited {code} before {step}: {self.current.stdout} {self.current.stderr}"
                )
            try:
                text = self.reached_path().read_text().strip()
            except OSError:
                return False
            return text == step

        wait_for(f"barrier {step}", check, timeout=timeout, interval=0.02)

    def release(self, step):
        path = self.reached_path()
        require(
            path.is_file() and path.read_text().strip() == step,
            f"barrier {step} is not reached",
        )
        path.unlink()


# --------------------------------------------------------------------------
# Speaker sampling sidecar
# --------------------------------------------------------------------------


class Sample:
    __slots__ = ("error", "rc", "routes", "time_ms")

    def __init__(self, time_ms, rc, routes, error=None):
        self.time_ms = time_ms
        self.rc = rc
        self.routes = routes
        self.error = error


class Sampler:
    def __init__(self, stack, out_dir, *, binary=None):
        self.stack = stack
        self.binary = binary or stack.ctx.sampler
        self.out_dir = out_dir
        self.out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.out_dir.chmod(0o777)
        self.samples_file = self.out_dir / "samples.txt"
        self.container = None

    def start(self):
        stack = self.stack
        volume = stack.volume_name("rustbgpd-runtime")
        name = f"prefixd-ua-sampler-{stack.run_id}"
        cmd = [
            "run",
            "-d",
            "--name",
            name,
            "--label",
            f"prefixd.update-apply.run={stack.run_id}",
            "--network",
            "none",
            "--user",
            "999:999",
            "--entrypoint",
            "/update_sampler",
            "-v",
            f"{volume}:/run/rustbgpd:ro",
            "-v",
            f"{self.binary}:/update_sampler:ro",
            "-v",
            f"{self.out_dir}:/out",
            stack.controller_image_ref(),
        ]
        result = docker(*cmd, timeout=60)
        self.container = result.stdout.strip()
        require(len(self.container) == 64, "unexpected sampler container id")
        stack.note(f"speaker sampler {self.container}")

    def _read_complete(self, *, latest=False):
        try:
            with self.samples_file.open("rb") as stream:
                if latest:
                    stream.seek(max(0, os.fstat(stream.fileno()).st_size - 65536))
                data = stream.read()
        except FileNotFoundError:
            return []
        if not data.endswith(b"\n"):
            data = data[: data.rfind(b"\n") + 1]
        lines = data.splitlines()
        if latest:
            lines = lines[-1:]
        samples = []
        for line in lines:
            timestamp, body = line.split(b"\t", 1)
            time_ms = int(float(timestamp) * 1000)
            routes = json.loads(body)
            if routes is None:
                samples.append(Sample(time_ms, 1, {}, "injection view unavailable or incomplete"))
            else:
                samples.append(Sample(time_ms, 0, routes))
        return samples

    def samples(self):
        return self._read_complete()

    def latest(self):
        samples = self._read_complete(latest=True)
        return samples[-1] if samples else None

    def wait_routes(self, prefixes, timeout=30):
        prefixes = set(prefixes)

        def check():
            sample = self.latest()
            if sample is None or sample.rc != 0:
                return False
            return prefixes.issubset(sample.routes)

        wait_for(f"speaker routes {sorted(prefixes)}", check, timeout=timeout)

    def stop(self):
        if self.container:
            docker("rm", "-fv", self.container, timeout=60, check=False)
            self.container = None


# --------------------------------------------------------------------------
# Compose project
# --------------------------------------------------------------------------


class ContainerMonitor(threading.Thread):
    def __init__(self, stack):
        super().__init__(daemon=True)
        self.stack = stack
        self.stop_flag = threading.Event()
        self.events = []  # (boot_ms, image_id, running, status, restart_count)
        self.lock = threading.Lock()

    def run(self):
        while not self.stop_flag.is_set():
            try:
                info = self.stack.service_container("prefixd-rustbgpd")
                if info is not None:
                    row = (
                        boot_ms(),
                        info["Image"],
                        bool(info["State"]["Running"]),
                        info["State"]["Status"],
                        info.get("RestartCount", 0),
                    )
                    with self.lock:
                        if not self.events or self.events[-1][1:] != row[1:]:
                            self.events.append(row)
            except Exception:
                pass
            self.stop_flag.wait(0.1)

    def stop(self):
        self.stop_flag.set()
        self.join(timeout=5)

    def snapshot(self):
        with self.lock:
            return list(self.events)


class Stack:
    def __init__(
        self,
        ctx,
        major,
        case,
        *,
        tmpfs_mb=None,
        source=SOURCE,
        next_lab=False,
        https=False,
        nginx=None,
    ):
        self.next_lab = next_lab
        if next_lab:
            self.source = NEXT_SOURCE
            self.target = NEXT_TARGET
            self.source_schema = NEXT_SOURCE_SCHEMA
            self.target_schema = NEXT_TARGET_SCHEMA
            self.copy = NEXT_COPY
        else:
            self.source = source
            self.target = TARGET
            self.source_schema = 39
            self.target_schema = 46
            self.copy = COPY
        self.https = https
        self.ca_cert = None
        self.ctx = ctx
        self.major = major
        self.case = case
        self.tmpfs_mb = tmpfs_mb
        self.run_id = uuid.uuid4().hex[:10]
        self.project = ctx.work_root / "projects" / f"prefixd-ua-{self.run_id}-{case}-p{major}"
        self.logs = ctx.work_root / "logs" / f"{case}-p{major}-{self.run_id}"
        self.logs.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.log = (self.logs / "lab.log").open("a")
        self.owned_ids = []
        self.secrets = set()
        self.sampler = None
        self.monitor = None
        self.config = None
        self.project_name = f"prefixd-ua-{self.run_id}-{case}-p{major}"
        self.controller_ip = None
        self.dashboard_ip = None
        self.use_nginx = (
            nginx
            if nginx is not None
            else (
                case == "happy"
                or case.startswith(("kill-", "up-", "env-", "reboot-", "copy-", "next-"))
            )
        )

    def old_controller_id(self):
        lab = self.ctx.lab
        return lab.next_old_controller_id if self.next_lab else lab.old_controller_id

    def old_dashboard_id(self):
        lab = self.ctx.lab
        return lab.next_old_dashboard_id if self.next_lab else lab.old_dashboard_id

    def new_controller_id(self):
        lab = self.ctx.lab
        return lab.next_controller_id if self.next_lab else lab.new_controller_id

    def new_dashboard_id(self):
        lab = self.ctx.lab
        return lab.next_dashboard_id if self.next_lab else lab.new_dashboard_id

    def new_image_refs(self):
        lab = self.ctx.lab
        if self.next_lab:
            return [lab.next_controller_ref, lab.next_dashboard_ref]
        return [lab.controller_ref, lab.dashboard_ref]

    def ingress_context(self):
        require(self.https and self.ca_cert, "HTTPS ingress is not configured")
        return ssl.create_default_context(cafile=str(self.ca_cert))

    def ingress_get(self, path="/v1/ready", timeout=5):
        if self.https:
            request = urllib.request.Request(self.ingress + path)
            with urllib.request.urlopen(
                request, timeout=timeout, context=self.ingress_context()
            ) as response:
                return response.status, response.read().decode("utf-8", "replace")
        return http_get(self.ingress + path, timeout=timeout)

    def write_https_cert(self, ip):
        tls = self.project / ".prefixd" / "tls"
        tls.mkdir(mode=0o700, parents=True, exist_ok=True)
        key, cert = tls / "server.key", tls / "server.crt"
        run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "2",
                "-sha256",
                "-subj",
                "/CN=prefixd-lab",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
                "-addext",
                "extendedKeyUsage=serverAuth",
                "-addext",
                f"subjectAltName=IP:{ip},IP:127.0.0.1,DNS:localhost",
            ],
            timeout=30,
        )
        key.chmod(0o600)
        self.ca_cert = cert

    def controller_image_ref(self):
        lab = self.ctx.lab
        return lab.next_controller_ref if self.next_lab else lab.controller_ref

    def sampler_binary(self):
        if self.next_lab:
            return self.ctx.next_sampler
        return self.ctx.sampler

    @property
    def api_base(self):
        require(self.controller_ip, "controller address not known")
        return f"http://{self.controller_ip}:8080"

    @property
    def dashboard_url(self):
        require(self.dashboard_ip, "dashboard address not known")
        return f"http://{self.dashboard_ip}:3000"

    def container_ip(self, service):
        info = self.service_container(service)
        require(info is not None, f"{service} container missing")
        networks = info.get("NetworkSettings", {}).get("Networks", {})
        for settings in networks.values():
            address = settings.get("IPAddress")
            if address:
                return address
        raise AssertionError(f"{service} container has no network address")

    def core_services(self):
        return ["prefixd-rustbgpd", "postgres", "dashboard", "rustbgpd"]

    def note(self, message):
        line = f"{datetime.datetime.now(datetime.UTC).isoformat()} {message}"
        print(f"[{self.case} p{self.major}] {message}", flush=True)
        print(line, file=self.log, flush=True)

    def clean_env(self, extra=None, path_prefix=None):
        return clean_env(extra, path_prefix)

    def compose(self, *args, input=None, timeout=180, check=True, env=None, path_prefix=None):
        return run(
            ["docker", "compose", *args],
            cwd=self.project,
            env=env or self.clean_env(path_prefix=path_prefix),
            timeout=timeout,
            input=input,
            check=check,
        )

    def volume_name(self, key):
        require(self.config is not None, "Compose config not rendered")
        entry = self.config["volumes"][key]
        return entry.get("name") or f"{self.config['name']}_{key}"

    def service_container(self, service):
        ids = docker(
            "ps",
            "-a",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={self.project_name}",
            "--filter",
            f"label=com.docker.compose.service={service}",
            "--format",
            "{{.ID}}",
            timeout=20,
        ).stdout.splitlines()
        ids = [line.strip() for line in ids if line.strip()]
        if not ids:
            return None
        if len(ids) != 1:
            # During a Compose replacement the newly created container and
            # its stopped predecessor briefly share the service label.
            raise RuntimeError(f"multiple containers for {service}: {ids}")
        result = docker("inspect", "--type", "container", ids[0], timeout=20)
        return json.loads(result.stdout)[0]

    def containers(self):
        ids = docker(
            "ps",
            "-a",
            "--no-trunc",
            "--filter",
            f"label=com.docker.compose.project={self.project_name}",
            "--format",
            "{{.ID}}",
            timeout=20,
        ).stdout.splitlines()
        ids = [line.strip() for line in ids if line.strip()]
        if not ids:
            return {}
        result = docker("inspect", "--type", "container", *ids, timeout=30)
        data = json.loads(result.stdout)
        out = {}
        for item in data:
            service = item["Config"]["Labels"].get("com.docker.compose.service", "?")
            out[service] = item
        return out

    def wait_healthy(self):
        reasons = None

        def healthy():
            nonlocal reasons
            status, body = http_get(self.api_base + "/v1/health/detail", self.token("cli.token"))
            health = json.loads(body)
            observed = [r["code"] for r in health.get("reasons", [])]
            if reasons != observed:
                self.note(f"health {status} {health['status']}: {observed}")
                reasons = observed
            return status == 200 and health["status"] == "healthy"

        wait_for("healthy controller", healthy, timeout=45, interval=0.3)

    def require_ready(self, timeout=180):
        def check():
            try:
                status, _body = http_get(self.api_base + "/v1/ready", timeout=2)
                return status == 200
            except Exception:
                return False

        wait_for("controller /v1/ready", check, timeout=timeout)

    def sql(self, query, db="prefixd", timeout=45, check=True):
        result = self.compose(
            "exec",
            "-T",
            "postgres",
            "psql",
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "prefixd",
            "-d",
            db,
            "-c",
            query,
            timeout=timeout,
            check=False,
        )
        if check and result.returncode != 0:
            raise RuntimeError(f"psql failed: {result.stderr.strip()}")
        return result.stdout.strip() if result.returncode == 0 else None

    def env_path(self):
        return self.project / ".env"

    def state_path(self):
        return self.project / ".prefixd" / "update.json"

    def cli_token_path(self):
        return self.project / ".prefixd" / "cli.token"

    def token(self, name):
        return (self.project / ".prefixd" / name).read_text().strip()

    def ctl(self, *args, input=None, timeout=60, fmt="json", check=True):
        token = self.token("cli.token")
        result = self.compose(
            "exec",
            "-T",
            "-e",
            "PREFIXD_TOKEN_FILE=/dev/stdin",
            "prefixd-rustbgpd",
            "prefixdctl",
            "--format",
            fmt,
            *args,
            input=token if input is None else input,
            timeout=timeout,
            check=check,
        )
        return result.stdout if check else result

    def setup(self):
        self.project.mkdir(mode=0o700, parents=True)
        archive = self.logs / f"v{self.source}.tar"
        run(
            ["git", "-C", str(ROOT), "archive", "-o", str(archive), f"v{self.source}"],
            timeout=120,
        )
        run(["tar", "-xf", str(archive), "-C", str(self.project)], timeout=120)
        archive.unlink()
        password = secrets.token_hex(32)
        self.secrets.add(password)

        def source_image(role):
            if self.next_lab:
                image = PUBLISHED_SOURCE_032["images"][role]
                return f"{image['repository']}@{image['index_digest']}"
            image = PUBLISHED_SOURCE["images"][role]
            if self.source != SOURCE:
                return f"{image['repository']}:{self.source}"
            return f"{image['repository']}@{image['index_digest']}"

        env_text = (
            "# operator deployment notes: keep this comment and order\n"
            "COMPOSE_PROFILES=rustbgpd\n"
            + ("COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml\n" if self.https else "")
            + f"PREFIXD_POSTGRES_MAJOR={self.major}\n"
            f"POSTGRES_PASSWORD={password}\n"
            "# speaker on the qualified 0.90.2 build\n"
            f"PREFIXD_RUSTBGPD_IMAGE={RUSTBGPD}\n"
            "# published release images; updated by prefixdctl update apply\n"
            f"PREFIXD_IMAGE={source_image('controller')}\n"
            f"PREFIXD_DASHBOARD_IMAGE={source_image('dashboard')}\n"
            "\n# end of operator notes\n"
        )
        self.env_path().write_text(env_text)
        self.env_path().chmod(0o600)
        # Documented first step for a Compose deployment.
        run(
            [str(self.project / "scripts/compose-bootstrap.sh"), "env", "rustbgpd"],
            cwd=self.project,
            env=self.clean_env(),
            timeout=120,
        )
        rendered = self.compose("config", "--format", "json", timeout=60).stdout
        self.config = json.loads(rendered)
        self.project_name = self.config["name"]
        for service in self.config["services"].values():
            image = service.get("image")
            if image and not image.startswith("prefixd:"):
                ensure_image(image, timeout=900)
        if self.tmpfs_mb:
            self.create_tmpfs_volume()
        # Reserve the peer's network namespace before starting the speaker.
        # With no peer the first export observation correctly degrades health.
        self.compose("up", "-d", "postgres")
        self.peer_net = self.sidecar(
            "edge-net",
            "--network",
            self.config["networks"]["default"]["name"],
            "--entrypoint",
            "sleep",
            self.config["services"]["postgres"]["image"],
            "1800",
        )
        edge_ip = docker(
            "inspect",
            "--format",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            self.peer_net,
        ).stdout.strip()
        require(re.fullmatch(r"[0-9.]+", edge_ip), "edge address unavailable")
        speaker = self.project / "configs/rustbgpd.toml"
        template = speaker.read_text()
        speaker.write_text(template.replace("192.0.2.1", edge_ip))
        self.compose("up", "-d", "--wait", "--no-build", *self.core_services(), timeout=360)
        # A new container can have a different address during a single
        # invocation. Use the shipped proxy as the stable operator endpoint.
        if self.use_nginx:
            if self.https:
                self.write_https_cert("127.0.0.1")
            self.compose("run", "-d", "--no-deps", "nginx", timeout=60)
            if self.case == "happy":
                for service in ("prometheus", "grafana"):
                    self.compose("run", "-d", "--no-deps", service, timeout=60)
            ip = self.container_ip("nginx")
            if self.https:
                self.write_https_cert(ip)
                nginx = self.service_container("nginx")
                require(nginx is not None, "nginx container missing")
                docker("restart", nginx["Id"], timeout=30)
                self.ingress = "https://" + ip
            else:
                self.ingress = "http://" + ip
            wait_for(
                "nginx ready",
                lambda: self.ingress_get("/v1/ready", timeout=5)[0] == 200,
                timeout=30,
            )
        self.owned_ids = [item["Id"] for item in self.containers().values()]
        self.log_ids("core")
        edge = self.project / "edge.toml"
        self.speaker_ip = self.container_ip("rustbgpd")
        edge.write_text(
            template.replace("192.0.2.1", self.speaker_ip)
            .replace("asn = 65010", "asn = 65001")
            .replace("remote_asn = 65001", "remote_asn = 65010")
            .replace("10.10.0.10", "192.0.2.2")
            .replace(
                'import_chain = ["reject-edge-routes"]', 'import_chain = ["distribute-mitigation"]'
            )
            .replace(
                'export_chain = ["distribute-mitigation"]', 'export_chain = ["reject-edge-routes"]'
            )
        )
        edge.chmod(0o644)
        self.edge = self.sidecar(
            "edge",
            "--network",
            f"container:{self.peer_net}",
            "--user",
            "999:999",
            "--tmpfs",
            "/run/rustbgpd:uid=999,gid=999,mode=0700",
            "-v",
            f"{edge}:/etc/rustbgpd/config.toml:ro",
            RUSTBGPD,
        )
        self.controller_ip = self.container_ip("prefixd-rustbgpd")
        self.dashboard_ip = self.container_ip("dashboard")
        self.require_ready(timeout=180)
        # Create the dashboard Admin first so the documented token bootstrap
        # never needs a terminal prompt.
        admin_password = secrets.token_hex(16)
        self.secrets.add(admin_password)
        self.create_admin(admin_password)
        self.admin_password = admin_password
        run(
            [str(self.project / "scripts/compose-bootstrap.sh"), "rustbgpd"],
            cwd=self.project,
            env=self.clean_env(),
            timeout=180,
        )
        for path in (self.project / ".prefixd").glob("*.token"):
            self.secrets.add(path.read_text().strip())
        require(self.cli_token_path().is_file(), "bootstrap did not write cli.token")
        self.sampler = Sampler(self, self.logs / "sampler", binary=self.sampler_binary())
        self.sampler.start()
        self.log_ids("after setup")
        self.note("setup complete")

    def sidecar(self, suffix, *args):
        name = f"prefixd-ua-{self.run_id}-{suffix}"
        self.note(f"starting {name}")
        return docker(
            "run", "-d", "--name", name, "--label", f"prefixd.update-apply.run={self.run_id}", *args
        ).stdout.strip()

    def create_admin(self, password):
        """Answer the hidden password prompt over a pty, never argv or env."""
        master, slave = pty.openpty()
        attributes = termios.tcgetattr(slave)
        attributes[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attributes)
        proc = subprocess.Popen(
            [
                "docker",
                "compose",
                "exec",
                "-e",
                "TERM=xterm",
                "prefixd-rustbgpd",
                "prefixdctl",
                "operators",
                "create",
                "--username",
                "admin",
                "--role",
                "admin",
            ],
            cwd=str(self.project),
            env=self.clean_env(),
            stdin=slave,
            stdout=slave,
            stderr=slave,
            close_fds=True,
        )
        os.close(slave)
        sent = False
        output = ""
        deadline = time.monotonic() + 15
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.2)
                if ready:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    text = chunk.decode("utf-8", "replace")
                    output += text
                    if "\x1b[6n" in text:
                        os.write(master, b"\x1b[1;1R")
                    if not sent and "password" in output.lower():
                        # inquire reads raw Enter and prompts again for confirmation.
                        os.write(master, ((password + "\r") * 2).encode())
                        sent = True
                if proc.poll() is not None:
                    break
            code = proc.wait(timeout=max(1, deadline - time.monotonic()))
        finally:
            os.close(master)
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
        assert_no_secrets(self, output, "operator create output")
        require(sent, f"admin password prompt never appeared: {output!r}")
        require(code == 0, f"operator create failed ({code}): {output}")

    def log_ids(self, label):
        with (self.logs / "owned-containers.log").open("a") as owned:
            print(f"{label}: {self.owned_ids}", file=owned)

    def create_tmpfs_volume(self):
        key = "postgres-data" if self.major == "16" else "postgres18-data"
        name = f"{self.config['name']}_{key}"
        docker(
            "volume",
            "create",
            "--driver",
            "local",
            "--label",
            f"com.docker.compose.project={self.config['name']}",
            "--label",
            f"com.docker.compose.volume={key}",
            "--opt",
            "type=tmpfs",
            "--opt",
            "device=tmpfs",
            "--opt",
            f"o=size={self.tmpfs_mb}m",
            name,
            timeout=60,
        )
        self.owned_ids.append(name)

    def add_short_rule(self, ttl):
        victim = "203.0.113.12"
        out = self.ctl(
            "mitigations",
            "create",
            victim,
            "--protocol",
            "udp",
            "--dst-ports",
            "53",
            "--ttl-seconds",
            str(ttl),
            "--reason",
            "upgrade lab short rule",
        )
        mid = find_uuid(out)
        require(mid, f"no mitigation id from short create: {out[:300]}")
        self.sampler.wait_routes({victim + "/32"}, timeout=30)
        return victim, mid

    def seed(self, *, short_ttl=None, detector=True):
        prefix = "203.0.113."
        victims = {}
        # Long leased rules from the operator token.
        for idx, ttl in ((10, 1800), (11, 1200)):
            victim = prefix + str(idx)
            out = self.ctl(
                "mitigations",
                "create",
                victim,
                "--protocol",
                "udp",
                "--dst-ports",
                "53",
                "--ttl-seconds",
                str(ttl),
                "--reason",
                f"upgrade lab rule {idx}",
            )
            mid = find_uuid(out)
            require(mid, f"no mitigation id from create {victim}: {out[:300]}")
            victims[victim] = mid
        # One ended rule: create then withdraw before upgrading.
        ended_victim = prefix + "13"
        out = self.ctl(
            "mitigations",
            "create",
            ended_victim,
            "--protocol",
            "udp",
            "--dst-ports",
            "53",
            "--ttl-seconds",
            "300",
            "--reason",
            "upgrade lab ended rule",
        )
        ended_id = find_uuid(out)
        require(ended_id, f"no mitigation id from ended create: {out[:300]}")
        self.ctl("mitigations", "withdraw", ended_id, "--reason", "upgrade lab ended")
        # One detector-origin rule through the ingest boundary.
        detector_victim = prefix + "14"
        if detector:
            token = self.token("fastnetmon.token")
            timestamp = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            status, body = http_post_json(
                self.api_base + "/v1/events",
                {
                    "timestamp": timestamp,
                    "source": "fastnetmon",
                    "victim_ip": detector_victim,
                    "vector": "icmp_flood",
                    "bps": 1200000000,
                    "pps": 800000,
                    "confidence": 0.95,
                    "action": "ban",
                },
                token=token,
            )
            require(200 <= status < 300, f"detector event failed: {status} {body}")

            def detector_row():
                value = self.sql(
                    f"SELECT mitigation_id FROM mitigations WHERE victim_ip='{detector_victim}' "
                    "AND status IN ('active','pending') LIMIT 1"
                )
                return value or None

            detector_id = wait_for("detector mitigation", detector_row, timeout=30)
            victims[detector_victim] = detector_id
        wait_for(
            "ended rule settles",
            lambda: (
                self.sql(f"SELECT status FROM mitigations WHERE mitigation_id='{ended_id}'")
                in ("withdrawn", "expired", "rejected")
                and self.sql("SELECT count(*) FROM withdrawal_requests WHERE completed_at IS NULL")
                == "0"
            ),
            timeout=30,
        )
        prefixes = {victim + "/32" for victim in victims}
        self.sampler.wait_routes(prefixes, timeout=45)
        self.wait_healthy()
        return {
            "victims": victims,
            "ended_id": ended_id,
            "ended_victim": ended_victim,
            "short_victim": None,
        }

    # ----- observations ---------------------------------------------------

    def container_snapshot(self, service):
        info = self.service_container(service)
        if info is None:
            return None
        return {
            "id": info["Id"],
            "image_id": info["Image"],
            "restart_count": info.get("RestartCount", 0),
            "running": info["State"]["Running"],
            "status": info["State"]["Status"],
        }

    def schema(self):
        return int(self.sql("SELECT COALESCE(max(version),0) FROM schema_migrations") or 0)

    def db_oids(self):
        text = self.sql(
            "SELECT string_agg(datname || ':' || oid::text, ',' ORDER BY datname) "
            "FROM pg_database WHERE datname LIKE 'prefixd%'"
        )
        out = {}
        for item in (text or "").split(","):
            if ":" in item:
                name, oid = item.split(":", 1)
                out[name] = int(oid)
        return out

    def mitigations(self):
        text = self.sql(
            "SELECT COALESCE(json_agg(json_build_object("
            "'id', mitigation_id, 'victim', victim_ip, 'status', status, "
            "'expires_at', expires_at, 'created_at', created_at, "
            "'action', action_type, 'params', action_params_json, 'match', match_json"
            ") ORDER BY mitigation_id), '[]'::json) FROM mitigations"
        )
        return json.loads(text or "[]")

    def audit(self):
        text = self.sql(
            "SELECT COALESCE(json_agg(json_build_object("
            "'id', audit_id, 'ts', timestamp, 'actor_type', actor_type, "
            "'actor_id', actor_id, 'action', action, 'target_type', target_type, "
            "'target_id', target_id, 'details', details_json"
            ") ORDER BY audit_id), '[]'::json) FROM audit_log"
        )
        return json.loads(text or "[]")

    def metrics(self):
        script = (
            "exec 3<>/dev/tcp/127.0.0.1/8080; "
            "printf 'GET /metrics HTTP/1.0\\r\\n\\r\\n' >&3; cat <&3"
        )
        result = self.compose(
            "exec",
            "-T",
            "prefixd-rustbgpd",
            "bash",
            "-c",
            script,
            timeout=20,
            check=False,
        )
        metrics = {}
        for line in (result.stdout or "").splitlines():
            if line.startswith("#") or not line.strip():
                continue
            key = line.split("{", 1)[0].split(" ", 1)[0]
            try:
                value = float(line.rsplit(" ", 1)[1])
            except Exception:
                continue
            metrics[key] = metrics.get(key, 0.0) + value
            if 'status="error"' in line:
                metrics[key + ":error"] = metrics.get(key + ":error", 0.0) + value
        return metrics

    def state(self):
        path = self.state_path()
        if not path.exists():
            return None
        raw = path.read_text()
        for secret in self.secrets:
            require(secret and secret not in raw, "secret leaked in state file")
        require((path.stat().st_mode & 0o777) == 0o600, "state file mode is not 0600")
        return json.loads(raw)

    # ----- lifecycle actions ---------------------------------------------

    def plain_up(self, timeout=240):
        result = self.compose(
            "up", "-d", "--no-build", *self.core_services(), timeout=timeout, check=False
        )
        with (self.logs / "plain-up.log").open("a") as log:
            log.write(f"--- exit {result.returncode}\n{result.stdout}\n{result.stderr}\n")
        return result

    def compose_down(self, timeout=180):
        result = self.compose("down", timeout=timeout, check=False)
        with (self.logs / "plain-down.log").open("a") as log:
            log.write(f"--- exit {result.returncode}\n{result.stdout}\n{result.stderr}\n")
        return result

    def reconnect_lab(self):
        # Docker assigns new bridge addresses in start order. Refresh only
        # the lab endpoints, never the deployment configuration.
        self.ingress = "http://" + self.container_ip("nginx")
        self.reconnect_edge()

    def reconnect_edge(self):
        address = self.container_ip("rustbgpd")
        if address != self.speaker_ip:
            edge = self.project / "edge.toml"
            edge.write_text(edge.read_text().replace(self.speaker_ip, address))
            docker("restart", "-t", "2", self.edge, timeout=30)
            self.speaker_ip = address

    def simulate_reboot(self):
        """Abrupt power-off then daemon start of containers that were running."""
        containers = self.containers()
        running = []
        for item in containers.values():
            state = item["State"]
            if state.get("Running") or state.get("Status") == "restarting":
                running.append(item["Id"])
        self.note(f"reboot emulation: {len(running)} running containers")
        for cid in running:
            docker("kill", "-s", "KILL", cid, timeout=20, check=False)

        def stopped():
            for cid in running:
                result = docker(
                    "inspect", "--format", "{{.State.Running}}", cid, timeout=15, check=False
                )
                if result.returncode == 0 and result.stdout.strip() == "true":
                    return False
            return True

        wait_for("containers stopped for reboot", stopped, timeout=30)
        time.sleep(0.5)
        for cid in running:
            docker("start", cid, timeout=30)
        self.reconnect_lab()
        wait_for(
            "PostgreSQL accepts queries after reboot",
            lambda: self.sql("SELECT 1", check=False) == "1",
            timeout=90,
        )
        wait_for(
            "speaker answers after reboot",
            lambda: self.sampler.latest() is not None and self.sampler.latest().rc == 0,
            timeout=90,
        )

    def restart_speaker(self):
        info = self.service_container("rustbgpd")
        require(info is not None, "speaker container missing")
        docker("restart", info["Id"], timeout=60)

    def fill_disk(self, leave_mb):
        key = "postgres-data" if self.major == "16" else "postgres18-data"
        volume = self.volume_name(key)
        image = self.config["services"]["postgres"]["image"]
        script = (
            "avail=$(df -Pm /v | awk 'NR==2{print $4}'); "
            f"leave={leave_mb}; "
            'if [ "$avail" -gt "$leave" ]; then '
            "dd if=/dev/zero of=/v/prefixd-ua-filler bs=1M count=$((avail-leave)) status=none; "
            "fi; df -Pm /v | tail -1"
        )
        name = f"prefixd-ua-fill-{self.run_id}"
        self.note(f"disk filler {name}")
        result = docker(
            "run",
            "--rm",
            "--name",
            name,
            "--label",
            f"prefixd.update-apply.run={self.run_id}",
            "--entrypoint",
            "sh",
            "-v",
            f"{volume}:/v",
            image,
            "-c",
            script,
            timeout=120,
        )
        self.note(f"disk filled: {result.stdout.strip()}")

    def free_disk(self):
        key = "postgres-data" if self.major == "16" else "postgres18-data"
        volume = self.volume_name(key)
        image = self.config["services"]["postgres"]["image"]
        name = f"prefixd-ua-free-{self.run_id}"
        self.note(f"disk cleanup {name}")
        docker(
            "run",
            "--rm",
            "--name",
            name,
            "--label",
            f"prefixd.update-apply.run={self.run_id}",
            "--entrypoint",
            "sh",
            "-v",
            f"{volume}:/v",
            image,
            "-c",
            "rm -f /v/prefixd-ua-filler; df -Pm /v | tail -1",
            timeout=60,
            check=False,
        )
        wait_for(
            "PostgreSQL accepts queries after freeing disk",
            lambda: self.sql("SELECT 1", check=False) == "1",
            timeout=120,
        )

    def cleanup(self):
        errors = []
        current = getattr(self.ctx.lab, "current", None)
        if current and current.stack is self and current.proc.poll() is None:
            current.kill9()
        if self.sampler:
            try:
                self.sampler.stop()
            except Exception as error:
                errors.append(error)
        # Remove only containers that carry this project's own label.
        try:
            containers = self.containers()
            ids = [item["Id"] for item in containers.values()]
            # helper containers created by apply carry prefixd.upgrade.project.
            result = docker(
                "ps",
                "-aq",
                "--no-trunc",
                "--filter",
                f"label=prefixd.upgrade.project={self.project_name}",
                timeout=20,
                check=False,
            )
            ids += [line.strip() for line in result.stdout.splitlines() if line.strip()]
            ids = sorted(set(ids))
            self.owned_ids = ids
            self.log_ids("cleanup")
            for cid in ids:
                if len(cid) == 64 and all(c in "0123456789abcdef" for c in cid):
                    docker("rm", "-fv", cid, timeout=60, check=False)
        except Exception:
            pass
        try:
            for cid in (getattr(self, "edge", None), getattr(self, "peer_net", None)):
                if cid:
                    docker("rm", "-fv", cid, timeout=30, check=False)
            self.compose("down", "-v", "--remove-orphans", timeout=180, check=False)
        except Exception as error:
            errors.append(error)
        try:
            for item in docker(
                "ps",
                "-aq",
                "--no-trunc",
                "--filter",
                f"label=prefixd.update-apply.run={self.run_id}",
                timeout=20,
                check=False,
            ).stdout.splitlines():
                if len(item) == 64 and all(c in "0123456789abcdef" for c in item):
                    docker("rm", "-fv", item, timeout=60, check=False)
            for volume in docker(
                "volume",
                "ls",
                "-q",
                "--filter",
                f"label=com.docker.compose.project={self.project_name}",
                timeout=20,
                check=False,
            ).stdout.splitlines():
                if volume.strip():
                    docker("volume", "rm", "-f", volume.strip(), timeout=60, check=False)
        except Exception as error:
            errors.append(error)
        try:
            if self.project.exists() and not self.ctx.keep:
                shutil.rmtree(self.project)
        except Exception as error:
            errors.append(error)
        if self.monitor:
            self.monitor.stop()
        if self.ctx.keep:
            self.note(f"kept logs at {self.logs}")
        self.log.close()
        for error in errors:
            print(f"cleanup warning {self.case}: {error}", file=sys.stderr)

    def __enter__(self):
        try:
            self.setup()
        except BaseException:
            self.cleanup()
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None:
            self.note(f"FAILED: {exc}")
            self.log.flush()
        self.cleanup()
        return False


# --------------------------------------------------------------------------
# Apply process runner
# --------------------------------------------------------------------------


class ProcessSecretWatch(threading.Thread):
    def __init__(self, secrets_set):
        super().__init__(daemon=True)
        self.secrets = [s.encode() for s in secrets_set if s]
        self.stop_flag = threading.Event()
        self.hits = []

    def run(self):
        while not self.stop_flag.is_set():
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    data = (entry / "cmdline").read_bytes()
                except OSError:
                    continue
                for secret in self.secrets:
                    if secret in data:
                        self.hits.append((entry.name, secret))
            self.stop_flag.wait(0.05)

    def stop(self):
        self.stop_flag.set()
        self.join(timeout=5)


class ApplyRun:
    def __init__(
        self,
        stack,
        args,
        *,
        barrier=None,
        answers=None,
        extra_env=None,
        path_prefix=None,
        command="apply",
        api_override=None,
    ):
        self.stack = stack
        self.next_lab = stack.next_lab
        self.barrier = barrier
        self.answers = list(answers) if answers is not None else [stack.target + "\n"] * 4
        self.answered = 0
        self.out_parts = []
        self.err_parts = []
        self.lock = threading.Lock()
        ctx = stack.ctx
        env = ctx.lab.env(barrier=barrier, next_lab=self.next_lab)
        env["HOME"] = str(stack.project)
        if stack.https:
            env["SSL_CERT_FILE"] = str(stack.ca_cert)
        if extra_env:
            env.update(extra_env)
        if path_prefix:
            env["PATH"] = str(path_prefix) + os.pathsep + env.get("PATH", "/usr/bin:/bin")
        api = api_override or getattr(stack, "ingress", stack.api_base)
        pctl = ctx.next_pctl if self.next_lab else ctx.pctl
        base = [str(pctl), "--api", api, "--token-file", str(stack.cli_token_path())]
        if command == "apply":
            cmd = [*base, "update", "apply", stack.target, *args]
        elif command == "plan":
            cmd = [*base, "update", "apply", stack.target, *args, "--plan"]
        elif command == "back":
            cmd = [*base, "update", "back", *args]
        else:
            raise ValueError(command)
        self.command = cmd
        ctx.lab.current = self
        self.secret_watch = ProcessSecretWatch(stack.secrets)
        self.secret_watch.start()
        self.proc = subprocess.Popen(
            cmd,
            cwd=str(stack.project),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        self.stdin = self.proc.stdin
        self.threads = []
        for stream, kind in ((self.proc.stdout, "out"), (self.proc.stderr, "err")):
            thread = threading.Thread(target=self._reader, args=(stream, kind), daemon=True)
            thread.start()
            self.threads.append(thread)

    def _reader(self, stream, kind):
        fd = stream.fileno()
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            text = chunk.decode("utf-8", "replace")
            with self.lock:
                (self.out_parts if kind == "out" else self.err_parts).append(text)
                if kind == "out":
                    self._maybe_answer()

    def _maybe_answer(self):
        text = "".join(self.out_parts)
        # Each confirmation prompt is answered when it appears.
        prompts = len(re.findall(rf"Type\s+{re.escape(self.stack.target)}[^\n]*:", text))
        while self.answered < prompts and self.answered < len(self.answers):
            try:
                self.stdin.write(self.answers[self.answered].encode())
                self.stdin.flush()
            except (BrokenPipeError, ValueError, OSError):
                pass
            self.answered += 1

    @property
    def stdout(self):
        with self.lock:
            return "".join(self.out_parts)

    @property
    def stderr(self):
        with self.lock:
            return "".join(self.err_parts)

    def wait(self, timeout=360):
        try:
            code = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            self.kill9()
            raise AssertionError(
                f"apply timed out after {timeout}s\n{self.stdout[-3000:]}\n{self.stderr[-1000:]}"
            ) from error
        for thread in self.threads:
            thread.join(timeout=5)
        self.secret_watch.stop()
        require(not self.secret_watch.hits, "a secret appeared in a process list")
        self.save_logs(code)
        return code

    def save_logs(self, code):
        base = self.stack.logs / f"apply-{int(time.time() * 1000)}"
        base.with_suffix(".out").write_text(self.stdout)
        base.with_suffix(".err").write_text(self.stderr)
        with (self.stack.logs / "runs.log").open("a") as log:
            log.write(f"code={code} cmd={' '.join(self.command)}\n")

    def kill9(self):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.proc.pid, signal.SIGKILL)
        with contextlib.suppress(Exception):
            self.proc.wait(timeout=10)
        for thread in self.threads:
            thread.join(timeout=5)
        self.secret_watch.stop()
        require(not self.secret_watch.hits, "a secret appeared in a process list")
        self.save_logs(-9)
        return -9

    def signal(self, sig):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.proc.pid, sig)

    def close_stdin(self):
        with contextlib.suppress(Exception):
            self.stdin.close()

    def check_exit(self, expected=None):
        code = self.wait()
        if expected is not None:
            require(
                code == expected,
                f"expected exit {expected}, got {code}\nSTDOUT:\n{self.stdout}\nSTDERR:\n{self.stderr}",
            )
        return code


def assert_no_secrets(stack, text, where):
    for secret in stack.secrets:
        if secret:
            require(secret not in text, f"secret leaked in {where}")


def assert_confirmation(text, stack):
    target = getattr(stack, "target", TARGET)
    low = text.lower()
    require(re.search(r"nobody can withdraw a rule", low), "confirmation misses withdrawal hold")
    require(
        "a failed start can shorten protection to one lease (60 seconds)" in low
        and "planned latest end is 300 seconds" in low
        and "between 240" not in low,
        "confirmation misstates lease protection after failure",
    )
    require("latest" in low, "confirmation misses latest time wording")
    require(
        re.search(r"if .*killed.*(limit|not enforced)", low),
        "confirmation misses kill plus failing version limit warning",
    )
    require(
        re.search(r"if .*(does not start|never becomes ready).*goes back", low),
        "confirmation misses automatic rollback sentence",
    )
    require(f"Type {target} to start" in text, "confirmation prompt missing")
    assert_no_secrets(stack, text, "apply stdout")


def expected_env_after(text, new_images):
    keys = ["PREFIXD_IMAGE", "PREFIXD_DASHBOARD_IMAGE"]
    seen = [False, False]
    out = []
    for line in text.splitlines(keepends=True):
        trimmed = line.lstrip()
        assignment = trimmed[7:] if trimmed.startswith("export ") else trimmed
        changed = False
        if not trimmed.startswith("#") and ("=" in assignment or ":" in assignment):
            equals = assignment.find("=")
            colon = assignment.find(":")
            positions = [pos for pos in (equals, colon) if pos >= 0]
            sep_pos = min(positions)
            key = assignment[:sep_pos].strip()
            if key in keys:
                index = keys.index(key)
                seen[index] = True
                after = assignment[sep_pos + 1 :]
                value = after.lstrip(" \t")
                start = len(line) - len(assignment) + sep_pos + 1 + (len(after) - len(value))
                if value[:1] in ("'", '"'):
                    quote = value[0]
                    end = value.index(quote, 1) + 1
                else:
                    match = re.search(r"\s", value)
                    end = match.start() if match else len(value)
                out.append(line[:start] + new_images[index] + value[end:])
                changed = True
        if not changed:
            out.append(line)
    for index, key in enumerate(keys):
        if not seen[index]:
            if out and not out[-1].endswith("\n"):
                out.append("\n")
            out.append(f"{key}={new_images[index]}\n")
    return "".join(out)


# --------------------------------------------------------------------------
# Case helpers and assertions
# --------------------------------------------------------------------------


def base_before(stack, seed):
    return {
        "env": stack.env_path().read_text(),
        "env_mode": stack.env_path().stat().st_mode & 0o777,
        "schema": stack.schema(),
        "oids": stack.db_oids(),
        "mitigations": {row["id"]: row for row in stack.mitigations()},
        "audit": {row["id"]: row for row in stack.audit()},
        "postgres": stack.container_snapshot("postgres"),
        "rustbgpd": stack.container_snapshot("rustbgpd"),
        "controller": stack.container_snapshot("prefixd-rustbgpd"),
        "dashboard": stack.container_snapshot("dashboard"),
        "metrics": stack.metrics(),
        "seed": seed,
    }


def assert_storage_and_rules_after_happy(stack, before, seed, out):
    # Same rule ids and deadlines for the rules that stay active.
    after_rows = {row["id"]: row for row in stack.mitigations()}
    for victim, mid in seed["victims"].items():
        require(mid in after_rows, f"rule {mid} ({victim}) disappeared")
        require(after_rows[mid]["victim"] == victim, f"rule {mid} changed victim")
    for row in before["mitigations"].values():
        if row["status"] == "active" and row["victim"] != seed["short_victim"]:
            require(row["id"] in after_rows, f"active rule {row['id']} lost")
            require(
                after_rows[row["id"]]["expires_at"] == row["expires_at"],
                f"active rule {row['id']} deadline changed",
            )
            require(
                after_rows[row["id"]]["status"] == "active",
                f"active rule {row['id']} status changed",
            )
    require(
        after_rows[seed["ended_id"]]["status"] == before["mitigations"][seed["ended_id"]]["status"],
        "ended rule status changed",
    )
    # Pre-upgrade audit rows are all preserved byte for byte.
    after_audit = {row["id"]: row for row in stack.audit()}
    for audit_id, row in before["audit"].items():
        require(after_audit.get(audit_id) == row, f"audit row {audit_id} lost or changed")
    require(len(after_audit) >= len(before["audit"]), "audit log shrank")
    # PostgreSQL and speaker containers were not recreated or restarted.
    for service in ("postgres", "rustbgpd"):
        now = stack.container_snapshot(service)
        require(now["id"] == before[service]["id"], f"{service} container was recreated")
        require(now["image_id"] == before[service]["image_id"], f"{service} image changed")
        require(
            now["restart_count"] == before[service]["restart_count"],
            f"{service} container restarted",
        )
    # Database identity: live database kept, copy made beside it.
    oids = stack.db_oids()
    require(
        oids.get("prefixd") == before["oids"].get("prefixd"),
        "happy path swapped or recreated the live database",
    )
    require(COPY in oids, f"copy {COPY} is missing: {oids}")
    require(oids[COPY] != oids["prefixd"], "copy shares the live database oid")
    require(stack.schema() == 46, f"live schema is {stack.schema()}, expected 46")
    require(
        stack.sql("SELECT max(version) FROM schema_migrations", db=COPY) == "39",
        "copy is not at schema 39",
    )
    ready = stack.sql("SELECT count(*) FROM controller_ready")
    require(ready and int(ready) >= 1, "controller_ready row missing after upgrade")
    # New images, unchanged .env elsewhere.
    controller = stack.container_snapshot("prefixd-rustbgpd")
    dashboard = stack.container_snapshot("dashboard")
    require(
        controller["image_id"] == stack.ctx.lab.new_controller_id,
        "controller is not running the target image",
    )
    require(
        dashboard["image_id"] == stack.ctx.lab.new_dashboard_id,
        "dashboard is not running the target image",
    )
    expected_env = expected_env_after(
        before["env"], [stack.ctx.lab.controller_ref, stack.ctx.lab.dashboard_ref]
    )
    require(stack.env_path().read_text() == expected_env, ".env changed beyond the two image pins")
    require((stack.env_path().stat().st_mode & 0o777) == 0o600, ".env mode changed")
    # The journal is cleared after a completed upgrade; if it remains, it must
    # stay private and hold no secret.
    if stack.state_path().exists():
        stack.state()
    # Dashboard answers directly on its container address.
    stack.dashboard_ip = stack.container_ip("dashboard")
    status, body = http_get(stack.dashboard_url + "/login", timeout=10)
    require(
        status == 200 and ("<html" in body.lower() or "<!doctype html" in body.lower()),
        f"dashboard did not answer /login: {status}",
    )
    wait_for(
        "dashboard through nginx",
        lambda: http_get(stack.ingress + "/login", timeout=3)[0] == 200,
        timeout=30,
    )
    for service in ("nginx", "prometheus", "grafana"):
        require(stack.container_snapshot(service)["running"], f"{service} stopped")
    # No repairs caused by the upgrade and reconciliation ran.
    metrics = stack.metrics()
    require(
        metrics["prefixd_reconciliation_repairs_total"] == 0,
        "reconciliation repaired rules during the upgrade",
    )
    require(
        metrics["prefixd_lease_readds_total:error"] == 0,
        "an unchanged leased rule failed to refresh",
    )
    require(
        metrics["prefixd_reconciliation_runs_total"] > 0
        and metrics["prefixd_reconciliation_runs_total:error"] == 0,
        "reconciliation did not finish successfully after ready",
    )
    # Lease re-adds are sent only for rules observed unchanged at the speaker.
    stack.note(f"0 repairs, {int(metrics['prefixd_lease_readds_total'])} unchanged lease re-adds")
    for phrase in ("Done.", "prefixd 0.32.0 is running"):
        require(phrase in out, f"success output missing {phrase!r}")
    assert_no_secrets(stack, out, "apply output")
    if stack.state_path().exists():
        assert_no_secrets(stack, stack.state_path().read_text(), "state file")
        require((stack.state_path().stat().st_mode & 0o777) == 0o600, "state file mode is not 0600")


def assert_samples(
    stack,
    samples,
    expected_prefixes,
    *,
    stop_ms,
    start_ms,
    ready_ms=None,
    max_lease_seconds=60,
    final_deadline_ms=None,
):
    samples = [s for s in samples if s.time_ms >= start_ms]
    require(len(samples) >= 10, f"too few speaker samples: {len(samples)}")
    times = [s.time_ms for s in samples]
    gaps = [b - a for a, b in itertools.pairwise(times)]
    require(max(gaps) <= 200, f"speaker sampling gap {max(gaps)} ms exceeds 200 ms")
    require(
        times[0] <= stop_ms and (ready_ms is None or times[-1] >= ready_ms),
        "speaker samples miss the handoff",
    )
    stack.note(f"{len(samples)} speaker samples, longest interval {max(gaps)} ms")
    for sample in samples:
        require(
            sample.rc == 0 and sample.error is None,
            f"speaker sample at {sample.time_ms} failed: {sample.error}",
        )
        for prefix in expected_prefixes:
            require(prefix in sample.routes, f"route {prefix} missing at t={sample.time_ms}")
        for route in sample.routes.values():
            require(route["remaining_ms"] > 0, "route without a live lease")
            deadline = sample.time_ms + route["remaining_ms"]
            if final_deadline_ms is not None:
                # A late helper renewal reply can pass the stored final
                # deadline by its short RPC allowance, never by a renewal
                # window.
                limit = final_deadline_ms + 10_000
                label = "stored final deadline"
            else:
                limit = stop_ms + (240 + max_lease_seconds) * 1000 + 3000
                label = "latest"
            require(deadline <= limit, f"lease deadline {deadline} exceeds {label} {limit}")
    # Owner and lease generation stay constant across the whole window.
    owners = {r["owner"] for s in samples for r in s.routes.values()}
    require(len(owners) == 1, f"lease owner changed across stop: {owners}")
    generations = {(r["incarnation"], r["sequence"]) for s in samples for r in s.routes.values()}
    require(len(generations) == 1, f"lease generation changed across stop: {generations}")
    return owners.pop(), generations.pop()


def wait_first_reconciliation(stack, timeout=60):
    def check():
        metrics = stack.metrics()
        return metrics.get("prefixd_reconciliation_runs_total", 0) >= 1

    wait_for("first reconciliation", check, timeout=timeout)


def apply_happy(ctx, major):
    case = "happy"
    with Stack(ctx, major, case) as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        stack.monitor = ContainerMonitor(stack)
        stack.monitor.start()
        window_start = boot_ms()
        sample_start = window_start
        lab = stack.ctx.lab
        run = ApplyRun(stack, [], barrier="waiting,stopped,pinned")
        # Add the past-own-end rule after the checks and confirmation, while
        # the old controller is still running and the helper waits.
        lab.wait_reached("waiting")
        short_victim, short_id = stack.add_short_rule(30)
        seed["short_victim"] = short_victim
        seed["victims"][short_victim] = short_id
        short_created_ms = boot_ms()
        lab.release("waiting")
        lab.wait_reached("stopped", timeout=180)
        stop_ms = boot_ms()
        lab.release("stopped")
        lab.wait_reached("pinned", timeout=180)
        state_now = stack.state()
        require(state_now is not None, "state file missing at pinned barrier")
        latest_text = state_now.get("latest")
        require(latest_text, "planned lease end missing")
        lease = state_now.get("request", {}).get("lease") or {}
        final_deadline_ms = lease.get("latest_boot_ms")
        require(
            isinstance(final_deadline_ms, int),
            f"stored final deadline missing: {state_now.get('request')}",
        )
        stopped_at = stop_ms
        require(
            stopped_at - 60_000 <= final_deadline_ms <= stopped_at + 303_000,
            f"final deadline {final_deadline_ms} is outside the confirmed window from {stopped_at}",
        )
        if latest_text:
            match = re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", str(latest_text))
            require(match, f"unexpected stored latest timestamp: {latest_text!r}")
            latest_wall = datetime.datetime.fromisoformat(match.group(0)).replace(
                tzinfo=datetime.UTC
            )
            uptime = float(Path("/proc/uptime").read_text().split()[0])
            stop_wall = datetime.datetime.fromtimestamp(
                time.time() - uptime + stop_ms / 1000, datetime.UTC
            )
            delta = (latest_wall - stop_wall).total_seconds()
            require(
                160 <= delta <= 303,
                f"stored latest end is {delta:.0f}s after the stop, expected at most 303s",
            )
        # Hold the rule past its own end while stopped, then continue.
        short_victim = seed["short_victim"]
        deadline_text = stack.sql(
            f"SELECT to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US') "
            f"FROM mitigations WHERE victim_ip='{short_victim}' LIMIT 1"
        )
        deadline = datetime.datetime.fromisoformat(deadline_text).replace(tzinfo=datetime.UTC)
        wait = (deadline - datetime.datetime.now(datetime.UTC)).total_seconds() + 2
        if wait > 0:
            time.sleep(min(wait, 60))
        start_ms = boot_ms()
        lab.release("pinned")
        run.check_exit(0)
        ready_ms = wait_new_running(stack, timeout=30)
        stack.monitor.stop()
        out = run.stdout
        assert_confirmation(out, stack)
        require("prefixd 0.32.0 is running" in out, "missing success line")
        require(COPY in out or "old copy" in out.lower(), "output misses old copy")
        wait_first_reconciliation(stack)
        wait_for(
            "past-end leased route removed",
            lambda: (
                stack.sampler.latest() is not None
                and stack.sampler.latest().rc == 0
                and (short_victim + "/32") not in stack.sampler.latest().routes
            ),
            timeout=30,
        )
        time.sleep(1.0)
        samples = stack.sampler.samples()
        expected = {v + "/32" for v, mid in seed["victims"].items() if v != short_victim}
        short_prefix = short_victim + "/32"
        # Short rule is removed by the first reconciliation after ready; it must
        # be present through the stop and until the new controller is ready.
        require(
            all(
                short_prefix in s.routes
                for s in samples
                if short_created_ms <= s.time_ms < start_ms
            ),
            "past-end leased route vanished before new controller ready",
        )
        require(
            len(samples) > 0 and short_prefix not in samples[-1].routes,
            "past-end leased route not removed after first reconciliation",
        )
        assert_samples(
            stack,
            samples,
            expected,
            stop_ms=stop_ms,
            ready_ms=ready_ms,
            start_ms=sample_start,
            final_deadline_ms=final_deadline_ms,
        )
        assert_storage_and_rules_after_happy(stack, before, seed, out)
        back = ApplyRun(stack, [], command="back")
        back.check_exit(0)
        require(
            back.stdout.strip() == f"Nothing to take back. prefixd {stack.target} is running.",
            back.stdout,
        )
        assert_no_secrets(stack, back.stdout + back.stderr, "finished back")
        stack.note(f"happy upgraded in {((ready_ms - stop_ms) / 1000):.1f}s")


def plan_case(ctx, major):
    with Stack(ctx, major, "plan") as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        run = ApplyRun(stack, [], command="plan")
        code = run.wait(timeout=120)
        out = run.stdout + run.stderr
        require(code == 0, f"plan exit {code}\n{out}")
        require("ready for rehearsal" in out.lower(), "plan output missing status")
        require("Release signature and tag: verified" in out, "plan did not verify the release")
        require(
            re.search(r"signed source images match|image settings compatible", out),
            "plan did not verify the images",
        )
        require(
            "Configuration: accepted by the running and target controllers" in out,
            "plan did not verify both configurations",
        )
        require(
            re.search(r"Database schema: 39 to 46", out),
            "plan did not show the database migration evidence",
        )
        assert_no_secrets(stack, out, "plan output")
        require(stack.env_path().read_text() == before["env"], "plan changed .env")
        require(not stack.state_path().exists(), "plan wrote state file")
        require(COPY not in stack.db_oids(), "plan made the database copy")
        require(
            stack.container_snapshot("prefixd-rustbgpd")["id"] == before["controller"]["id"],
            "preview replaced the old controller",
        )
        manifest = stack.ctx.lab.dir / f"v{TARGET}.json"
        original = manifest.read_text()
        try:
            data = json.loads(original)
            data["images"]["controller"]["index_digest"] = "sha256:" + "0" * 64
            manifest.write_text(json.dumps(data, indent=2) + "\n")
            bad_image = ApplyRun(stack, [], command="plan")
            code = bad_image.wait(timeout=120)
            out = bad_image.stdout + bad_image.stderr
            require(code == 8, f"plan with an unknown target image exited {code}\n{out}")
            require(
                "Not verified" in out and re.search(r"controller image metadata", out),
                "plan with an unknown target image did not name the image",
            )
            assert_no_secrets(stack, out, "negative image plan output")
            require(
                stack.env_path().read_text() == before["env"], "negative image plan changed .env"
            )
            require(not stack.state_path().exists(), "negative image plan wrote state file")
            require(COPY not in stack.db_oids(), "negative image plan made a database copy")
            data = json.loads(original)
            data["signing"]["issuer"] = "https://example.invalid"
            manifest.write_text(json.dumps(data, indent=2) + "\n")
            bad_signature = ApplyRun(stack, [], command="plan")
            code = bad_signature.wait(timeout=120)
            out = bad_signature.stdout + bad_signature.stderr
            require(code == 7, f"plan with an unverified manifest exited {code}\n{out}")
            require(
                "Refused: The target release failed authentication" in out
                and "Release signature and tag: not verified" in out,
                "plan with an unverified manifest did not refuse the signature",
            )
            assert_no_secrets(stack, out, "negative signature plan output")
            require(
                stack.env_path().read_text() == before["env"],
                "negative signature plan changed .env",
            )
            require(not stack.state_path().exists(), "negative signature plan wrote state file")
            require(COPY not in stack.db_oids(), "negative signature plan made a database copy")
        finally:
            manifest.write_text(original)
        require(
            stack.container_snapshot("prefixd-rustbgpd")["id"] == before["controller"]["id"],
            "a refused preview replaced the old controller",
        )
        wait_old_running(stack)


def refusal_case(ctx, major):
    with Stack(ctx, major, "refusals") as stack:
        # Without leased intent there is no independent reason to refuse.
        run = ApplyRun(stack, [], command="plan", api_override="http://127.0.0.1:1")
        code = run.wait(timeout=120)
        out = run.stdout + run.stderr
        require(code == 8 and "Not verified" in out, f"unverified plan exited {code}\n{out}")
        assert_no_secrets(stack, out, "unverified plan output")
        seed = stack.seed()
        before = base_before(stack, seed)
        config = stack.project / "configs/prefixd.yaml"
        original = config.read_text()
        try:
            config.write_text(original.replace("grpc.sock", "other.sock"))
            run = ApplyRun(stack, [], answers=["\n"])
            code = run.wait(timeout=120)
            out = run.stdout + run.stderr
            require(code == 7 and "speaker in prefixd.yaml" in out, out)
            require("other.sock" not in out and "Type 0.32.0" not in out, out)
            require(not stack.state_path().exists() and stack.db_oids() == before["oids"], out)
            require(not (stack.project / "prefixd-backup").exists(), out)
            require(stack.env_path().read_text() == before["env"], out)
            require(stack.container_snapshot("prefixd-rustbgpd") == before["controller"], out)
        finally:
            config.write_text(original)
        # Active rules refuse --confirm.
        run = ApplyRun(stack, ["--confirm", TARGET])
        code = run.wait(timeout=90)
        out = run.stdout + run.stderr
        require(code == 7, f"--confirm with active rules exited {code}\n{out}")
        require("confirm" in out.lower() or "active" in out.lower(), "refusal reason unclear")
        require(stack.env_path().read_text() == before["env"], "refusal changed .env")
        require(not stack.state_path().exists(), "refusal wrote state file")
        # Wrong typed confirmation aborts without changes.
        run = ApplyRun(stack, [], answers=["wrong\n"])
        code = run.wait(timeout=120)
        out = run.stdout + run.stderr
        require(code == 7, f"wrong confirmation exited {code}\n{out}")
        require(stack.env_path().read_text() == before["env"], "abort changed .env")
        require(
            stack.schema() == 39 and stack.container_snapshot("prefixd-rustbgpd")["running"],
            "abort changed the running stack",
        )
        # With active leases, unknown speaker state is a hard refusal.
        run = ApplyRun(stack, [], command="plan", api_override="http://127.0.0.1:1")
        code = run.wait(timeout=120)
        out = run.stdout + run.stderr
        require(code == 7 and "lease state is unknown" in out, f"unsafe plan exited {code}\n{out}")
        assert_no_secrets(stack, out, "unverified plan output")
        # No leased rules (and before points still present) also refuses --confirm.
        for mid in seed["victims"].values():
            stack.ctl("mitigations", "withdraw", mid, "--reason", "clear before confirm")
        wait_for(
            "all rules withdrawn",
            lambda: (
                stack.sql(
                    "SELECT count(*) FROM mitigations WHERE status IN ('active','pending','escalated')"
                )
                == "0"
                and stack.sql("SELECT count(*) FROM withdrawal_requests WHERE completed_at IS NULL")
                == "0"
            ),
            timeout=30,
        )
        run = ApplyRun(stack, ["--confirm", TARGET])
        code = run.wait(timeout=90)
        out = run.stdout + run.stderr
        require(code == 7, f"--confirm with before points exited {code}\n{out}")
        require("before" in out.lower() or "confirm" in out.lower(), "before-point refusal unclear")


# --------------------------------------------------------------------------
# Fault injection and shared assertions for failure cases
# --------------------------------------------------------------------------


def inject_migration_failure(stack):
    """Make migration 041 fail via a statement trigger after the copy exists."""
    require(stack.schema() == 39, f"live schema is {stack.schema()} before migration injection")
    stack.sql(
        "CREATE OR REPLACE FUNCTION prefixd_lab_fail() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'lab migration failure'; END $$; "
        "CREATE TRIGGER prefixd_lab_fail BEFORE UPDATE ON operations_incidents "
        "FOR EACH STATEMENT EXECUTE FUNCTION prefixd_lab_fail();"
    )
    stack.note("injected migration 041 failure trigger on live database")


def inject_acknowledged_audit(stack, marker):
    audit_id = str(uuid.uuid4())
    stack.sql(
        "INSERT INTO audit_log(audit_id,timestamp,schema_version,actor_type,actor_id,"
        "action,target_type,target_id,details_json) VALUES "
        f"('{audit_id}', now(), 1, 'operator', 'lab-writer', 'lab_acknowledged', "
        f"'mitigation', '{marker}', '{{\"marker\":\"{marker}\"}}')"
    )
    return audit_id


def wait_running(stack, image, schema, timeout):
    def check():
        info = stack.service_container("prefixd-rustbgpd")
        if (
            not info
            or not info["State"]["Running"]
            or info["Image"] != image
            or stack.schema() != schema
        ):
            return False
        stack.controller_ip = stack.container_ip("prefixd-rustbgpd")
        return http_get(stack.api_base + "/v1/ready", timeout=2)[0] == 200

    wait_for(f"controller ready on schema {schema}", check, timeout=timeout)
    return boot_ms()


def wait_old_running(stack, timeout=150):
    return wait_running(stack, stack.old_controller_id(), stack.source_schema, timeout)


def wait_new_running(stack, timeout=150):
    return wait_running(stack, stack.new_controller_id(), stack.target_schema, timeout)


def pins_kind(stack, before):
    text = stack.env_path().read_text()
    new_images = stack.new_image_refs()
    if text == expected_env_after(before["env"], new_images):
        return "new"
    if text == before["env"]:
        return "old"
    return "other"


def assert_active_rules_survive(stack, before, seed):
    after = {row["id"]: row for row in stack.mitigations()}
    for row in before["mitigations"].values():
        if row["status"] != "active":
            continue
        require(row["id"] in after, f"active rule {row['id']} lost")
        require(
            after[row["id"]]["expires_at"] == row["expires_at"],
            f"active rule {row['id']} deadline changed",
        )
        require(
            after[row["id"]]["status"] == "active", f"active rule {row['id']} is no longer active"
        )
    after_audit = {row["id"]: row for row in stack.audit()}
    for audit_id, row in before["audit"].items():
        require(after_audit.get(audit_id) == row, f"audit row {audit_id} lost")
    for victim in seed["victims"]:
        require(
            stack.sql(f"SELECT count(*) FROM mitigations WHERE victim_ip='{victim}'") != "0",
            f"rule for {victim} lost from database",
        )


def back_failure_case(ctx, major, mode):
    """Way back for (a) migration failure, (b) two exits, (c) hang."""
    case = f"back-{mode}"
    with Stack(ctx, major, case) as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        stack.monitor = ContainerMonitor(stack)
        stack.monitor.start()
        stop_ms = None
        window_start = boot_ms()
        if mode == "migration":
            run = ApplyRun(stack, [], barrier="pinned")
            lab = stack.ctx.lab
            lab.wait_reached("pinned")
            inject_migration_failure(stack)
            lab.release("pinned")
            code = run.wait(timeout=420)
        elif mode in ("exits", "hang"):
            lab = stack.ctx.lab
            run = ApplyRun(stack, [], barrier="pinned,rollback")
            lab.wait_reached("pinned")
            if mode == "exits":
                # Only the new controller needs to write a migration. Leave
                # the template and all recorded migrations intact.
                stack.sql(
                    "ALTER DATABASE prefixd SET default_transaction_read_only = on", db="postgres"
                )
            else:
                # Make migration 040 sleep inside the new controller's own
                # session. It keeps the migration lock after the controller is
                # stopped, exactly as a long statement of a lost client does.
                stack.sql(
                    "CREATE OR REPLACE FUNCTION prefixd_lab_slow_migration() RETURNS trigger "
                    "LANGUAGE plpgsql AS $$ BEGIN IF NEW.version = 40 THEN "
                    "PERFORM pg_sleep(180); END IF; RETURN NEW; END $$; "
                    "CREATE TRIGGER prefixd_lab_slow_migration BEFORE INSERT "
                    "ON schema_migrations FOR EACH ROW "
                    "EXECUTE FUNCTION prefixd_lab_slow_migration();"
                )
            lab.release("pinned")
            lab.wait_reached("rollback", timeout=180)
            if mode == "exits":
                require("exited twice" in run.stdout, f"missing exit evidence: {run.stdout}")
                stack.sql(
                    "ALTER DATABASE prefixd RESET default_transaction_read_only", db="postgres"
                )
            else:
                require("stopped making progress" in run.stdout, f"missing timeout: {run.stdout}")
            lab.release("rollback")
            code = run.wait(timeout=240)
        else:
            raise ValueError(mode)
        stack.monitor.stop()
        out = run.stdout
        require(code == 1, f"{case} rollback exited {code}\nSTDOUT:\n{out}\nSTDERR:\n{run.stderr}")
        ready_ms = wait_old_running(stack, timeout=30)
        assert_confirmation(out, stack)
        require(
            re.search(
                r"running again|upgrade was not done|Going back|Controller running|Upgrade incomplete",
                out,
                re.I,
            ),
            "rollback output misses named result",
        )
        require(
            f"Next: prefixdctl --token-file '{stack.cli_token_path()}' update apply {stack.target}"
            in out,
            "rollback output misses the next command",
        )
        assert_no_secrets(stack, out, "rollback output")
        events = stack.monitor.snapshot()
        downs = [t for (t, img, running, _s, _r) in events if not running]
        stop_ms = downs[0] if downs else boot_ms()
        time.sleep(1.5)
        samples = stack.sampler.samples()
        expected = {v + "/32" for v in seed["victims"]}
        assert_samples(
            stack, samples, expected, stop_ms=stop_ms, ready_ms=ready_ms, start_ms=window_start
        )
        # Old images, old configuration, old schema, same rules and deadlines.
        require(pins_kind(stack, before) == "old", ".env does not hold the old pins after rollback")
        require(stack.schema() == 39, f"schema after rollback is {stack.schema()}")
        assert_active_rules_survive(stack, before, seed)
        oids = stack.db_oids()
        require("prefixd" in oids, "live database missing after rollback")
        failed = [name for name in oids if name.startswith("prefixd_failed_")]
        if oids["prefixd"] != before["oids"]["prefixd"]:
            require(failed, "swap happened without a kept failed database")
            require(oids["prefixd"] != before["oids"]["prefixd"], "swap did not change live oid")
            require(
                oids[failed[0]] == before["oids"]["prefixd"],
                "failed database is not the former live database",
            )
            comment = stack.sql(
                f"SELECT shobj_description(oid,'pg_database') FROM pg_database WHERE datname='{failed[0]}'",
                db="postgres",
            )
            require(
                comment and comment.startswith("prefixd_upgrade_failed:"),
                f"failed database comment missing or wrong: {comment!r}",
            )
            require(COPY not in oids, "copy still exists after it was promoted")
        else:
            # No swap was needed because the old version knew all committed migrations.
            require(
                stack.sql("SELECT count(*) FROM schema_migrations WHERE version > 39") == "0",
                "live database gained newer migrations without a swap",
            )
        # Dashboard was not replaced before the new version became ready.
        dashboard = stack.container_snapshot("dashboard")
        require(
            dashboard["image_id"] == before["dashboard"]["image_id"],
            "dashboard changed during rollback",
        )
        stack.note(f"{case} went back in {((ready_ms - stop_ms) / 1000):.1f}s")


def finish_retry(stack, before, seed):
    next_apply(stack)
    wait_new_running(stack)
    require(pins_kind(stack, before) == "new", "wrong pins")
    dash = stack.container_snapshot("dashboard")
    require(dash["image_id"] == stack.ctx.lab.new_dashboard_id, f"{dash}")
    require(not stack.state_path().exists(), "retry left the journal")
    assert_active_rules_survive(stack, before, seed)


def both_fail_case(ctx, major, *, late=False):
    """Neither version starts: exit 14, observed speaker end, next back works."""
    with Stack(ctx, major, "both-fail-lease" if late else "both-fail") as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        lab = stack.ctx.lab
        run = ApplyRun(stack, [], barrier="pinned,swapped,oldpins")
        lab.wait_reached("pinned")
        inject_migration_failure(stack)
        lab.release("pinned")
        lab.wait_reached("swapped")
        lab.release("swapped")
        lab.wait_reached("oldpins")
        # The old release spawns the lease keeper before it checks diversions.
        if late:
            stack.sql("ALTER TABLE scrubber_diversions RENAME TO lab_off")
        else:
            stack.sql("ALTER DATABASE prefixd ALLOW_CONNECTIONS false", db="postgres")
        since = boot_ms()
        try:
            lab.release("oldpins")
            code = run.wait(timeout=180)
            sample = stack.sampler.latest()
        finally:
            if late:
                stack.sql("ALTER TABLE lab_off RENAME TO scrubber_diversions")
            else:
                stack.sql("ALTER DATABASE prefixd ALLOW_CONNECTIONS true", db="postgres")
        out = run.stdout + run.stderr
        if late:
            assert_confirmation(out, stack)
            controller = stack.container_snapshot("prefixd-rustbgpd")
            require(not controller["running"] and controller["status"] != "restarting", out)
            prefix = next(iter(seed["victims"])) + "/32"
            require(sample and sample.rc == 0 and prefix in sample.routes, "route missing")
            remaining = sample.routes[prefix]["remaining_ms"] - max(0, boot_ms() - sample.time_ms)
            low = min(
                item.routes[prefix]["remaining_ms"]
                for item in stack.sampler.samples()
                if item.time_ms >= since and item.rc == 0 and prefix in item.routes
            )
            stack.note(f"lease remaining at exit {remaining} ms; lowest since old startup {low} ms")
            require(10000 <= remaining <= 305000 and 0 < low <= 305000, out)
            require(
                f"Next: prefixdctl --token-file '{stack.cli_token_path()}' update back" in out
                and "Speaker:" in out,
                out,
            )
        require(code == 14, f"both-fail exited {code}\n{out}")
        require("PREFIXD IS NOT RUNNING" in out, "both-fail output misses not-running state")
        require(
            re.search(r"Observed lease end|lease end: unknown|Speaker:", out),
            "both-fail output misses the speaker observation",
        )
        require("update back" in out, "both-fail output misses the next back command")
        require("Tested backup" in out, "both-fail output misses the tested backup path")
        assert_no_secrets(stack, out, "both-fail output")
        require(pins_kind(stack, before) == "old", "both-fail pins are not old")
        require(stack.schema() == 39, "both-fail did not restore the old schema")
        oids = stack.db_oids()
        failed = [name for name in oids if name.startswith("prefixd_failed_")]
        require(
            len(failed) == 1 and oids[failed[0]] == before["oids"]["prefixd"],
            "both-fail did not keep the failed live database",
        )
        assert_active_rules_survive(stack, before, seed)
        # Next command after fixing the cause starts the old version.
        back = ApplyRun(stack, [], command="back")
        bcode = back.wait(timeout=360)
        require(bcode in (0, 1), f"back after both-fail exited {bcode}\n{back.stdout}")
        wait_old_running(stack)
        require(pins_kind(stack, before) == "old", "back after both-fail pins missing")
        assert_active_rules_survive(stack, before, seed)


def ready_then_dies_case(ctx, major):
    with Stack(ctx, major, "ready-then-dies") as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        run = ApplyRun(stack, [], barrier="dashboard")
        lab = stack.ctx.lab
        lab.wait_reached("dashboard")
        # The new version is ready before the dashboard step is reached.
        require(stack.schema() == 46, "dashboard barrier reached before migration completed")
        ready_row = stack.sql("SELECT count(*) FROM controller_ready")
        require(ready_row and int(ready_row) >= 1, "dashboard barrier reached without ready row")
        time.sleep(1.0)
        info = stack.service_container("prefixd-rustbgpd")
        require(
            info and info["Image"] == lab.new_controller_id,
            "controller is not new at dashboard barrier",
        )
        docker("stop", "-t", "5", info["Id"], timeout=30)
        lab.release("dashboard")
        code = run.wait(timeout=240)
        out = run.stdout
        require(code in (1, 14), f"ready-then-dies exited {code}\n{out}")
        require(
            "PREFIXD IS NOT RUNNING" in out or "Controller running" in out,
            "ready-then-dies output missing named state",
        )
        require(
            not re.search(r"running again with your data|Going back to 0\.31\.1", out),
            "ready-then-dies went back after the new version was ready",
        )
        assert_no_secrets(stack, out, "ready-then-dies output")
        require(pins_kind(stack, before) == "new", "ready-then-dies changed .env back to old pins")
        require(stack.schema() == 46, "ready-then-dies lost the migrated database")
        oids = stack.db_oids()
        require(
            oids.get("prefixd") == before["oids"].get("prefixd"),
            "ready-then-dies swapped the database",
        )
        require(
            not any(name.startswith("prefixd_failed_") for name in oids),
            "ready-then-dies kept a failed database",
        )
        require(COPY in oids, "ready-then-dies lost the copy")
        require(
            stack.sql(
                f"SELECT count(*) FROM mitigations WHERE mitigation_id IN "
                f"({','.join(repr(mid) for mid in seed['victims'].values())})"
            )
            == str(len(seed["victims"])),
            "rules lost after ready-then-dies",
        )
        # `update back` must not roll back a ready new version either.
        # It finishes the recorded upgrade and leaves the new version serving.
        back = ApplyRun(stack, [], command="back")
        back_code = back.wait(timeout=240)
        back_out = back.stdout + back.stderr
        require(back_code == 0, f"back after ready exited {back_code}\n{back_out}")
        wait_new_running(stack, timeout=180)
        require(not stack.state_path().exists(), "back after ready left the journal")
        require(
            not re.search(r"running again with your data|Going back to 0\.31\.1", back_out),
            "back after ready went back to the old version",
        )
        require(
            stack.container_snapshot("dashboard")["image_id"] == stack.ctx.lab.new_dashboard_id,
            "back after ready did not finish the new dashboard",
        )
        require(
            not any(name.startswith("prefixd_failed_") for name in stack.db_oids()),
            "back after ready swapped the database",
        )
        require(stack.schema() == 46, "back after ready changed the migrated schema")
        require(pins_kind(stack, before) == "new", "back after ready restored old pins")


def concurrent_case(ctx, major):
    with Stack(ctx, major, "concurrent") as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        lab = stack.ctx.lab
        run1 = ApplyRun(stack, [], barrier="copied")
        lab.wait_reached("copied")
        run2 = ApplyRun(stack, [])
        code2 = run2.wait(timeout=60)
        out2 = run2.stdout + run2.stderr
        require(code2 == 7, f"second apply exited {code2}\n{out2}")
        require(
            re.search(r"another upgrade holds the lock", out2, re.I),
            "second apply did not report the lock",
        )
        assert_no_secrets(stack, out2, "second apply output")
        require(stack.env_path().read_text() == before["env"], "second apply changed .env")
        lab.release("copied")
        code1 = run1.wait(timeout=360)
        require(code1 == 0, f"first apply exited {code1}\n{run1.stdout}")
        require(stack.schema() == 46, "first apply did not finish")
        assert_no_secrets(stack, run1.stdout, "first apply output")
        assert_active_rules_survive(stack, before, seed)


def signals_case(ctx, major):
    with Stack(ctx, major, "signals") as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        lab = stack.ctx.lab
        stack.monitor = ContainerMonitor(stack)
        stack.monitor.start()
        run = ApplyRun(stack, [], barrier="stopped,copied")
        lab.wait_reached("stopped")
        # Ctrl-C after the stop: the process must ignore it and continue.
        run.signal(signal.SIGINT)
        time.sleep(0.5)
        require(run.proc.poll() is None, "SIGINT ended the command after the stop")
        lab.release("stopped")
        lab.wait_reached("copied")
        # Closed terminal: SIGHUP plus closed stdin after the stop.
        run.signal(signal.SIGHUP)
        run.close_stdin()
        time.sleep(0.5)
        require(run.proc.poll() is None, "SIGHUP ended the command after the stop")
        lab.release("copied")
        code = run.wait(timeout=360)
        stack.monitor.stop()
        require(code == 0, f"signals run exited {code}\n{run.stdout}\n{run.stderr}")
        require("prefixd 0.32.0 is running" in run.stdout, "signals run did not finish")
        require(stack.schema() == 46, "signals run did not migrate")
        assert_no_secrets(stack, run.stdout, "signals output")
        assert_active_rules_survive(stack, before, seed)


def disk_space_case(ctx, major):
    with Stack(ctx, major, "disk-space", tmpfs_mb=2048) as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        run = ApplyRun(stack, [], command="plan")
        code = run.wait(timeout=180)
        out = run.stdout + run.stderr
        require(code == 7, f"low-space plan exited {code}\n{out}")
        require(
            re.search(r"space|free|required|bytes", out, re.I),
            "low-space refusal does not mention space",
        )
        require(stack.env_path().read_text() == before["env"], "low-space plan changed .env")
        require(
            stack.container_snapshot("prefixd-rustbgpd")["running"],
            "low-space plan stopped the controller",
        )


def disk_full_case(ctx, major):
    with Stack(ctx, major, "disk-full", tmpfs_mb=2600) as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        lab = stack.ctx.lab
        # Race the real measurement: consume free space after df but before
        # the helper dispatches CREATE DATABASE.
        db_mb = max(
            1,
            int(stack.sql("SELECT pg_database_size('prefixd')") or "0") // (1024 * 1024),
        )
        leave_mb = max(4, min(32, db_mb // 2))
        require(leave_mb < db_mb, f"database is too small for the disk-full copy test: {db_mb}MB")
        run = ApplyRun(stack, [], barrier="space-checked")
        lab.wait_reached("space-checked")
        stack.fill_disk(leave_mb=leave_mb)
        lab.release("space-checked")
        code = run.wait(timeout=360)
        out = run.stdout + run.stderr
        stack.free_disk()
        require("PostgreSQL did not make the copy" in out, f"missing negative copy result: {out}")
        require(code == 1, f"disk-full after space check exited {code}\n{out}")
        measurements = re.findall(r"(\d+) bytes free, (\d+) (?:bytes )?(?:required|needed)", out)
        require(
            any(int(free) < int(required) for free, required in measurements),
            f"disk-full output misses the actual free and required bytes: {out[-1200:]}",
        )
        require(stack.schema() == 39, "disk-full changed the live schema")
        oids = stack.db_oids()
        require(COPY not in oids, "disk-full kept a copy after the copy failed")
        require(
            not any(name.startswith("prefixd_failed_") for name in oids),
            "disk-full swapped the database",
        )
        require(pins_kind(stack, before) == "old", "disk-full changed pins")
        require(not stack.state_path().exists(), "disk-full left the journal after restoring old")
        wait_old_running(stack, timeout=150)
        assert_active_rules_survive(stack, before, seed)
        # Next command works once space is free.
        stack.wait_healthy()
        run2 = ApplyRun(stack, [])
        code2 = run2.wait(timeout=420)
        require(code2 == 0, f"apply after freeing disk exited {code2}\n{run2.stdout}")
        require(stack.schema() == 46, "apply after freeing disk did not migrate")


def write_slow_docker(work_root, real_docker):
    bin_dir = work_root / f"slowbin-{uuid.uuid4().hex[:8]}"
    bin_dir.mkdir(mode=0o700, parents=True)
    wrapper = bin_dir / "docker"
    wrapper.write_text(
        f"""#!{sys.executable}
import subprocess, sys, time
REAL = {str(real_docker)!r}
args = sys.argv[1:]
joined = " ".join(args)
delay = 0.0
if "compose" in args and "stop" in args:
    # Delay both dispatch and the reply. The helper already has the fence
    # during the second delay, but the host cannot run df yet.
    time.sleep(10)
    status = subprocess.call([REAL] + args)
    time.sleep(8)
    sys.exit(status)
if args[:1] == ["inspect"] or " inspect " in f" {{joined}} ":
    delay += 0.4
if delay:
    time.sleep(delay)
sys.exit(subprocess.call([REAL] + args))
"""
    )
    wrapper.chmod(0o700)
    return bin_dir


def slow_docker_case(ctx, major):
    with Stack(ctx, major, "slow-docker") as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        window_start = boot_ms()
        stack.monitor = ContainerMonitor(stack)
        stack.monitor.start()
        bin_dir = write_slow_docker(ctx.work_root, shutil.which("docker"))
        run = ApplyRun(stack, [], path_prefix=bin_dir)
        code = run.wait(timeout=480)
        stack.monitor.stop()
        require(code == 0, f"slow-docker exited {code}\n{run.stdout}\n{run.stderr}")
        assert_no_secrets(stack, run.stdout, "slow-docker output")
        require(stack.schema() == 46, "slow-docker did not finish migration")
        require(COPY in stack.db_oids(), "slow-docker lost the copy")
        assert_active_rules_survive(stack, before, seed)
        events = stack.monitor.snapshot()
        downs = [t for (t, img, running, _s, _r) in events if not running]
        stop_ms = downs[0] if downs else boot_ms()
        samples = stack.sampler.samples()
        expected = {v + "/32" for v in seed["victims"]}
        assert_samples(stack, samples, expected, stop_ms=stop_ms, start_ms=window_start)


def speaker_restart_case(ctx, major):
    with Stack(ctx, major, "speaker-restart") as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        kill_at_row(stack, "pinned")
        stack.restart_speaker()
        # The speaker restart drops its in-memory rules; wait until the empty
        # truth is visible before continuing.
        wait_for(
            "speaker answers empty after restart",
            lambda: (
                stack.sampler.latest() is not None
                and stack.sampler.latest().rc == 0
                and not stack.sampler.latest().routes
            ),
            timeout=30,
        )
        run = ApplyRun(stack, [])
        code = run.wait(timeout=420)
        require(code == 0, f"speaker-restart apply exited {code}\n{run.stdout}\n{run.stderr}")
        require(stack.schema() == 46, "speaker-restart apply did not migrate")
        wait_new_running(stack)
        # New controller restores the active rules from the database.
        prefixes = {victim + "/32" for victim in seed["victims"]}
        wait_for(
            "new controller restores rules after speaker restart",
            lambda: (
                stack.sampler.latest() is not None
                and stack.sampler.latest().rc == 0
                and prefixes.issubset(stack.sampler.latest().routes)
            ),
            timeout=90,
        )
        assert_active_rules_survive(stack, before, seed)
        require(pins_kind(stack, before) == "new", "speaker-restart pins missing")


def stale_copy_recovery(stack, seed):
    # The old controller can acknowledge new work even after the last copy.
    # Fail a migration on retry: a swap to the first copy loses this rule.
    wait_old_running(stack)
    victim, rule = stack.add_short_rule(1800)
    seed["victims"][victim] = rule
    current = base_before(stack, seed)
    lab = stack.ctx.lab
    run = ApplyRun(stack, [], barrier="pinned")
    lab.wait_reached("pinned")
    require("Earlier copy kept as" in run.stdout, "stale copy not retired")
    assert_confirmation(run.stdout, stack)
    inject_migration_failure(stack)
    lab.release("pinned")
    run.check_exit(1)
    wait_old_running(stack)
    assert_active_rules_survive(stack, current, seed)
    oids = stack.db_oids()
    archived = [name for name in oids if re.fullmatch(COPY + r"_\d{8}_\d{6}_[0-9a-f]{8}", name)]
    require(
        len(archived) == 1 and oids[archived[0]] == current["oids"][COPY],
        "the stale copy changed identity",
    )
    require(
        oids["prefixd"] not in (current["oids"]["prefixd"], current["oids"][COPY]),
        "did not recover from a fresh copy",
    )
    require(pins_kind(stack, current) == "old", "retry did not restore old images")


def env_oldpins_case(ctx, major):
    """Hand-edit .env back to old pins at pinned: final + old pins is over."""
    with Stack(ctx, major, "env-oldpins") as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        stack.monitor = ContainerMonitor(stack)
        stack.monitor.start()
        lab = stack.ctx.lab
        run = ApplyRun(stack, [], barrier="pinned")
        lab.wait_reached("pinned")
        # Simulate a person restoring the old pins by hand. The running command
        # stops without swapping.
        stack.env_path().write_text(before["env"])
        lab.release("pinned")
        code = run.wait(timeout=120)
        out = run.stdout + run.stderr
        require(code in (1, 7, 14), f"env-oldpins first command exited {code}\n{out}")
        require(
            re.search(r"deployment changed|\.env|restore", out, re.I),
            "env-oldpins first command did not name the change",
        )
        require(
            not any(name.startswith("prefixd_failed_") for name in stack.db_oids()),
            "env-oldpins swapped despite the edited pins",
        )
        require(COPY in stack.db_oids(), "env-oldpins lost the copy")
        stack.monitor.stop()
        require(stack.plain_up().returncode == 0, "old version did not start after hand edit")
        stale_copy_recovery(stack, seed)


def env_changed_case(ctx, major):
    """A hand edit of .env other than the pins stops without a swap."""
    with Stack(ctx, major, "env-changed") as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        lab = stack.ctx.lab
        run = ApplyRun(stack, [], barrier="copied")
        lab.wait_reached("copied")
        copy_oid = stack.db_oids()[COPY]
        text = stack.env_path().read_text()
        stack.env_path().write_text(text + "# hand edit during stop\n")
        lab.release("copied")
        code = run.wait(timeout=240)
        out = run.stdout + run.stderr
        require(code in (1, 7, 14), f"env-changed exited {code}\n{out}")
        require(
            re.search(r"\.env|deployment.*changed|restore", out, re.I),
            "env-changed did not name the .env change",
        )
        require(
            not any(name.startswith("prefixd_failed_") for name in stack.db_oids()),
            "env-changed swapped the database",
        )
        require(stack.schema() == 39, "env-changed changed the live schema")
        wait_old_running(stack, timeout=10)
        require(
            any(
                name.startswith(COPY + "_") and oid == copy_oid
                for name, oid in stack.db_oids().items()
            ),
            "confirmed copy not archived",
        )
        require(
            stack.env_path().read_text() == text + "# hand edit during stop\n", "lost hand edit"
        )
        # Restore .env and retry: the next command works.
        stack.env_path().write_text(before["env"])
        run2 = ApplyRun(stack, [])
        code2 = run2.wait(timeout=420)
        require(code2 == 0, f"retry after restoring .env exited {code2}\n{run2.stdout}")
        require(stack.schema() == 46, "retry after restoring .env did not migrate")


def old_session_write(stack, kind):
    def request(path, payload, method="POST", cookie=None):
        headers = {"Content-Type": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        req = urllib.request.Request(
            stack.api_base + path, json.dumps(payload).encode(), headers, method=method
        )
        return urllib.request.urlopen(req, timeout=15)

    with request(
        "/v1/auth/login", {"username": "admin", "password": stack.admin_password}
    ) as response:
        operator = json.load(response)["operator_id"]
        cookie = response.headers["Set-Cookie"].split(";", 1)[0]
        stack.secrets.add(cookie.split("=", 1)[1])
    if kind == "pause":
        with request(
            "/v1/automation/pause", {"reason": "upgrade proof"}, cookie=cookie
        ) as response:
            require(response.status == 200, "pause not committed")
        return "SELECT paused::int FROM automation_controls WHERE paused"
    password = secrets.token_hex(24)
    stack.secrets.add(password)
    with request(
        f"/v1/operators/{operator}/password",
        {
            "current_password": stack.admin_password,
            "new_password": password,
        },
        "PUT",
        cookie,
    ) as response:
        require(response.status == 204, "password not changed")

    def verify_password():
        status, body = http_try_post_json(
            stack.api_base + "/v1/auth/login",
            {"username": "admin", "password": password},
        )
        require(
            status == 200 and body.get("operator_id") == operator,
            "new password is not usable",
        )
        status, _body = http_try_post_json(
            stack.api_base + "/v1/auth/login",
            {"username": "admin", "password": stack.admin_password},
        )
        require(status == 401, "the old admin password is still accepted")

    stack.old_secret_verify = verify_password
    verify_password()
    return f"SELECT count(*) FROM operators WHERE operator_id='{operator}'"


def old_write(stack, seed, kind):
    mid = seed["victims"]["203.0.113.11"]
    if kind == "withdraw":
        stack.ctl("mitigations", "withdraw", mid, "--reason", "upgrade proof")
        return f"SELECT count(*) FROM withdrawal_requests WHERE mitigation_id='{mid}'"
    if kind == "create":
        _, created = stack.add_short_rule(1800)
        return f"SELECT count(*) FROM mitigations WHERE mitigation_id='{created}'"
    if kind == "extend":
        stack.ctl(
            "mitigations", "extend", mid, "--ttl-seconds", "1800", "--reason", "upgrade proof"
        )
        return f"SELECT count(*) FROM mitigations WHERE mitigation_id='{mid}' AND expires_at > created_at + interval '1200 seconds'"
    if kind == "ban":
        http_post_json(
            stack.api_base + "/v1/events",
            {
                "timestamp": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": "fastnetmon",
                "victim_ip": "203.0.113.15",
                "vector": "icmp_flood",
                "bps": 1200000000,
                "pps": 800000,
                "confidence": 0.95,
                "action": "ban",
            },
            token=stack.token("fastnetmon.token"),
        )
        return "SELECT count(*) FROM events WHERE victim_ip='203.0.113.15'"
    if kind == "token":
        stack.secrets.add(
            json.loads(
                stack.ctl("tokens", "create", "--name", "after-copy", "--scope", "operator")
            )["token"]
        )
        return "SELECT count(*) FROM api_tokens WHERE name='after-copy'"
    if kind == "revoke":
        token = stack.token("fastnetmon.token")
        name = stack.sql("SELECT name FROM api_tokens WHERE scope='ingest' LIMIT 1")
        require(re.fullmatch("[a-z0-9-]+", name), "missing ingest token")
        stack.ctl("tokens", "revoke", name)

        def verify_revoked():
            status, _body = http_try_post_json(
                stack.api_base + "/v1/events",
                {
                    "timestamp": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "source": "fastnetmon",
                    "victim_ip": "203.0.113.16",
                    "vector": "icmp_flood",
                    "bps": 1200000000,
                    "pps": 800000,
                    "confidence": 0.95,
                    "action": "ban",
                },
                token=token,
            )
            require(status == 401, f"revoked ingest token returned {status}")
            require(
                stack.sql(
                    f"SELECT count(*) FROM api_tokens WHERE name='{name}' AND revoked_at IS NOT NULL"
                )
                == "1",
                f"token {name} is no longer marked revoked",
            )

        stack.old_secret_verify = verify_revoked
        return f"SELECT count(*) FROM api_tokens WHERE name='{name}' AND revoked_at IS NOT NULL"
    return old_session_write(stack, kind)


def old_write_case(ctx, major, kind, clock=None):
    """The old controller can serve even if the pins look new again by rollback."""
    with Stack(ctx, major, clock or "old-" + kind) as stack:
        seed = stack.seed()
        if clock:
            # A future maximum is equivalent to a backward clock step. Keep
            # the changed rule distinct from the row carrying the maximum.
            if kind == "ban":
                stack.sql("UPDATE events SET ingested_at = now() + interval '1 hour'")
                guard = "SELECT max(ingested_at) FROM events"
                table = "events"
            else:
                stack.sql(
                    "UPDATE mitigations SET updated_at = now() + interval '1 hour' WHERE victim_ip != '203.0.113.11'"
                )
                guard = "SELECT count(*), max(updated_at) FROM mitigations"
                table = "mitigations"
            baseline = stack.sql(guard)
            require(baseline and not baseline.endswith("|"), "missing future baseline")
        old = stack.env_path().read_text()
        lab = stack.ctx.lab
        run = ApplyRun(stack, [], barrier="pinned")
        lab.wait_reached("pinned")
        new = stack.env_path().read_text()
        oids = stack.db_oids()
        stack.env_path().write_text(old)
        require(stack.plain_up().returncode == 0, "old version failed to start")
        wait_old_running(stack)
        evidence = old_write(stack, seed, kind)
        if clock:
            require(stack.sql(guard) == baseline, "old guard changed despite future maximum")
        require(stack.sql(evidence) == "1", f"old version did not commit {kind}")
        if getattr(stack, "old_secret_verify", None):
            stack.old_secret_verify()
        stack.compose("stop", "prefixd-rustbgpd")
        stack.env_path().write_text(new)
        inject_migration_failure(stack)
        lab.release("pinned")
        code = run.wait(timeout=240)
        out = run.stdout + run.stderr
        assert_no_secrets(stack, out, "old write refusal")
        require(code != 0 and "No swap." in out, f"{kind} not detected: {out[-900:]}")
        if clock:
            require(f"matches live data in {table}. No swap." in out, out)
        require(stack.schema() == 40 and stack.db_oids() == oids, "migration did not stop in place")
        stack.sql("DROP TRIGGER prefixd_lab_fail ON operations_incidents")
        next_apply(stack)
        wait_new_running(stack)
        require(stack.db_oids()["prefixd"] == oids["prefixd"], "live OID changed")
        require(stack.sql(evidence) == "1", f"lost {kind} on retry")
        if getattr(stack, "old_secret_verify", None):
            stack.old_secret_verify()


def env_live_data_case(ctx, major):
    """Acknowledged live data not in the copy refuses the swap by table kind."""
    with Stack(ctx, major, "live-data-extra") as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        lab = stack.ctx.lab
        marker = "LAB_ACK_MARKER_" + uuid.uuid4().hex
        run = ApplyRun(stack, [], barrier="pinned,rollback")
        lab.wait_reached("pinned")
        inject_migration_failure(stack)
        lab.release("pinned")
        lab.wait_reached("rollback")
        inject_acknowledged_audit(stack, marker)
        lab.release("rollback")
        code = run.wait(timeout=240)
        out = run.stdout + run.stderr
        assert_no_secrets(stack, out, "live-data output")
        require(marker not in out, "acknowledged data content leaked in output")
        require(code in (1, 7, 14), f"live-data exited {code}\n{out}")
        require(
            re.search(r"audit", out, re.I) and re.search(r"data|copy|not", out, re.I),
            f"live-data refusal does not name the table kind: {out[-1200:]}",
        )
        require(
            any(name.startswith("prefixd_failed_") for name in stack.db_oids()) is False,
            "live-data swapped despite extra acknowledged work",
        )
        require(
            stack.sql("SELECT count(*) FROM audit_log WHERE actor_id='lab-writer'") == "1",
            "acknowledged audit row lost",
        )
        assert_active_rules_survive(stack, before, seed)
        # Remove only the migration fault. The acknowledged row must survive.
        stack.sql("DROP TRIGGER prefixd_lab_fail ON operations_incidents")
        forward = ApplyRun(stack, [])
        forward.check_exit(0)
        wait_new_running(stack)
        require(stack.db_oids()["prefixd"] == before["oids"]["prefixd"], "live DB changed")
        require(
            stack.sql("SELECT count(*) FROM audit_log WHERE actor_id='lab-writer'") == "1",
            "acknowledged audit row lost on forward retry",
        )


# --------------------------------------------------------------------------
# Kill at each table row, then next / reboot / up-d / down
# --------------------------------------------------------------------------

ROW_SPECS = {
    "rehearsal": {"barrier": "rehearsal", "kill_at": "rehearsal"},
    "waiting": {"barrier": "waiting", "kill_at": "waiting"},
    "stopped": {"barrier": "stopped", "kill_at": "stopped"},
    "copied": {"barrier": "copied", "kill_at": "copied"},
    "final": {"barrier": "final", "kill_at": "final"},
    "pinned": {"barrier": "pinned", "kill_at": "pinned"},
    "starting": {"barrier": "starting", "kill_at": "starting"},
    "rollback": {"barrier": "pinned,rollback", "kill_at": "rollback", "fail_at_pinned": True},
    "swapped": {"barrier": "pinned,swapped", "kill_at": "swapped", "fail_at_pinned": True},
    "oldpins": {"barrier": "pinned,swapped,oldpins", "kill_at": "oldpins", "fail_at_pinned": True},
    "dashboard": {"barrier": "dashboard", "kill_at": "dashboard"},
}


def current_schema_or_none(stack):
    try:
        return stack.schema()
    except Exception:
        return None


def kill_at_row(stack, row):
    spec = ROW_SPECS[row]
    steps = spec["barrier"].split(",")
    run = ApplyRun(stack, [], barrier=spec["barrier"], answers=["0.32.0\n"] * 4)
    lab = stack.ctx.lab
    for step in steps:
        lab.wait_reached(step, timeout=180)
        if step == spec["kill_at"]:
            run.kill9()
            lab.clear_reached()
            return run
        if step == "pinned" and spec.get("fail_at_pinned"):
            inject_migration_failure(stack)
        lab.release(step)
    raise AssertionError(f"row {row}: barrier {spec['kill_at']} never reached")


def assert_killed_state(stack, before, seed, row):
    pins = pins_kind(stack, before)
    controller = stack.container_snapshot("prefixd-rustbgpd")
    oids = stack.db_oids()
    failed = [name for name in oids if name.startswith("prefixd_failed_")]
    copy_exists = COPY in oids
    schema = current_schema_or_none(stack)
    if row in ("rehearsal", "waiting"):
        require(pins == "old", f"{row}: .env changed")
        require(
            controller
            and controller["running"]
            and controller["image_id"] == before["controller"]["image_id"],
            f"{row}: old controller is not running",
        )
        require(
            schema == 39 and not copy_exists and not failed, f"{row}: database changed unexpectedly"
        )
        require(
            oids.get("prefixd") == before["oids"].get("prefixd"), f"{row}: live database changed"
        )
    elif row == "stopped":
        require(pins == "old", "stopped: .env changed")
        require(
            controller
            and not controller["running"]
            and controller["image_id"] == before["controller"]["image_id"],
            "stopped: controller should be stopped on the old image",
        )
        require(
            schema == 39 and not copy_exists and not failed,
            "stopped: copy or schema changed too early",
        )
    elif row == "copied":
        require(pins == "old", "copied: .env changed")
        require(
            controller
            and not controller["running"]
            and controller["image_id"] == before["controller"]["image_id"],
            "copied: controller should be stopped on the old image",
        )
        require(copy_exists, "copied: copy database missing")
        require(not failed and schema == 39, "copied: live database or failed name changed")
    elif row == "final":
        require(pins == "old", "final: pins should not be written before the final barrier")
        require(
            controller
            and not controller["running"]
            and controller["image_id"] == before["controller"]["image_id"],
            "final: controller changed before pins",
        )
        require(
            copy_exists and not failed and schema == 39, "final: final copy or database state wrong"
        )
    elif row == "pinned":
        require(pins == "new", "pinned: new pins missing")
        require(
            controller
            and not controller["running"]
            and controller["image_id"] == before["controller"]["image_id"],
            "pinned: controller should still be the stopped old container",
        )
        require(copy_exists and not failed and schema == 39, "pinned: copy or schema wrong")
    elif row == "starting":
        require(pins == "new", "starting: new pins missing")
        require(
            controller and controller["image_id"] == stack.ctx.lab.new_controller_id,
            "starting: controller container is not the new image",
        )
        require(copy_exists, "starting: final copy missing")
        require(
            oids.get("prefixd") == before["oids"].get("prefixd"),
            "starting: live database identity changed",
        )
        require(not failed, "starting: failed database exists")
    elif row == "rollback":
        require(pins == "new", "rollback: new pins should stay until after the swap")
        require(
            controller is None
            or controller["image_id"] != before["controller"]["image_id"]
            or not controller["running"],
            "rollback: old controller ran before the swap",
        )
        require(copy_exists, "rollback: copy missing")
        require(
            oids.get("prefixd") == before["oids"].get("prefixd"),
            "rollback: swapped before the rollback barrier",
        )
        require(not failed, "rollback: failed database exists before the swap")
    elif row == "swapped":
        require(pins == "new", "swapped: new pins missing")
        require(not copy_exists, "swapped: copy name still present after swap")
        require(
            len(failed) == 1 and oids[failed[0]] == before["oids"]["prefixd"],
            f"swapped: failed database is not the former live database: {oids}",
        )
        require(
            oids["prefixd"] != before["oids"]["prefixd"],
            "swapped: live oid did not become the copy",
        )
        require(
            controller is None or not controller["running"],
            "swapped: controller should be stopped after swap",
        )
        comment = stack.sql(
            f"SELECT shobj_description(oid,'pg_database') FROM pg_database WHERE datname='{failed[0]}'",
            db="postgres",
        )
        require(
            comment and comment.startswith("prefixd_upgrade_failed:"),
            "swapped: failed database comment missing",
        )
    elif row == "oldpins":
        require(pins == "old", "oldpins: old pins not written")
        require(not copy_exists and len(failed) == 1, "oldpins: swap bookkeeping wrong")
        require(oids["prefixd"] != before["oids"]["prefixd"], "oldpins: live database not swapped")
        require(schema == 39, "oldpins: schema is not the old one")
        require(
            controller is None
            or not controller["running"]
            or controller["image_id"] == before["controller"]["image_id"],
            "oldpins: a new-image controller is running after old pins",
        )
    elif row == "dashboard":
        require(pins == "new", "dashboard: new pins missing")
        require(
            controller
            and controller["running"]
            and controller["image_id"] == stack.ctx.lab.new_controller_id,
            "dashboard: new version is not running",
        )
        require(not failed and copy_exists and schema == 46, "dashboard: database state wrong")
        require(
            oids.get("prefixd") == before["oids"].get("prefixd"), "dashboard: live database swapped"
        )
    else:
        raise ValueError(row)
    assert_active_rules_survive(stack, before, seed)


def assert_reboot_state(stack, before, row):
    controller = stack.container_snapshot("prefixd-rustbgpd")
    pins = pins_kind(stack, before)
    old_image = before["controller"]["image_id"]
    new_image = stack.ctx.lab.new_controller_id
    if row in ("rehearsal", "waiting"):
        wait_old_running(stack, timeout=150)
        stack.wait_healthy()
        require(pins == "old", f"reboot-{row}: old pins expected")
    elif row == "dashboard":
        wait_new_running(stack, timeout=150)
        require(pins == "new", "reboot-dashboard: new pins expected")
    elif row in ("stopped", "copied", "final"):
        require(pins == "old", f"reboot-{row}: old pins expected")
        require(
            controller is not None
            and not controller["running"]
            and controller["image_id"] == old_image,
            f"reboot-{row}: old controller should stay explicitly stopped",
        )
        require(stack.schema() == 39, f"reboot-{row}: live schema changed")
    elif row == "pinned":
        require(pins == "new", "reboot-pinned: new pins expected")
        require(
            controller is not None
            and not controller["running"]
            and controller["image_id"] == old_image,
            "reboot-pinned: stopped old container was lost or started",
        )
    elif row == "swapped":
        require(pins == "new", "reboot-swapped: new pins expected")
        require(
            controller is not None
            and not controller["running"]
            and controller["image_id"] == new_image,
            "reboot-swapped: stopped new container was lost or started",
        )
        require(stack.schema() == 39, "reboot-swapped: promoted schema changed")
    elif row == "starting":
        require(pins == "new", "reboot-starting: new pins expected")
        require(
            controller is not None and controller["image_id"] == new_image,
            "reboot-starting: new controller container missing or wrong image",
        )
        if controller["running"] or controller["status"] == "restarting":
            wait_new_running(stack, timeout=180)
        else:
            require(
                controller["status"] in ("created", "exited", "dead"),
                f"reboot-starting: controller has unexpected status {controller['status']}",
            )
    elif row == "rollback":
        require(pins == "new", "reboot-rollback: new pins expected")
        require(
            controller is not None
            and controller["image_id"] == new_image
            and not controller["running"],
            "reboot-rollback: stopped new controller was lost or started",
        )
        require(stack.schema() == 40, "reboot-rollback: lost the migration before the failed 041")
    elif row == "oldpins":
        require(pins == "old", "reboot-oldpins: old pins expected")
        require(stack.schema() == 39, "reboot-oldpins: schema is not 39")
        if controller is not None and controller["running"]:
            require(
                controller["image_id"] == old_image,
                "reboot-oldpins: wrong image is running",
            )
            wait_old_running(stack, timeout=150)
        else:
            require(
                controller is not None
                and not controller["running"]
                and controller["image_id"] == new_image,
                "reboot-oldpins: expected the stopped new container before old launch",
            )
    else:
        raise ValueError(row)


def assert_up_state(stack, before, row):
    controller = stack.container_snapshot("prefixd-rustbgpd")
    pins = pins_kind(stack, before)
    require(controller is not None, f"up-{row}: controller container missing")
    if row in ("rehearsal", "waiting", "stopped", "copied", "final", "oldpins"):
        require(pins == "old", f"up-{row}: old pins expected")
        wait_old_running(stack, timeout=150)
        stack.wait_healthy()
    elif row in ("pinned", "starting", "swapped", "dashboard"):
        require(pins == "new", f"up-{row}: new pins expected")
        # A plain up -d must actually start the new controller and let it
        # migrate and become ready, not merely select the new image.
        wait_new_running(stack, timeout=180)
    elif row == "rollback":
        require(pins == "new", f"up-{row}: new pins expected")
        # The injected migration failure keeps the new controller from ready.
        # Require that plain up -d selected a new container on the new image.
        require(
            controller["image_id"] == stack.ctx.lab.new_controller_id,
            "up-rollback: new controller image not selected",
        )
        require(
            controller["id"] != before["controller"]["id"],
            "up-rollback: controller container was not recreated",
        )
        require(
            controller["status"] != "created",
            "up-rollback: recreated controller was never started",
        )
    else:
        raise ValueError(row)


def next_apply(stack, *, expected_codes=(0,), timeout=420, answers=None):
    run = ApplyRun(stack, [], answers=answers or ["0.32.0\n"] * 4)
    code = run.wait(timeout=timeout)
    require(
        code in expected_codes,
        f"next apply exited {code}, expected {expected_codes}\nSTDOUT:\n{run.stdout}\nSTDERR:\n{run.stderr}",
    )
    assert_no_secrets(stack, run.stdout, "next apply output")
    return run, code


def next_back(stack, *, expected_codes=(0, 1), timeout=420):
    run = ApplyRun(stack, [], command="back", answers=["0.32.0\n"] * 4)
    code = run.wait(timeout=timeout)
    require(
        code in expected_codes,
        f"next back exited {code}, expected {expected_codes}\nSTDOUT:\n{run.stdout}\nSTDERR:\n{run.stderr}",
    )
    assert_no_secrets(stack, run.stdout, "next back output")
    return run, code


def next_command_for_row(stack, before, seed, row, mechanism):
    """Run the table's Next command and assert the resulting state."""

    def assert_archived_fresh_copy(old_copy_oid, label):
        oids = stack.db_oids()
        archived = [
            oid
            for name, oid in oids.items()
            if re.fullmatch(COPY + r"_\d{8}_\d{6}_[0-9a-f]{8}", name)
        ]
        require(
            old_copy_oid in archived,
            f"{label}: the confirmed copy was not archived with its OID: {oids}",
        )
        require(COPY in oids, f"{label}: fresh copy missing after the new attempt")
        require(
            oids[COPY] not in (old_copy_oid, before["oids"]["prefixd"]),
            f"{label}: the fresh attempt reused the old copy or the former live database",
        )

    if row in ("rehearsal", "waiting", "stopped", "pinned", "starting"):
        run, code = next_apply(stack, expected_codes=(0,))
        require(code == 0, "next apply failed")
        wait_new_running(stack)
        require(stack.schema() == 46, "next apply did not migrate")
        require(pins_kind(stack, before) == "new", "next apply pins missing")
        require(
            COPY in stack.db_oids()
            or any(
                re.fullmatch(COPY + r"_\d{8}_\d{6}_[0-9a-f]{8}", name) for name in stack.db_oids()
            ),
            "next apply lost copy/archive",
        )
        assert_active_rules_survive(stack, before, seed)
    elif row in ("copied", "final"):
        old_copy_oid = stack.db_oids()[COPY]
        run, code = next_apply(stack, expected_codes=(0,))
        require(code == 0, f"{row} rerun did not finish the new attempt\n{run.stdout}")
        require(
            "Type 0.32.0 to start" in run.stdout,
            f"{row} rerun did not require fresh confirmation",
        )
        require(
            re.search(r"running again with your data|Going back to 0\.31\.1", run.stdout),
            f"{row} rerun did not restore the old version before the fresh attempt",
        )
        assert_confirmation(run.stdout, stack)
        wait_new_running(stack)
        require(stack.schema() == 46, f"{row} next apply did not migrate")
        require(pins_kind(stack, before) == "new", f"{row} next apply pins missing")
        assert_archived_fresh_copy(old_copy_oid, row)
        assert_active_rules_survive(stack, before, seed)
    elif row == "rollback":
        run, code = next_apply(stack, expected_codes=(1,))
        require(code == 1, f"rollback resume apply exited {code}\n{run.stdout}")
        require(
            re.search(r"going back|running again with your data", run.stdout, re.I),
            f"returning apply did not report the way back: {run.stdout[-800:]}",
        )
        require(
            not re.search(r"0\.32\.0 failed|prefixd 0\.32\.0 is running|ready at", run.stdout),
            "returning apply restarted the failed new version instead of going back",
        )
        wait_old_running(stack)
        require(stack.schema() == 39, "rollback resume did not restore old schema")
        require(pins_kind(stack, before) == "old", "rollback resume pins missing")
        oids = stack.db_oids()
        require(
            any(name.startswith("prefixd_failed_") for name in oids),
            "rollback resume did not keep the failed database",
        )
        require(
            stack.sql("SELECT count(*) FROM schema_migrations WHERE version > 39") == "0",
            "rollback resume left a newer migration in the live database",
        )
        dashboard = stack.container_snapshot("dashboard")
        require(
            dashboard is not None
            and dashboard["running"]
            and dashboard["image_id"] == before["dashboard"]["image_id"],
            "rollback resume did not restore the old dashboard",
        )
        assert_active_rules_survive(stack, before, seed)
    elif row == "swapped":
        if mechanism == "next" or mechanism == "reboot":
            run, code = next_back(stack, expected_codes=(0, 1))
            wait_old_running(stack)
            require(stack.schema() == 39, "back after swap did not run old schema")
            require(pins_kind(stack, before) == "old", "back after swap pins missing")
            oids = stack.db_oids()
            failed = [name for name in oids if name.startswith("prefixd_failed_")]
            require(
                len(failed) == 1 and oids[failed[0]] == before["oids"]["prefixd"],
                "back swapped twice or lost the failed database",
            )
            assert_active_rules_survive(stack, before, seed)
        else:
            # up -d already migrated the promoted copy: a forward run without a copy.
            wait_new_running(stack, timeout=180)
            run, code = next_apply(stack)
            oids_now = stack.db_oids()
            require(COPY not in oids_now, "forward apply after up -d made a new copy")
            failed_now = [name for name in oids_now if name.startswith("prefixd_failed_")]
            require(
                len(failed_now) == 1 and oids_now[failed_now[0]] == before["oids"]["prefixd"],
                "forward run lost the original live database",
            )
            require(
                oids_now["prefixd"] != before["oids"]["prefixd"],
                "forward run did not keep the promoted copy",
            )
            require(stack.schema() == 46, "forward apply lost the migrated database")
            if code == 0:
                wait_new_running(stack)
            assert_active_rules_survive(stack, before, seed)
    elif row == "oldpins":
        if mechanism == "next":
            run, code = next_back(stack, expected_codes=(0, 1))
        else:
            run, code = next_apply(stack, expected_codes=(0, 1))
        require(code in (0, 1), f"oldpins next command exited {code}\n{run.stdout}")
        wait_old_running(stack)
        require(pins_kind(stack, before) == "old", "oldpins next command did not keep old pins")
        require(
            any(name.startswith("prefixd_failed_") for name in stack.db_oids()),
            "oldpins lost the failed database",
        )
        require(stack.schema() == 39, "oldpins schema is not 39")
        require(
            not stack.state_path().exists(),
            "oldpins next command left the journal behind",
        )
        assert_active_rules_survive(stack, before, seed)
    elif row == "dashboard":
        # If a plain up -d already replaced the dashboard, apply finishes/cleans.
        run, code = next_apply(stack, expected_codes=(0,))
        require(code == 0, f"dashboard next apply exited {code}\n{run.stdout}")
        dashboard = stack.container_snapshot("dashboard")
        require(
            dashboard["image_id"] == stack.ctx.lab.new_dashboard_id,
            "dashboard was not replaced by the new image",
        )
        controller = stack.container_snapshot("prefixd-rustbgpd")
        require(
            controller["running"] and controller["image_id"] == stack.ctx.lab.new_controller_id,
            "dashboard next apply changed the running new controller",
        )
        require(stack.schema() == 46, "dashboard next apply changed schema")
        require(pins_kind(stack, before) == "new", "dashboard pins changed")
        assert_active_rules_survive(stack, before, seed)
    else:
        raise ValueError(row)
    require(
        not stack.state_path().exists(),
        f"{row}: the next command left the journal behind",
    )


def late_resume_case(ctx, major, back):
    with Stack(ctx, major, "late-back" if back else "late-apply") as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        kill_at_row(stack, "oldpins" if back else "pinned")
        # Move only the recorded bound into the past. The clock and all
        # database, image and speaker identities are real.
        journal = stack.state()
        journal["request"]["lease"]["latest_boot_ms"] = boot_ms() - 1
        stack.state_path().write_text(json.dumps(journal))
        if back:
            run, _ = next_back(stack, expected_codes=(1,))
            wait_old_running(stack)
        else:
            run, _ = next_apply(stack)
            wait_new_running(stack)
        require(
            "original hold cannot be extended" in run.stdout,
            "expired hold was not skipped on recovery",
        )
        assert_active_rules_survive(stack, before, seed)


def kill_row_case(ctx, major, row, mechanism="next"):
    case = f"{mechanism}-{row}" if mechanism != "next" else f"kill-{row}"
    with Stack(ctx, major, case) as stack:
        seed = stack.seed()
        before = base_before(stack, seed)
        stack.monitor = ContainerMonitor(stack)
        stack.monitor.start()
        kill_at_row(stack, row)
        require(
            not stack.state_path().exists() if row == "rehearsal" else stack.state() is not None,
            f"{row}: unexpected journal state",
        )
        stack.monitor.stop()
        assert_killed_state(stack, before, seed, row)
        if mechanism == "next":
            if row == "pinned":
                # Negative control: the journal alone must not authorize a
                # start or swap when the promised copy is missing.
                stack.sql(f"ALTER DATABASE {COPY} RENAME TO missing_copy", db="postgres")
                refused, _ = next_back(stack, expected_codes=(14,))
                require(
                    "Keep both databases" in refused.stdout,
                    "missing copy was not identified as an uncertain state",
                )
                require(
                    not stack.container_snapshot("prefixd-rustbgpd")["running"],
                    "started without confirming the copy",
                )
                require(
                    stack.db_oids()["prefixd"] == before["oids"]["prefixd"],
                    "swapped without the copy",
                )
                stack.sql(f"ALTER DATABASE missing_copy RENAME TO {COPY}", db="postgres")
        elif mechanism == "reboot":
            stack.simulate_reboot()
            assert_reboot_state(stack, before, row)
        elif mechanism == "up":
            pre = stack.service_container("prefixd-rustbgpd")
            result = stack.plain_up()
            require(
                result.returncode == 0, f"plain up -d failed ({result.returncode}): {result.stderr}"
            )
            time.sleep(1.0)
            if row == "rollback":
                post = stack.service_container("prefixd-rustbgpd")
                require(
                    pre is not None
                    and post is not None
                    and (
                        post["Id"] != pre["Id"]
                        or post["State"].get("StartedAt") != pre["State"].get("StartedAt")
                    ),
                    "plain up -d did not start or recreate the new controller",
                )
            assert_up_state(stack, before, row)
        elif mechanism == "down":
            result = stack.compose_down()
            require(
                result.returncode == 0,
                f"docker compose down failed ({result.returncode}): {result.stderr}",
            )
            # down without -v keeps the data volume.
            volumes = docker(
                "volume",
                "ls",
                "-q",
                "--filter",
                f"label=com.docker.compose.project={stack.project_name}",
                timeout=20,
            ).stdout.strip()
            require(volumes, "compose down removed the data volumes")
            result = stack.plain_up()
            require(
                result.returncode == 0,
                f"plain up -d after down failed ({result.returncode}): {result.stderr}",
            )
            # The controller can be replaced again by the next command.
            stack.compose("run", "-d", "--no-deps", "nginx", timeout=60)
            stack.reconnect_lab()
            if row == "rollback":
                post = stack.service_container("prefixd-rustbgpd")
                require(
                    post is not None
                    and post["Image"] == stack.ctx.lab.new_controller_id
                    and post["State"].get("StartedAt"),
                    "plain up -d after down did not start the new controller",
                )
            assert_up_state(stack, before, row)
        else:
            raise ValueError(mechanism)
        if row == "final" and mechanism == "up":
            stale_copy_recovery(stack, seed)
        else:
            next_command_for_row(stack, before, seed, row, mechanism)


CASES = {
    "happy": apply_happy,
    "backward-clock-insert": lambda ctx, major: old_write_case(
        ctx, major, "ban", "backward-clock-insert"
    ),
    "backward-clock-update": lambda ctx, major: old_write_case(
        ctx, major, "extend", "backward-clock-update"
    ),
    "plan": plan_case,
    "refusals": refusal_case,
    "back-migration": lambda ctx, major: back_failure_case(ctx, major, "migration"),
    "back-exits": lambda ctx, major: back_failure_case(ctx, major, "exits"),
    "back-hang": lambda ctx, major: back_failure_case(ctx, major, "hang"),
    "ready-then-dies": ready_then_dies_case,
    "both-fail": both_fail_case,
    "both-fail-lease-shortening": lambda ctx, major: both_fail_case(ctx, major, late=True),
    "concurrent": concurrent_case,
    "signals": signals_case,
    "disk-space": disk_space_case,
    "disk-full": disk_full_case,
    "slow-docker": slow_docker_case,
    "speaker-restart": speaker_restart_case,
    "env-oldpins": env_oldpins_case,
    "env-changed": env_changed_case,
    "live-data-extra": env_live_data_case,
    "late-apply": lambda ctx, major: late_resume_case(ctx, major, False),
    "late-back": lambda ctx, major: late_resume_case(ctx, major, True),
}
for module in (update_apply_cases, update_apply_copy, update_apply_failures, update_apply_next):
    CASES.update(module.register(sys.modules[__name__]))
OLD_WRITES = ("withdraw", "create", "extend", "ban", "token", "revoke", "password", "pause")
for _kind in OLD_WRITES:
    CASES["old-" + _kind] = lambda ctx, major, kind=_kind: old_write_case(ctx, major, kind)
for _row in ROW_SPECS:
    CASES[f"kill-{_row}"] = (lambda row: lambda ctx, major: kill_row_case(ctx, major, row))(
        str(_row)
    )
    for _mech in ("reboot", "up", "down"):
        CASES[f"{_mech}-{_row}"] = (
            lambda row, mech: lambda ctx, major: kill_row_case(ctx, major, row, mech)
        )(str(_row), _mech)
DELAY_KILL_CASES = [name for name in CASES if name != "all"]


DEFAULT_CASES = [case for case in CASES if not case.startswith(("up-", "down-", "reboot-"))]


def parse_cases(value):
    if not value:
        wanted = DEFAULT_CASES
    else:
        wanted = []
        for item in value:
            if item == "all":
                wanted.extend(DELAY_KILL_CASES)
            else:
                wanted.append(item)
    out = []
    for item in wanted:
        if item.startswith("happy-"):
            out.append(("happy", [item.split("-", 1)[1]]))
        else:
            out.append((item, None))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pctl", required=True, help="absolute prefixdctl debug test-utils binary")
    parser.add_argument(
        "--controller-image", required=True, help="local branch controller image tag"
    )
    parser.add_argument("--dashboard-image", required=True, help="local branch dashboard image tag")
    parser.add_argument(
        "--next-pctl",
        default=os.environ.get("PREFIXD_NEXT_PCTL"),
        help="0.33.0 debug test-utils prefixdctl for next-* cases",
    )
    parser.add_argument(
        "--next-controller-image",
        default=os.environ.get("PREFIXD_NEXT_CONTROLLER_IMAGE", "prefixd-apply:lab-033"),
        help="isolated 0.33.0 controller image tag for next-* cases",
    )
    parser.add_argument(
        "--next-dashboard-image",
        default=os.environ.get("PREFIXD_NEXT_DASHBOARD_IMAGE", "prefixd-dashboard-apply:lab-033"),
        help="isolated 0.33.0 dashboard image tag for next-* cases",
    )
    parser.add_argument(
        "--commit",
        default=os.environ.get("PREFIXD_BUILD_SHA"),
        help="40-char commit the debug binary was built from",
    )
    parser.add_argument("--postgres", default="16,18", help="comma-separated PostgreSQL majors")
    parser.add_argument("--case", action="append", help="case name (repeatable); default all")
    parser.add_argument("--work-root", default=None, help="private folder for projects and logs")
    parser.add_argument("--keep", action="store_true", help="keep project folders after cases")
    args = parser.parse_args()

    pctl = Path(args.pctl).resolve()
    require(pctl.is_file(), f"prefixdctl not found: {pctl}")
    sampler = pctl.parent / "examples" / "update_sampler"
    require(sampler.is_file(), f"build --example update_sampler with test-utils: {sampler}")
    wanted = parse_cases(args.case)
    uses_next = any(name.startswith("next-") for name, _ in wanted)
    next_pctl = sampler_next = None
    if uses_next:
        require(
            args.next_pctl,
            "next-* cases need --next-pctl from scripts/update_apply_next.py build",
        )
        next_pctl = Path(args.next_pctl).resolve()
        require(next_pctl.is_file(), f"next prefixdctl not found: {next_pctl}")
        sampler_next = next_pctl.parent / "examples" / "update_sampler"
        require(
            sampler_next.is_file(),
            f"build next --example update_sampler with test-utils: {sampler_next}",
        )
    commit = args.commit
    if not commit:
        commit = run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], timeout=20).stdout.strip()
    require(re.fullmatch(r"[0-9a-f]{40}", commit), f"bad commit: {commit}")
    majors = [m.strip() for m in args.postgres.split(",") if m.strip()]
    require(all(m in ("16", "18") for m in majors), "PostgreSQL majors must be 16 and/or 18")

    work_root = (
        Path(args.work_root).resolve()
        if args.work_root
        else Path(tempfile.mkdtemp(prefix="prefixd-ua-"))
    )
    work_root.mkdir(parents=True, exist_ok=True)
    if args.work_root:
        work_root = work_root / f"run-{uuid.uuid4().hex[:8]}"
        work_root.mkdir(mode=0o700, parents=True)

    # Refuse to touch fixed container names or the one published speaker port.
    # The API is reached on the controller's private Docker network.
    if port_in_use(179) or ":179->" in docker("ps", "--format", "{{.Ports}}", timeout=30).stdout:
        raise SystemExit("host port 179 is in use; stop that speaker stack first")
    for name in FIXED_NAMES:
        if docker("container", "inspect", name, timeout=20, check=False).returncode == 0:
            raise SystemExit(
                f"fixed container name {name!r} is in use; stop/remove that Compose stack first"
            )
    image_tags = [args.controller_image, args.dashboard_image]
    if uses_next:
        image_tags += [args.next_controller_image, args.next_dashboard_image]
    for tag in image_tags:
        require(image_id(tag), f"local image tag not found: {tag}")

    registry = Registry(uuid.uuid4().hex[:8])
    try:
        registry.start()
        lab = Lab(
            work_root / f"lab-{uuid.uuid4().hex[:8]}",
            registry,
            commit,
            args.controller_image,
            args.dashboard_image,
            args.next_controller_image if uses_next else None,
            args.next_dashboard_image if uses_next else None,
        )
        lab.build()
        ctx = SimpleNamespace(
            pctl=pctl,
            sampler=sampler,
            next_pctl=next_pctl,
            next_sampler=sampler_next,
            registry=registry,
            lab=lab,
            work_root=work_root,
            keep=args.keep,
            log=print,
        )
        passed, failed = [], []
        for name, requested_majors in wanted:
            if name not in CASES:
                raise SystemExit(f"unknown case {name!r}; available: {', '.join(CASES)}")
            for major in requested_majors or majors:
                label = f"{name} p{major}"
                lab.clear_reached()
                start = time.monotonic()
                try:
                    CASES[name](ctx, major)
                except Exception as error:
                    print(f"FAIL {label}: {error}", flush=True)
                    failed.append((label, error))
                else:
                    print(f"PASS {label} ({time.monotonic() - start:.1f}s)", flush=True)
                    passed.append(label)
        print(f"\n{len(passed)} passed, {len(failed)} failed", flush=True)
        for label, error in failed:
            print(f"FAILED {label}: {error}", flush=True)
        print(f"logs: {work_root}", flush=True)
        return 1 if failed else 0
    finally:
        registry.stop()


if __name__ == "__main__":
    sys.exit(main())
