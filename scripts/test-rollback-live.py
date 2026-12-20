#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["grpcio==1.76.0", "grpcio-tools==1.76.0", "protobuf==6.33.5", "PyYAML==6.0.3", "argon2-cffi==25.1.0"]
# ///
"""Rehearse 028 -> 027 and its disposable no-commit twin on an isolated Linux bridge.

Set PREFIXD_IMAGE to the local candidate controller image labeled prefixd.smoke.ref
with its full Git commit. Run `uv run scripts/test-rollback-live.py rustbgpd` and
repeat for `gobgp`. Requires local rootful Docker, the v0.29.1 tag and controller
image, and openssl. The host must run the Linux binaries from both images.
A success is control-plane evidence for this tree, not enforcement.
The callback check covers a stale login, not a fresh directory sign-in, which
requires a real identity provider.
"""

import argparse
import base64
import collections
import contextlib
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import grpc
import grpc_tools
import yaml
from argon2 import PasswordHasher
from google.protobuf import descriptor_pb2, descriptor_pool, json_format, message_factory
from grpc_tools import protoc

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab/interop/configs"
SPEAKER = "192.0.2.2"
PEER = "192.0.2.3"
FOREIGN = "203.0.113.250"
OLD = "0022888f0df9bb32007564dba2e331e1f68898f7"
OLD_IMAGE = (
    "ghcr.io/lance0/prefixd@sha256:cc3d91fcdeda6567c873e6a36c5a52803b4ab19bdbd7186ffc2d429a074c3dca"
)
MARKER = b"\xff" * 16


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def stamp():
    return {"utc": datetime.datetime.now(datetime.UTC).isoformat(), "mono_ns": time.monotonic_ns()}


def journal(destination, /, **fields):
    with destination.open("a") as stream:
        print(json.dumps(stamp() | fields, sort_keys=True), file=stream)


def read_exact(data, size):
    require(len(data) >= size, "truncated BGP field")
    return data[:size], data[size:]


def routes(afi, safi, data):
    """Retain the entire wire key, not just the destination (including RD and siblings)."""
    while data:
        length, data = data[0], data[1:]
        if safi == 1:
            require(length == (32 if afi == 1 else 128), "unexpected non-host unicast route")
            key, data = read_exact(data, length // 8)
            addr = key
        else:
            require(safi in (133, 134), "unexpected SAFI")
            if length >= 240:
                length, data = ((length & 15) << 8) | data[0], data[1:]
            key, data = read_exact(data, length)
            scope = key[8:] if safi == 134 else key
            require(scope[0] in (1, 2), "missing host match on diversion or mitigation")
            if afi == 1:
                require(scope[1] == 32, "non-host IPv4 match")
                addr, _ = read_exact(scope[2:], 4)
            else:
                require(scope[1:3] == b"\x80\x00", "non-host IPv6 match")
                addr, _ = read_exact(scope[3:], 16)
        yield f"{afi}/{safi}/{key.hex()}", str(ipaddress.ip_address(addr))


def updates(body):
    length, body = read_exact(body, 2)
    withdrawn, body = read_exact(body, int.from_bytes(length))
    length, body = read_exact(body, 2)
    attrs, trailing = read_exact(body, int.from_bytes(length))
    groups = [(False, 1, 1, withdrawn), (True, 1, 1, trailing)]
    payload = {}
    seen = set()
    while attrs:
        flags, kind = attrs[:2]
        require(kind not in seen, "duplicate BGP attribute")
        seen.add(kind)
        size, attrs = read_exact(attrs[2:], 2 if flags & 16 else 1)
        value, attrs = read_exact(attrs, int.from_bytes(size))
        if kind in (14, 15):
            afi, safi = struct.unpack("!HB", value[:3])
            require(afi in (1, 2), "unexpected AFI")
            data = value[3:]
            if kind == 14:
                hop, data = read_exact(data[1:], data[0])
                payload["next-hop"] = hop.hex()
                _, data = read_exact(data, 1)
            groups.append((kind == 14, afi, safi, data))
        else:
            payload[str(kind)] = value.hex()
    for add, afi, safi, data in groups:
        for key, victim in routes(afi, safi, data):
            yield {"add": add, "key": key, "victim": victim, "attributes": payload if add else {}}


class Peer(threading.Thread):
    """Receive one TCP byte stream, never resume after an error or a BGP reset."""

    def __init__(self, run):
        super().__init__(daemon=True)
        self.path = run.out / "peer.jsonl"
        self.families = {(1, 133), (2, 133)}
        if run.rust:
            self.families.update({(1, 1), (2, 1), (1, 134), (2, 134)})
        self.lock = threading.Lock()
        self.events = []
        self.rib = {}
        self.error = None
        self.halt = threading.Event()
        self.keepalive = 0
        self.seq = 0
        self.conn = socket.create_connection((SPEAKER, 179), 5, (PEER, 0))
        self.conn.settimeout(1)

    def check(self):
        if self.error:
            raise RuntimeError("incomplete BGP capture") from self.error
        require(self.is_alive(), "peer stopped")

    def snapshot(self):
        self.check()
        with self.lock:
            return dict(self.rib), len(self.events)

    def send(self, kind, body=b""):
        self.conn.sendall(MARKER + struct.pack("!HB", 19 + len(body), kind) + body)

    def opened(self, body):
        version, asn, hold, router, size = struct.unpack("!BHH4sB", body[:10])
        require((version, asn, router) == (4, 64500, socket.inet_aton(SPEAKER)), "wrong peer")
        require(hold >= 9 and len(body[10:]) == size, "invalid BGP OPEN")
        options = body[10:]
        offered = set()
        while options:
            opt, size = options[:2]
            caps, options = read_exact(options[2:], size)
            require(opt == 2, "unknown OPEN option")
            while caps:
                kind, size = caps[:2]
                cap, caps = read_exact(caps[2:], size)
                if kind == 1:
                    offered.add(struct.unpack("!HxB", cap))
        require(self.families <= offered, f"missing negotiated families: {self.families - offered}")
        self.send(4)

    def run(self):
        try:
            caps = b"".join(struct.pack("!BBHxB", 1, 4, a, s) for a, s in sorted(self.families))
            caps += struct.pack("!BBI", 65, 4, 64501)
            options = bytes([2, len(caps)]) + caps
            self.send(
                1,
                struct.pack("!BHH4sB", 4, 64501, 9, socket.inet_aton(PEER), len(options)) + options,
            )
            sent = received = time.monotonic()
            buffer = b""
            while not self.halt.is_set():
                now = time.monotonic()
                require(now - received < 9, "peer hold timer expired")
                if self.seq and now - sent >= 2:
                    self.send(4)
                    sent = now
                try:
                    chunk = self.conn.recv(65536)
                except TimeoutError:
                    continue
                require(chunk, "unexpected BGP EOF")
                buffer += chunk
                while len(buffer) >= 19:
                    length, kind = struct.unpack("!HB", buffer[16:19])
                    require(buffer[:16] == MARKER and 19 <= length <= 4096, "BGP framing gap")
                    if len(buffer) < length:
                        break
                    frame, buffer = read_exact(buffer, length)
                    received = time.monotonic()
                    body = frame[19:]
                    self.seq += 1
                    changes = list(updates(body)) if kind == 2 else []
                    journal(self.path, seq=self.seq, wire=frame.hex(), kind=kind, changes=changes)
                    if self.seq == 1:
                        require(kind == 1, "first frame not OPEN")
                        self.opened(body)
                    elif kind == 4 and not body:
                        self.keepalive = received
                    else:
                        require(kind == 2 and self.keepalive, f"unexpected BGP message {kind}")
                        with self.lock:
                            for change in changes:
                                key = change["key"]
                                if change["add"]:
                                    self.rib[key] = change
                                else:
                                    self.rib.pop(key, None)
                                self.events.append(change)
            require(not buffer, "partial BGP frame at end of capture")
        except Exception as error:
            self.error = error
            journal(self.path, gap=str(error))
        finally:
            self.conn.close()

    def close(self):
        self.halt.set()
        self.join(timeout=5)

    def verify_closed(self):
        require(not self.is_alive() and not self.error, f"peer capture failed: {self.error}")
        with self.path.open() as stream:
            seq = 0
            for seq, line in enumerate(stream, 1):
                require(json.loads(line)["seq"] == seq, "missing captured frame")
            require(seq == self.seq and seq > 2 and self.events, "empty or incomplete peer record")


def descriptors(work):
    # Use the very same service definitions as the controller, including GoBGP's
    # streaming inventory. Never infer an empty result from an unrecognized RPC.
    path = work / "services.bin"
    code = protoc.main(
        [
            "protoc",
            f"-I{ROOT / 'proto'}",
            f"-I{Path(grpc_tools.__file__).parent / '_proto'}",
            "--include_imports",
            f"--descriptor_set_out={path}",
            "rustbgpd.proto",
            "gobgp.proto",
        ]
    )
    require(code == 0, "cannot load speaker protocols")
    pool = descriptor_pool.DescriptorPool()
    for file in descriptor_pb2.FileDescriptorSet.FromString(path.read_bytes()).file:
        pool.Add(file)
    return pool


def rpc_victim(request):
    rule = request.get("rule", request.get("path", request))
    if "prefix" in rule:
        return rule["prefix"].split("/")[0]
    if "components" in rule:
        return rule["components"][0]["prefix"].split("/")[0]
    return rule["nlri"]["flowSpec"]["rules"][0]["ipPrefix"]["prefix"]


def export_key(rule):
    fields = (
        ("afiSafi", "components", "rd")
        if "components" in rule
        else ("prefix", "prefixLength", "pathId")
    )
    return json.dumps([rule.get(field) for field in fields], sort_keys=True)


class Recorder(grpc.GenericRpcHandler):
    """Forward every RPC to the actual speaker. Keep attempts, even failed adds."""

    def __init__(self, run, pool, stack):
        self.pool = pool
        self.path = run.out / "rpc.jsonl"
        self.lock = threading.Lock()
        self.calls = []
        self.errors = []
        self.stopping = threading.Event()
        self.reject = False
        self.server = None
        self.executor = None
        self.stopped = True
        self.channel = grpc.insecure_channel(f"{SPEAKER}:50051")
        stack.callback(self.channel.close)
        grpc.channel_ready_future(self.channel).result(timeout=30)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            self.port = listener.getsockname()[1]
        stack.callback(self.close)

    def start_server(self):
        require(self.server is None and self.executor is None, "RPC recorder already serving")
        executor = ThreadPoolExecutor(max_workers=12)
        server = grpc.server(executor, handlers=(self,))
        try:
            bound = server.add_insecure_port(f"127.0.0.1:{self.port}")
            require(bound == self.port, f"RPC recorder bound port {bound}, expected {self.port}")
            server.start()
        except BaseException:
            with contextlib.suppress(Exception):
                server.stop(0).wait(timeout=5)
            executor.shutdown(wait=False)
            raise
        self.server = server
        self.executor = executor
        self.stopped = False

    def stop_server(self, *, required):
        server, executor = self.server, self.executor
        if server is None:
            return
        self.server = None
        self.executor = None
        stopped = False
        try:
            # Upstream calls have a 15 s limit, so this wait and the executor
            # join are bounded, including for handlers accepted but not started.
            stopped = server.stop(2).wait(timeout=20)
            if executor is not None:
                executor.shutdown(wait=True)
        except BaseException:
            if required:
                raise
            return
        finally:
            self.stopped = stopped
        if required:
            require(stopped, "RPC recorder did not stop")

    def close(self):
        with contextlib.suppress(BaseException):
            self.stop_server(required=False)

    def verify_closed(self):
        require(self.stopped, "RPC recorder did not stop")
        self.check()
        with self.path.open() as stream:
            observed = sorted(map(json.loads, stream), key=lambda row: row["seq"])
        require(observed and len(observed) == len(self.calls), "RPC record gap")
        for seq, row in enumerate(observed, 1):
            require(row["seq"] == seq and row["status"], "missing RPC completion")

    def check(self):
        if self.errors:
            raise RuntimeError("RPC recording failed") from self.errors[0]

    def method(self, path):
        return self.pool.FindMethodByName(path.strip("/").replace("/", "."))

    def direct(self, path, data, metadata):
        method = self.method(path)
        request = json_format.ParseDict(data, message_factory.GetMessageClass(method.input_type)())
        decode = message_factory.GetMessageClass(method.output_type).FromString
        call = self.channel.unary_stream if method.server_streaming else self.channel.unary_unary
        result = call("/" + path.lstrip("/"), response_deserializer=decode)(
            request.SerializeToString(), timeout=10, metadata=metadata
        )
        if method.server_streaming:
            return [json_format.MessageToDict(row) for row in result]
        return json_format.MessageToDict(result)

    def service(self, details):
        path = details.method
        try:
            method = self.method(path)
            require(not method.client_streaming, f"unexpected client stream {path}")
        except Exception as exc:
            self.errors.append(exc)
            raise

        def read_raw(request_iterator, context):
            # Read through a request-streaming handler so grpc still calls
            # `tracked` when the controller canceled before this call started.
            if not context.is_active():
                return None
            try:
                return next(request_iterator)
            except StopIteration:
                return b""
            except grpc.RpcError:
                return None

        def tracked(raw, context):
            with self.lock:
                rejected = self.reject and method.name in {"DeletePath", "DeleteFlowSpec"}
                event = {"seq": len(self.calls) + 1, "method": method.name, "fault": rejected}
                self.calls.append(event)
            status = "INCOMPLETE"
            data = {}
            try:
                if raw is not None:
                    request = message_factory.GetMessageClass(method.input_type).FromString(raw)
                    data = json_format.MessageToDict(request)
                    if method.name.startswith(("Add", "Delete", "Renew")):
                        event["request"] = data
                    if rejected:
                        status = "UNAVAILABLE"
                        context.abort(
                            grpc.StatusCode.UNAVAILABLE, "qualification: deletion unavailable"
                        )
                    headers = [
                        (m.key, m.value)
                        for m in context.invocation_metadata()
                        if m.key == "authorization"
                    ]
                    timeout = min(15, context.time_remaining())
                    if method.server_streaming:
                        for row in self.channel.unary_stream(path)(
                            raw, metadata=headers, timeout=timeout
                        ):
                            if not context.is_active():
                                return
                            yield row
                    else:
                        yield self.channel.unary_unary(path)(raw, metadata=headers, timeout=timeout)
                    if context.is_active():
                        status = "OK"
            except grpc.RpcError as exc:
                status = exc.code().name
                # A first-page diagnostic may race removal of this exact local key.
                if (
                    method.name in {"ListFlowSpecExportDispositions", "ListPathExportDispositions"}
                    and not data.get("pageToken")
                    and exc.code() == grpc.StatusCode.NOT_FOUND
                ):
                    event["request"] = data
                else:
                    self.errors.append(RuntimeError(f"{path}: {status}"))
                context.abort(exc.code(), exc.details())
            except Exception as exc:
                # context.abort raises after setting the injected failure.
                if status == "INCOMPLETE":
                    status = "ERROR"
                    self.errors.append(exc)
                raise
            finally:
                if status == "INCOMPLETE":
                    if not context.is_active() and context.time_remaining() > 0:
                        status = "CANCELLED"
                    if status != "CANCELLED" or not self.stopping.is_set():
                        self.errors.append(RuntimeError(f"{path}: {status}"))
                    else:
                        event["controller_shutdown"] = True
                with self.lock:
                    event["status"] = status
                    journal(self.path, **event)

        def stream_response(request_iterator, context):
            raw = read_raw(request_iterator, context)
            yield from tracked(raw, context)

        def stream_request(request_iterator, context):
            raw = read_raw(request_iterator, context)
            responses = list(tracked(raw, context))
            return responses[0] if responses else b""

        if method.server_streaming:
            return grpc.stream_stream_rpc_method_handler(stream_response)
        return grpc.stream_unary_rpc_method_handler(stream_request)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(log, *argv, stdin=None, timeout=60, env=None, private=False):
    args = list(map(str, argv))
    journal(log, command=args if not private else [args[0], "[private arguments]"])
    result = subprocess.run(
        args,
        input=stdin,
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=timeout,
        env=env,
        check=False,
    )
    if result.returncode:
        detail = "" if private else result.stderr[-2000:]
        raise RuntimeError(f"{args[0]} exited {result.returncode}: {detail}")
    return result.stdout.strip()


def fixture_versions(profile, evidence):
    compose = (ROOT / "docker-compose.yml").read_text()
    images = dict(
        re.findall(
            r"^  (postgres|rustbgpd|gobgp):\n    image: (?:\$\{[^:]+:-)?([^}\n]+)", compose, re.M
        )
    )
    for name in ("postgres", profile):
        require(re.fullmatch(r"[^ ]+@sha256:[a-f0-9]{64}", images[name]), f"unpinned image: {name}")
    if profile == "gobgp":
        # Global fixture in tests/common/gobgp.rs, not the separate VPN comparator.
        return images, "4.10.0"

    minimum = json.loads((ROOT / "release/upgrades.json").read_text())["rustbgpd"]["minimum"]
    image_version = images[profile].split("@", 1)[0].rsplit(":", 1)[-1]
    fixtures = json.loads((ROOT / "tests/fixtures/rustbgpd/releases.json").read_text())
    require(images[profile] == fixtures[minimum]["image"], "Compose and fixture pins differ")
    log = evidence / "commands.jsonl"
    releases = json.loads(
        command(log, "git", "show", f"{OLD}:tests/fixtures/rustbgpd/releases.json")
    )
    # A new minimum may postdate the old controller's fixtures. In that
    # case this rehearsal supplies the compatibility evidence.
    journal(
        log,
        image=images[profile],
        image_version=image_version,
        minimum=minimum,
        old_controller=OLD,
        listed_by_old_release=minimum in releases,
    )
    require(
        image_version == minimum,
        f"Compose rustbgpd {image_version} differs from policy minimum {minimum}",
    )
    return images, minimum


def register_cleanup(stack, log, kind, name, owner):
    # Resolve a timed-out create by label and exact name, then remove by immutable ID.
    label = f"prefixd.rollback={owner}"

    def cleanup():
        container = kind == "container"
        flags = ["--all"] if container else []
        field = "{{.Names}}" if container else "{{.Name}}"
        listing = command(
            log,
            "docker",
            kind,
            "ls",
            *flags,
            "--no-trunc",
            "--filter",
            f"label={label}",
            "--format",
            "{{.ID}} " + field,
            timeout=150,
        )
        for line in listing.splitlines():
            identity, found = line.split(maxsplit=1)
            if found != name:
                continue
            require(re.fullmatch("[0-9a-f]{64}", identity), "invalid cleanup identity")
            args = ["docker", kind, "rm", *(["-f", "-v"] if container else []), identity]
            journal(log, command=args)
            result = subprocess.run(args, capture_output=True, text=True, timeout=150, check=False)
            if result.returncode:
                missing = (f"No such {kind}: {identity}", f"{kind} {identity} not found")
                require(
                    any(msg in result.stderr for msg in missing),
                    f"could not remove {name}: {result.stderr}",
                )

    stack.callback(cleanup)
    return label


def check_inputs(log, revision):
    paths = [
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        "Dockerfile",
        ".dockerignore",
        "src",
        "benches",
        "migrations",
        "proto",
    ]
    # Docker can copy even gitignored files.
    untracked = command(log, "git", "ls-files", "--others", "--", *paths)
    require(not untracked, f"untracked candidate build inputs: {untracked}")
    command(log, "git", "diff", "--exit-code", "--quiet", "--", *paths)
    command(log, "git", "diff", "--cached", "--exit-code", "--quiet", "HEAD", "--", *paths)
    command(log, "git", "diff", "--exit-code", "--quiet", revision, "HEAD", "--", *paths)


def binaries(work, evidence, profile):
    log = evidence / "commands.jsonl"
    tag = command(log, "git", "rev-parse", "--verify", "refs/tags/v0.29.1^{commit}")
    require(tag == OLD, "v0.29.1 tag moved")
    pins = fixture_versions(profile, evidence)
    candidate = os.environ.get("PREFIXD_IMAGE")
    require(candidate, "set PREFIXD_IMAGE to the candidate controller image")
    manifest = {
        "script": sha(Path(__file__)),
        "docker": command(log, "docker", "version", "--format", "{{json .Server.Version}}"),
        "python": sys.version,
        "grpc": grpc.__version__,
    }
    for name, image, label in (
        ("old", OLD_IMAGE, "org.opencontainers.image.revision"),
        ("candidate", candidate, "prefixd.smoke.ref"),
    ):
        metadata = json.loads(command(log, "docker", "image", "inspect", image))[0]
        revision = (metadata["Config"]["Labels"] or {}).get(label, "")
        if name == "old":
            require(revision == tag, "old image revision differs from v0.29.1")
        else:
            require(re.fullmatch("[a-f0-9]{40}", revision), "missing candidate commit label")
            check_inputs(log, revision)
        # Resolve a mutable local tag only once. Copy from that exact image.
        image_id = metadata["Id"]
        manifest[name] = {"commit": revision, "image": image, "id": image_id}
        dest = work / name
        dest.mkdir()
        with contextlib.ExitStack() as stack:
            container = f"{evidence.name}-extract-{name}"
            label = register_cleanup(stack, log, "container", container, evidence.name)
            cid = command(
                log,
                "docker",
                "create",
                "--name",
                container,
                "--label",
                label,
                "--network=none",
                image_id,
            )
            for exe in ("prefixd", "prefixdctl"):
                command(log, "docker", "cp", f"{cid}:/usr/local/bin/{exe}", dest / exe)
                manifest[name][exe] = sha(dest / exe)

    src = work / "source"
    src.mkdir()
    archive = work / "old.tar"
    command(log, "git", "archive", "-o", archive, tag, "migrations")
    command(log, "tar", "-xf", archive, "-C", src)
    for sql in (src / "migrations").glob("*.sql"):
        require(sql.read_bytes() == (ROOT / "migrations" / sql.name).read_bytes(), sql.name)
    (evidence / "build.json").write_text(json.dumps(manifest, indent=2))
    return pins


class Run:
    def __init__(self, profile, control, base, evidence, pool):
        self.profile = profile
        self.rust = profile == "rustbgpd"
        self.control = control
        self.base = base
        self.pool = pool
        self.name = f"prefixd-rollback-{profile}-{secrets.token_hex(6)}"
        self.out = evidence / ("no-commit" if control else "committed")
        self.out.mkdir()
        self.commands = self.out / "commands.jsonl"
        self.work = base / self.name
        self.work.mkdir()
        self.cfg = self.work / "config"
        self.cfg.mkdir()
        self.token = secrets.token_hex(32)
        self.scrubber = secrets.token_hex(32)
        self.issuer_secret = secrets.token_hex(32)
        self.ids = {}
        self.ended = set()
        self.cookie = None
        self.process = None
        self.peer = None
        self.rpc = None
        self.db = "source"
        self.containers = {}
        self.stack = contextlib.ExitStack()

    def save(self, name, data):
        (self.out / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")

    def wait(self, description, predicate, seconds=60):
        deadline = time.monotonic() + seconds
        while True:
            if self.peer:
                self.peer.check()
            if self.rpc:
                self.rpc.check()
            if self.process:
                require(self.process.poll() is None, f"controller exited during {description}")
            result = predicate()
            if result:
                journal(self.commands, condition=description)
                return result
            remaining = deadline - time.monotonic()
            require(remaining > 0, f"timed out: {description}")
            threading.Event().wait(min(remaining, 0.4))

    def docker(self, *args, stdin=None, private=False):
        return command(self.commands, "docker", *args, stdin=stdin, timeout=150, private=private)

    def launch(self, role, image, options, args):
        name = f"{self.name}-{role}"
        label = register_cleanup(self.stack, self.commands, "container", name, self.name)
        cid = self.docker("create", "--name", name, "--label", label, *options, image, *args)
        require(re.fullmatch("[0-9a-f]{64}", cid), "unexpected container identity")
        self.containers[role] = cid
        self.docker("start", cid)
        self.save(
            f"{role}-image.json",
            {
                "reference": image,
                "id": self.docker("inspect", "-f", "{{.Image}}", cid),
                "digests": json.loads(
                    self.docker("image", "inspect", "-f", "{{json .RepoDigests}}", image)
                ),
            },
        )

    def exec(self, role, *args):
        return self.docker("exec", self.containers[role], *args)

    def grpc(self, method, payload):
        journal(self.commands, grpc=method, payload=payload)
        metadata = [("authorization", f"Bearer {self.token}")] if self.rust else []
        return self.rpc.direct(method, payload, metadata)

    def sql(self, query, database=None):
        # Never log the SQL text or the values of the backup's access rows.
        return self.docker(
            "exec",
            "-i",
            self.containers["postgres"],
            "psql",
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            database or self.db,
            stdin=query + "\n",
        )

    def url(self, name):
        host = urllib.parse.quote(str(self.work / "socket"), safe="")
        return f"postgresql://postgres@localhost/{name}?host={host}&sslmode=disable"

    def environment(self):
        return {
            "PATH": os.environ["PATH"],
            "DATABASE_URL": self.url(self.db),
            "PREFIXD_RUSTBGPD_TOKEN": self.token,
            "PREFIXD_SCRUBBER_TOKEN": self.scrubber,
            "QUAL_OIDC": self.issuer_secret,
            "TOKIO_WORKER_THREADS": "4",
        }

    def schema(self):
        return int(self.sql("SELECT max(version) FROM schema_migrations"))

    def services(self, images, expected_version):
        user = f"{os.getuid()}:{os.getgid()}"
        sock = self.work / "socket"
        sock.mkdir()
        self.launch(
            "postgres",
            images["postgres"],
            [
                "--network",
                "none",
                "--user",
                user,
                "-e",
                "POSTGRES_HOST_AUTH_METHOD=trust",
                "-e",
                "POSTGRES_DB=source",
                "-v",
                f"{sock}:/var/run/postgresql",
                "--tmpfs",
                f"/var/lib/postgresql/data:uid={os.getuid()},gid={os.getgid()},mode=0700",
            ],
            [
                "postgres",
                "-c",
                "listen_addresses=",
                "-c",
                "unix_socket_directories=/var/run/postgresql",
            ],
        )
        self.wait(
            "PostgreSQL initialization finished",
            lambda: self.exec("postgres", "cat", "/proc/1/comm") == "postgres",
        )
        self.wait("private PostgreSQL socket", lambda: (sock / ".s.PGSQL.5432").is_socket())
        self.wait(
            "database accepts connections",
            lambda: (
                self.exec(
                    "postgres",
                    "sh",
                    "-c",
                    "if pg_isready -q -U postgres -d source; then echo ready; else echo starting; fi",
                )
                == "ready"
            ),
        )
        self.save("postgres.json", {"version": self.sql("SELECT version()")})

        # The bridge gateway is the receiver. No port is published. The speaker
        # has no default route and PostgreSQL isn't attached to this bridge.
        label = register_cleanup(self.stack, self.commands, "network", self.name, self.name)
        net = self.docker(
            "network",
            "create",
            "--label",
            label,
            "--internal",
            "--subnet",
            "192.0.2.0/29",
            "--gateway",
            PEER,
            self.name,
        )
        require(re.fullmatch("[0-9a-f]{64}", net), "unexpected bridge identity")
        files = self.work / "speaker"
        files.mkdir()
        if self.rust:
            config = (ROOT / "configs/rustbgpd.toml").read_text()
            config = config.replace("65010", "64500").replace("65001", "64501")
            config = config.replace("10.10.0.10", SPEAKER).replace("192.0.2.1", PEER)
            config = config.replace("/run/rustbgpd", "/fixture").replace(
                '[global.telemetry.grpc_uds]\npath = "/fixture/grpc.sock"\nmode = 0o600',
                '''[global.telemetry.grpc_uds]
enabled = false
[global.telemetry.grpc_tcp]
address = "0.0.0.0:50051"
max_tier = "operator_only"
token_file = "/fixture/token"
principal = "prefixd-test"
[security.grpc.roles]
prefixd-test = "operator"''',
            )
            config = config.replace(
                'families = ["ipv4_flowspec", "ipv6_flowspec"]',
                'families = ["ipv4_flowspec", "ipv6_flowspec", "l3vpn_ipv4_flowspec", "l3vpn_ipv6_flowspec", "ipv4_unicast", "ipv6_unicast"]\nlocal_ipv6_nexthop = "2001:db8::1"',
            )
            (files / "token").write_text(self.token)
            (files / "token").chmod(0o600)
            args = ["rustbgpd", "/fixture/config.toml"]
        else:
            config = (
                (LAB / "gobgp.toml").read_text().replace("65010", "64500").replace("65002", "64501")
            )
            config = config.replace("10.0.0.1", SPEAKER).replace("10.0.0.2", PEER)
            args = [
                "/usr/local/bin/gobgpd",
                "-f",
                "/fixture/config.toml",
                "--api-hosts=0.0.0.0:50051",
                "--pprof-disable",
                "--metrics-path=",
            ]
        (files / "config.toml").write_text(config)
        (self.out / "speaker.toml").write_text(config)
        self.launch(
            "speaker",
            images[self.profile],
            ["--network", self.name, "--ip", SPEAKER, "--user", user, "-v", f"{files}:/fixture"],
            args,
        )
        self.rpc = Recorder(self, self.pool, self.stack)
        if self.rust:
            version = self.grpc("rustbgpd.v1.ControlService/GetHealth", {}).get("daemonVersion")
        else:
            version = self.exec("speaker", "/usr/local/bin/gobgpd", "--version")
        self.save(
            "speaker.json",
            {"image": images[self.profile], "expected": expected_version, "version": version},
        )
        require(
            version == (expected_version if self.rust else f"gobgpd version {expected_version}"),
            f"expected {self.profile} {expected_version}, got {version}",
        )

        def connect():
            try:
                return Peer(self)
            except (ConnectionRefusedError, ConnectionResetError, TimeoutError):
                return None

        self.peer = self.wait("speaker accepts BGP", connect, 30)
        self.peer.start()
        self.stack.callback(self.peer.close)
        self.wait("initial KEEPALIVE", lambda: self.peer.keepalive, 15)

    def readiness(self):
        # Isolated readiness fixture only. The BGP peer observes both legs;
        # no scrubber forwarding, canary traffic or router policy is qualified.
        import http.server
        import ssl

        cert = self.work / "readiness-ca.pem"
        key = self.work / "readiness.key"
        command(
            self.commands,
            "openssl",
            "req",
            "-x509",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-days",
            "1",
            "-subj",
            "/CN=rollback",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-keyout",
            key,
            "-out",
            cert,
        )
        auth = f"Bearer {self.scrubber}"

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != "/readiness" or self.headers.get("Authorization") != auth:
                    self.send_error(403)
                    return
                now = datetime.datetime.now(datetime.UTC)
                data = json.dumps(
                    {
                        "profile": "scrubber-a",
                        "revision": "qualified-v1",
                        "policy_binding": "ingress-only-v1",
                        "observed_at": now.isoformat(),
                        "valid_until": (now + datetime.timedelta(seconds=9)).isoformat(),
                        "process_ready": True,
                        "filters_ready": True,
                        "target_reachable": True,
                        "capacity_available": True,
                        "canary_passed": True,
                        "export_isolated": True,
                        "return_leg": {
                            "policy_binding": "client-side-only-v1",
                            "export_isolated": True,
                            "canary_passed": True,
                        },
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_args):
                return

        server = self.stack.enter_context(
            http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.stack.callback(server.shutdown)
        return f"https://127.0.0.1:{server.server_port}/readiness"

    def configure(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            self.http_port = listener.getsockname()[1]
        config = yaml.safe_load((LAB / f"prefixd-{self.profile}.yaml").read_text())
        config["http"]["listen"] = f"127.0.0.1:{self.http_port}"
        config["http"]["secure_cookies"] = True
        # No issuer network is needed: a restored callback must fail at the
        # single-use login lookup, before discovery or a token exchange.
        self.oidc = {
            "issuer": "https://idp.example.test",
            "client_id": "rollback",
            "client_secret_env": "QUAL_OIDC",
            "redirect_uri": "https://prefixd.example.test/v1/auth/oidc/callback",
            "extra_scopes": [],
            "role_claim": "roles",
            "role_mappings": {"viewer": "viewer"},
            "max_session_seconds": 3600,
        }
        config["http"]["auth"]["oidc"] = self.oidc
        config["bgp"].update(local_asn=64500, router_id=SPEAKER)
        config["guardrails"]["allow_src_prefix_match"] = True
        config["quotas"]["max_active_per_customer"] = 40
        config["safelist"]["prefixes"] = ["192.0.2.128/25"]
        endpoint = f"127.0.0.1:{self.rpc.port}"
        if self.rust:
            config["bgp"]["rustbgpd"].update(endpoint=f"http://{endpoint}", leased_flowspec=True)
            config["bgp"]["vpn_scopes"] = {
                "TRANSIT": {"family": "ipv4", "rd": "64500:40", "route_targets": ["64500:777"]},
                "TRANSIT6": {"family": "ipv6", "rd": "64500:41", "route_targets": ["64500:778"]},
            }
            config["blackhole"].update(leased=True, lease_seconds=300, communities=["64500:666"])
            config["scrubber"] = {
                "enabled": True,
                "readiness_ca_cert": str(self.work / "readiness-ca.pem"),
                "profiles": [
                    {
                        "id": "scrubber-a",
                        "revision": "qualified-v1",
                        "ipv4_target": "192.0.2.99",
                        "destinations": ["203.0.113.0/24"],
                        "router_peers": [PEER],
                        "policy_binding": "ingress-only-v1",
                        "qualification_receipt": "isolated recording peer only",
                        "readiness_url": self.readiness(),
                        "readiness_token_env": "PREFIXD_SCRUBBER_TOKEN",
                        "max_ttl_seconds": 600,
                        "max_active": 10,
                        "max_new_per_minute": 10,
                        "return_leg": {
                            "router_peers": [PEER],
                            "policy_binding": "client-side-only-v1",
                            "export_community": "64496:100",
                        },
                    }
                ],
            }
        else:
            config["bgp"]["gobgp_grpc"] = endpoint
        self.old_cfg = self.cfg
        self.new_cfg = self.work / "candidate-config"
        self.new_cfg.mkdir()
        books = yaml.safe_load((LAB / "playbooks.yaml").read_text())
        police = next(row for row in books["playbooks"] if row["name"] == "udp_flood_police")
        police["steps"][0]["ttl_seconds"] = 1800
        for directory in (self.old_cfg, self.new_cfg):
            if directory == self.new_cfg:
                config["timers"]["unban_hold_seconds"] = 180
            (directory / "prefixd.yaml").write_text(yaml.safe_dump(config))
            (directory / "playbooks.yaml").write_text(yaml.safe_dump({"playbooks": [police]}))
            shutil.copyfile(LAB / "inventory.yaml", directory / "inventory.yaml")
            shutil.copytree(directory, self.out / directory.name)

    def http(self, method, path, body=None, *, token=None, cookie=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        elif cookie:
            headers["Cookie"] = cookie
        conn = http.client.HTTPConnection("127.0.0.1", self.http_port, timeout=15)
        try:
            conn.request(method, path, json.dumps(body) if body is not None else None, headers)
            response = conn.getresponse()
            data = response.read()
            journal(self.commands, http=method, path=path.partition("?")[0], status=response.status)
            return response.status, response.headers, data
        finally:
            conn.close()

    def api(self, method, path, body=None, *, status=200, token=None, cookie=None):
        code, _, data = self.http(method, path, body, token=token, cookie=cookie or self.cookie)
        require(code == status, f"{method} {path}: expected {status}, got {code}")
        return json.loads(data) if data and code < 300 else None

    def login(self, username, password, status=200):
        code, headers, data = self.http(
            "POST", "/v1/auth/login", {"username": username, "password": password}
        )
        require(code == status, f"login for {username}: {code}, expected {status}")
        if code == 200:
            require(json.loads(data)["username"] == username, "wrong login identity")
            return next(
                c.split(";", 1)[0] for c in headers.get_all("Set-Cookie") if c.startswith("id=")
            )
        return None

    def start(self, release, stage):
        require(self.process is None, "previous writer still running")
        self.rpc.start_server()
        self.cfg = self.old_cfg if release == "old" else self.new_cfg
        argv = [str(self.base / release / "prefixd"), "--config", str(self.cfg)]
        journal(self.commands, stage=stage, command=argv, database=self.db)
        with (self.out / f"{stage}.log").open("w") as log:
            self.process = subprocess.Popen(
                argv,
                env=self.environment(),
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )

        def ready():
            try:
                status, _, _ = self.http("GET", "/v1/ready")
            except (ConnectionRefusedError, ConnectionResetError, TimeoutError):
                return False
            require(status in (200, 503), f"unexpected readiness: {status}")
            return status == 200

        self.wait(f"{stage} ready", ready)
        require(self.schema() == (27 if release == "old" else 28), "wrong controller schema")
        health = self.api("GET", "/v1/health")
        if release == "old":
            require(health["version"] == "0.29.1", "wrong old controller")
        self.save(stage + "-health.json", health)

    def reap(self):
        if self.process is not None:
            self.process.kill()
            self.process.wait(timeout=5)
            self.process = None

    def stop(self):
        process = self.process
        try:
            require(process.poll() is None, "controller exited before stop")
            self.rpc.stopping.set()
            process.send_signal(signal.SIGINT)
            require(process.wait(timeout=30) == 0, "controller shutdown failed")
            self.process = None
            self.rpc.stop_server(required=True)
        finally:
            self.reap()
            self.rpc.close()
            self.rpc.stopping.clear()
        self.cookie = None
        self.wait(
            "no controller connections",
            lambda: (
                self.sql(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND backend_type='client backend'"
                )
                == "0"
            ),
        )

    def metric(self, name, status="success"):
        code, _, text = self.http("GET", "/metrics")
        require(code == 200 and text, "missing metrics")
        lines = [s for s in text.decode().splitlines() if s.startswith("prefixd_" + name + "{")]
        values = [float(s.split()[-1]) for s in lines if f'status="{status}"' in s]
        require(len(values) == 1, f"missing or ambiguous metric: {name}/{status}")
        return values[0]

    def access_seed(self):
        # Bootstrap via the private fixture socket: the CLI accepts passwords on
        # argv or an interactive terminal only. No password enters the journal.
        self.old_password = secrets.token_urlsafe(32)
        self.current_password = secrets.token_urlsafe(32)
        self.viewer_password = secrets.token_urlsafe(32)
        self.removed_password = secrets.token_urlsafe(32)
        verifier = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1).hash(
            self.old_password
        )
        self.admin = str(uuid.uuid4())
        self.sql(
            "INSERT INTO operators(operator_id,username,password_hash,role) "
            f"VALUES ('{self.admin}','qual-admin','{verifier}','admin')"
        )
        self.cookie = self.login("qual-admin", self.old_password)
        self.old_cookies = [self.cookie]
        signed_out = self.login("qual-admin", self.old_password)
        self.api("POST", "/v1/auth/logout", cookie=signed_out)
        self.api("GET", "/v1/auth/me", cookie=signed_out, status=401)
        self.old_cookies.append(signed_out)
        for name, password in [
            ("viewer", self.viewer_password),
            ("removed", self.removed_password),
        ]:
            record = self.api(
                "POST",
                "/v1/operators",
                {"username": name, "role": "viewer", "password": password},
                status=201,
            )
            if name == "removed":
                self.removed = record["operator_id"]
            cookie = self.login(name, password)
            require(
                self.api("GET", "/v1/auth/me", cookie=cookie)["username"] == name, "wrong operator"
            )
            self.old_cookies.append(cookie)
        self.stable = self.token_create("stable")
        self.revoke = self.token_create("revoke")
        self.ingest = self.token_create("detector", scope="ingest", source="fastnetmon", pop="lab1")
        for token in (self.stable, self.revoke):
            self.api("GET", "/v1/mitigations", token=token)

        # Seed a one-use callback with the same browser binding as old start().
        # On S, prove it can be consumed with an issuer refusal. On T the same
        # callback must fail earlier, at claim, even with the right cookie.
        self.state = secrets.token_hex(24)
        self.browser = secrets.token_bytes(32)
        self.directory = str(uuid.uuid4())
        config_hash = hashlib.sha256(
            json.dumps(self.oidc, separators=(",", ":")).encode()
        ).hexdigest()
        self.sql(f"""
            INSERT INTO oidc_identities(identity_id,issuer,subject)
              VALUES ('{self.directory}','https://idp.example.test','qualification');
            INSERT INTO oidc_grants(identity_id,role,config_hash,expires_at)
              VALUES ('{self.directory}','viewer',decode('{config_hash}','hex'),now()+interval '1 hour');
            INSERT INTO oidc_logins(state_hash,browser_hash,config_hash,nonce,pkce_verifier,expires_at)
              VALUES (decode('{hashlib.sha256(self.state.encode()).hexdigest()}','hex'),
                      decode('{hashlib.sha256(self.browser).hexdigest()}','hex'),
                      decode('{config_hash}','hex'),'fixture-nonce','fixture-verifier',now()+interval '1 hour');
        """)
        require(self.session_counts() == [3, 1, 1], "backup access fixture incomplete")

    def token_create(self, name, **options):
        body = {"name": name, "scope": "operator"} | options
        return self.api("POST", "/v1/tokens", body, status=201)["token"]

    def callback(self, expected):
        cookie = "__Host-prefixd-oidc=" + base64.urlsafe_b64encode(self.browser).decode().rstrip(
            "="
        )
        code, headers, _ = self.http(
            "GET", f"/v1/auth/oidc/callback?state={self.state}&error=access_denied", cookie=cookie
        )
        require(
            code == 303 and headers["Location"] == f"/login?sso_error={expected}",
            "unexpected callback decision",
        )

    def session_counts(self):
        return list(
            map(
                int,
                self.sql(
                    "SELECT (SELECT count(*) FROM tower_sessions.session),"
                    "(SELECT count(*) FROM oidc_grants),(SELECT count(*) FROM oidc_logins)"
                ).split("|"),
            )
        )

    def access_change(self):
        self.cookie = self.login("qual-admin", self.old_password)
        require(
            self.api("GET", "/v1/auth/me")["operator_id"] == self.admin, "different backup Admin"
        )
        self.callback("provider_error")
        self.api("DELETE", f"/v1/sso-accounts/{self.directory}", status=204)
        self.api("DELETE", f"/v1/operators/{self.removed}", status=204)
        self.api("POST", "/v1/tokens/revoke/revoke")
        self.api("GET", "/v1/mitigations", token=self.revoke, status=401)
        self.new_token = self.token_create("candidate-only")
        self.api("GET", "/v1/mitigations", token=self.new_token)
        self.api(
            "PUT",
            f"/v1/operators/{self.admin}/password",
            {
                "current_password": self.old_password,
                "new_password": self.current_password,
            },
            status=204,
        )
        self.login("qual-admin", self.old_password, 401)
        self.cookie = self.login("qual-admin", self.current_password)
        self.old_cookies.append(self.cookie)

    def access_verify(self):
        require(self.session_counts() == [0, 0, 0], "access stores not empty before sign-in")
        require(
            self.sql(
                f"SELECT count(*) FROM oidc_identities WHERE identity_id='{self.directory}' AND deleted_at IS NOT NULL AND sign_in_cutoff > 0"
            )
            == "1",
            "directory deletion lost",
        )
        require(
            self.sql(f"SELECT count(*) FROM operators WHERE operator_id='{self.removed}'") == "0",
            "removed operator restored",
        )
        self.callback("login_expired")
        for cookie in self.old_cookies:
            self.api("GET", "/v1/auth/me", cookie=cookie, status=401)
        for token in (self.revoke, self.new_token):
            self.api("GET", "/v1/mitigations", token=token, status=401)
        self.api("GET", "/v1/mitigations", token=self.stable)
        self.login("qual-admin", self.old_password, 401)
        self.login("removed", self.removed_password, 401)
        self.login("viewer", self.viewer_password)
        self.cookie = self.login("qual-admin", self.current_password)
        require(self.api("GET", "/v1/auth/me")["operator_id"] == self.admin, "wrong restored Admin")
        self.save(
            "access.json",
            {
                "pre_login_counts": [0, 0, 0],
                "cookies_refused": len(self.old_cookies),
                "callback": "login_expired",
                "tokens_refused": ["revoke", "candidate-only"],
                "stable_token": "accepted",
                "current_admin": self.admin,
            },
        )

    def event(self, action, expected):
        data = self.api(
            "POST",
            "/v1/events",
            {
                "event_id": str(uuid.uuid4()),
                "timestamp": stamp()["utc"],
                "source": "fastnetmon",
                "victim_ip": "203.0.113.31",
                "vector": "udp_flood",
                "action": action,
                "bps": 500000000,
                "pps": 50000,
                "confidence": 0.95,
                "top_dst_ports": [53],
            },
            status=202,
            token=self.ingest,
        )
        require(data["status"] == expected, f"detector {action}: {data['status']}")
        if action == "unban":
            [affected] = data["mitigation_ids"]
            return str(uuid.UUID(affected))
        return str(uuid.UUID(data["mitigation_id"]))

    def manual(self, label, victim, port=53, scope=None, ttl=1800):
        data = {
            "victim_ip": victim,
            "ttl_seconds": ttl,
            "reason": f"rollback qualification {label}",
        }
        if port:
            data.update(
                action="discard", protocol="tcp" if port == 443 else "udp", dst_ports=[port]
            )
        else:
            data.update(action="blackhole", confirm_victim_ip=victim)
        path = "/v1/mitigations"
        if scope:
            path = "/v1/vpn/mitigations"
            data = {"scope": scope, "rule": data}
        result = self.api("POST", path, data, status=201)
        self.ids[label] = str(uuid.UUID(result["mitigation_id"]))
        self.victims[label] = victim

    def withdraw(self, name, status=200):
        self.api(
            "POST",
            f"/v1/mitigations/{self.ids[name]}/withdraw",
            {"reason": f"qualification withdraw {name}"},
            status=status,
        )

    def route_seed(self):
        self.victims = {"shortened": "203.0.113.31"}
        self.ended = {"short", "pending", "ended", "post"}
        self.manual("survivor", "203.0.113.10")
        self.manual("survivor6", "2001:db8:113::10")
        self.manual("sibling", "203.0.113.20", 123)
        self.manual("sibling2", "203.0.113.20", 443)
        self.manual("ended", "203.0.113.30", 443)
        self.manual("pending", "203.0.113.33")
        self.ids["shortened"] = self.event("ban", "accepted")
        if self.rust:
            self.manual("vpn4", "203.0.113.34", scope="TRANSIT")
            self.manual("vpn6", "2001:db8:113::34", scope="TRANSIT6")
            self.manual("blackhole4", "203.0.113.60", None)
            self.manual("blackhole6", "2001:db8:113::60", None)
            self.wait(
                "scrubber ready",
                lambda: self.api("GET", "/v1/scrubbers")["profiles"]["scrubber-a"]["ready"],
            )
            self.api("POST", "/v1/scrubbers/scrubber-a/arm", {"revision": "qualified-v1"})
            body = {
                "profile": "scrubber-a",
                "ttl_seconds": 600,
                "reason": "exercise paired startup drain",
                "scope": {"dst_prefix": "203.0.113.50/32", "protocol": 6, "dst_ports": [443]},
            }
            body["confirmation"] = self.api("POST", "/v1/diversions/preview", body)["confirmation"]
            admission = self.api("POST", "/v1/diversions", body, status=202)
            self.diversion = str(uuid.UUID(admission["id"]))
            self.wait("both legs admitted", lambda: self.diversion_status() == "active")
            self.victims.update(inbound="203.0.113.50", returning="203.0.113.50")
            self.ended.update({"inbound", "returning"})
        self.manual("short", "203.0.113.32", ttl=45)
        require(len(set(self.ids.values())) == len(self.ids), "seed IDs collided")
        self.backup_expiry = self.expiries()
        require(set(self.backup_expiry) == set(self.ids.values()), "incomplete live backup set")
        self.save(
            "seeds.json",
            {"ids": self.ids, "victims": self.victims, "deadlines": self.backup_expiry},
        )

    def expiries(self):
        return json.loads(
            self.sql(
                "SELECT json_object_agg(mitigation_id, (extract(epoch FROM expires_at)*1000000)::bigint) FROM mitigations WHERE status IN ('active','escalated')"
            )
        )

    def diversion_status(self):
        return self.sql(f"SELECT status FROM scrubber_diversions WHERE id='{self.diversion}'")

    def pending(self, done):
        value = self.sql(
            f"SELECT operation_id,completed_at IS NOT NULL,to_jsonb(w)-'completed_at' FROM withdrawal_requests w WHERE mitigation_id='{self.ids['pending']}'"
        )
        operation, completed, intent = value.split("|", 2)
        require(completed == ("t" if done else "f"), "unexpected pending operation state")
        return {
            "operation": str(uuid.UUID(operation)),
            "intent": hashlib.sha256(intent.encode()).hexdigest(),
        }

    def route_change(self):
        shortened = self.ids["shortened"]
        require(self.event("ban", "extended") == shortened, "detector refresh replaced survivor")
        require(self.event("unban", "unban_deferred") == shortened, "unban not deferred")
        require(
            self.sql(
                f"SELECT deferred_unban_operation_id IS NOT NULL FROM mitigations WHERE mitigation_id='{shortened}'"
            )
            == "t",
            "missing durable unban deferral",
        )
        lowered = self.expiries()[shortened]
        result = self.api(
            "POST",
            f"/v1/mitigations/{shortened}/extend",
            {"ttl_seconds": 900, "reason": "clear hold without restoring original lifetime"},
        )
        require(
            result["extended"]
            and lowered < self.expiries()[shortened] < self.backup_expiry[shortened],
            "no shortened survivor",
        )
        self.withdraw("ended")
        self.manual("post", "203.0.113.35")
        self.wait(
            "post-backup announcement",
            lambda: any(
                row["victim"] == self.victims["post"] for row in self.peer.snapshot()[0].values()
            ),
        )
        # No further detector inputs or retries are sent on either database.
        self.withdraw("post")
        if self.rust:
            if self.diversion_status() in ("pending", "active"):
                self.api(
                    "POST",
                    f"/v1/diversions/{self.diversion}/withdraw",
                    {"reason": "drain before rollback"},
                    status=202,
                )
            self.wait(
                "source diversion drained", lambda: self.diversion_status() == "withdrawn", 190
            )
        self.wait(
            "short TTL expired",
            lambda: (
                self.sql(
                    f"SELECT status FROM mitigations WHERE mitigation_id='{self.ids['short']}'"
                )
                == "expired"
            ),
            100,
        )
        self.wait(
            "withdrawal ledger drained",
            lambda: (
                self.sql("SELECT count(*) FROM withdrawal_requests WHERE completed_at IS NULL")
                == "0"
            ),
        )
        require(self.pending(True) == self.operation, "source lost withdrawal identity")
        require(
            self.sql(
                "SELECT count(*) FROM mitigations WHERE status IN ('active','escalated') AND deferred_unban_operation_id IS NOT NULL"
            )
            == "0",
            "live deferred unban",
        )
        self.survivors = {v for k, v in self.ids.items() if k not in self.ended}
        self.expected = self.expiries()
        require(self.expected.keys() == self.survivors, "unexpected survivor set")
        self.save(
            "source.json", {"live": self.expected, "ended": sorted(self.ended), "ids": self.ids}
        )

    def foreign(self):
        if self.rust:
            response = self.grpc(
                "rustbgpd.v1.InjectionService/AddFlowSpec",
                {
                    "afiSafi": 3,
                    "components": [
                        {"type": 1, "prefix": FOREIGN + "/32"},
                        {"type": 3, "value": "=17"},
                        {"type": 5, "value": "=123"},
                    ],
                    "actions": [{"trafficRate": {"rate": 0}}],
                },
            )
            require(response["outcome"].endswith("_CREATED"), "foreign fixture not new")
        else:
            self.exec(
                "speaker",
                "/usr/local/bin/gobgp",
                "-u",
                "127.0.0.1",
                "-p",
                "50051",
                "global",
                "rib",
                "add",
                "-a",
                "ipv4-flowspec",
                "match",
                "destination",
                FOREIGN + "/32",
                "protocol",
                "udp",
                "destination-port",
                "123",
                "then",
                "discard",
            )
        self.wait(
            "foreign rule advertised",
            lambda: any(row["victim"] == FOREIGN for row in self.peer.snapshot()[0].values()),
        )

    def rust_inventory(self, stage, view):
        for family in (1, 2, 3, 4, 13, 14):
            query = {"afiSafi": family}
            if family <= 2:
                query["pageSize"] = 1000
                method = {
                    "accepted": "ListBestRoutes",
                    "retained": "ListReceivedRoutes",
                    "advertised": "ListAdvertisedRoutes",
                }[view]
                if view != "accepted":
                    query["neighborAddress"] = PEER if view == "advertised" else "0.0.0.0"
            else:
                method = "ListFlowSpecRoutes"
                if view == "retained":
                    query["receivedPeerAddress"] = "0.0.0.0"
                if view == "advertised":
                    query["advertisedPeerAddress"] = PEER
            reply = self.grpc("rustbgpd.v1.RibService/" + method, query)
            self.save(f"{stage}-{view}-{family}.json", reply)
            if family > 2:
                require(
                    bool(reply.get("receivedView")) == (view == "retained")
                    and bool(reply.get("advertisedView")) == (view == "advertised"),
                    "wrong FlowSpec view",
                )
            received = family > 2 and view == "retained"
            rows = reply.get("receivedRoutes" if received else "routes", [])
            # An unpaged FlowSpec view may omit the count. This
            # fixture fits one page; a continuation always means a partial read.
            total = int(reply.get("totalCount", 0))
            require(
                rows
                and not reply.get("nextPageToken")
                and (total == len(rows) or (family > 2 and not total)),
                f"empty or partial {view}/{family}",
            )
            for item in rows:
                if received:
                    require(
                        item["selected"] and not item.get("pending") and not item.get("reason"),
                        "unselected local rule",
                    )
                row = item["route"] if received else item
                victim = rpc_victim(row)
                if view == "retained":
                    require(row["peerAddress"] == "0.0.0.0", "not retained local intent")
                    if victim == FOREIGN:
                        require(
                            not row.get("injectionOwner") and not row.get("leaseGeneration"),
                            "foreign rule acquired",
                        )
                    else:
                        require(
                            row["leaseGeneration"] and int(row["leaseRemainingMs"]) > 0,
                            "lease not live",
                        )
                        if victim == self.victims.get("inbound"):
                            require(
                                row["injectionOwner"].startswith("guarded:")
                                and row["admissionRevision"],
                                "unguarded diversion",
                            )
                        else:
                            require(row["injectionOwner"] == self.owner, "wrong controller owner")
                if family in (13, 14):
                    rd, rt = (
                        ("64500:40", "64500:777") if family == 13 else ("64500:41", "64500:778")
                    )
                    require(row["rd"] == rd and row["routeTargets"] == [rt], "VPN scope changed")
                if family <= 2:
                    require(0xFFFF029A in row["communities"], "missing BLACKHOLE community")
                else:
                    require(row["actions"], "FlowSpec action missing")
                keys = (
                    "components",
                    "actions",
                    "communities",
                    "largeCommunities",
                    "extendedCommunities",
                    "ipv6ExtendedCommunities",
                    "prefix",
                    "prefixLength",
                    "nextHop",
                    "asPath",
                    "rd",
                    "routeTargets",
                    "injectionOwner",
                    "leaseGeneration",
                    "admissionRevision",
                )
                yield victim, (family, {k: row[k] for k in keys if k in row})

    def go_inventory(self, stage, view):
        for afi in (1, 2):
            query = {"family": {"afi": afi, "safi": 133}, "tableType": 1}
            if view == "advertised":
                query.update(tableType=4, name=PEER)
            rows = self.grpc("api.GoBgpService/ListPath", query)
            self.save(f"{stage}-{view}-{afi}.json", rows)
            require(rows, f"empty {view}/{afi}")
            for row in rows:
                paths = row["destination"]["paths"]
                require(paths, "destination without paths")
                for path in paths:
                    require(
                        not any(path.get(k) for k in ("stale", "filtered", "isWithdraw"))
                        and path["pattrs"],
                        "ineligible GoBGP path",
                    )
                    yield rpc_victim(path), (afi, path["nlri"], path["pattrs"])

    def observe(self, stage, removed):
        expected = collections.Counter(
            ip for name, ip in self.victims.items() if name not in removed
        )
        expected[FOREIGN] += 1
        self.wait(
            f"{stage} wire inventory",
            lambda: (
                collections.Counter(item["victim"] for item in self.peer.snapshot()[0].values())
                == expected
            ),
        )
        wire, offset = self.peer.snapshot()
        self.save(stage + "-wire.json", {"routes": wire, "offset": offset, **stamp()})
        if self.rust:
            [neighbor] = self.grpc("rustbgpd.v1.NeighborService/ListNeighbors", {})["neighbors"]
            require(
                neighbor["config"]["address"] == PEER and neighbor["state"].endswith("ESTABLISHED"),
                "peer down",
            )
        else:
            [response] = self.grpc("api.GoBgpService/ListPeer", {"address": PEER})
            neighbor = response["peer"]
            require(
                neighbor["conf"]["neighborAddress"] == PEER
                and neighbor["state"]["sessionState"].endswith("ESTABLISHED"),
                "peer down",
            )
        self.save(stage + "-neighbor.json", neighbor)
        inventories = {"wire": [(row["victim"], row) for row in wire.values()]}
        for view in (["retained"] if self.rust else []) + ["accepted", "advertised"]:
            read = self.rust_inventory if self.rust else self.go_inventory
            inventories[view] = list(read(stage, view))
        absent = {self.victims[k] for k in removed}
        for view, entries in inventories.items():
            require(
                collections.Counter(ip for ip, _ in entries) == expected,
                f"{stage} {view} membership",
            )
            if stage != "seed":
                baseline = [row for ip, row in self.baseline[view] if ip not in absent]

                def encode(rows):
                    return sorted(json.dumps(row, sort_keys=True) for row in rows)

                require(
                    encode(row for _, row in entries) == encode(baseline),
                    f"{stage} {view} payload drift",
                )
        return inventories

    def retry(self):
        def deletes(failed):
            return [
                call["request"]
                for call in self.rpc.calls[self.rpc_start :]
                if call.get("status") == ("UNAVAILABLE" if failed else "OK")
                and call["method"] in {"DeletePath", "DeleteFlowSpec"}
                and call["fault"] == failed
                and rpc_victim(call["request"]) == self.victims["pending"]
            ]

        attempts = self.wait(
            "old controller attempted original pending delete", lambda: deletes(True)
        )
        require(self.pending(False) == self.operation, "retry replaced operation")
        if not self.control:
            report = self.rollback("pending", "verify", blocker="rollback verification pending")
            require(
                report["receipt_id"] == self.receipt
                and self.operation["operation"] in report["outstanding"]["lab1"],
                "pending verification omitted original operation",
            )
        self.rpc.reject = False
        self.wait("same pending delete retried", lambda: attempts[0] in deletes(False))
        self.wait(
            "restored short TTL processed",
            lambda: (
                self.sql(
                    f"SELECT status FROM mitigations WHERE mitigation_id='{self.ids['short']}'"
                )
                == "expired"
            ),
        )
        self.wait(
            "retry committed",
            lambda: (
                self.sql("SELECT count(*) FROM withdrawal_requests WHERE completed_at IS NULL")
                == "0"
            ),
        )
        require(self.pending(True) == self.operation, "restored operation changed")
        runs = self.metric("reconciliation_runs_total")
        self.wait(
            "reconciliation after retry", lambda: self.metric("reconciliation_runs_total") > runs
        )
        if self.rust:
            self.wait("lease re-add", lambda: self.metric("lease_readds_total") > 0)
            self.wait(
                "restored diversion drained", lambda: self.diversion_status() == "withdrawn", 190
            )
        self.save(
            "recovery.json",
            {
                "operation": self.operation,
                "failed_attempts": len(attempts),
                "reconciliations": self.metric("reconciliation_runs_total"),
                "lease_readds": self.metric("lease_readds_total") if self.rust else None,
            },
        )

    def check_control(self):
        witness = self.victims["ended"]
        require(
            any(row["victim"] == witness for row in self.peer.snapshot()[0].values()),
            "no-commit control missed resurrection before retry window closed",
        )

    def check_capture(self):
        with self.peer.lock:
            changes = self.peer.events[self.wire_start :]
            require(
                not any(e["victim"] == FOREIGN for e in self.peer.events[self.foreign_start :]),
                "foreign UPDATE",
            )
        forbidden = {self.victims[k] for k in self.ended}
        witness = self.victims["ended"]
        seeded = {row["key"]: row for _, row in self.baseline["wire"]}
        for event in changes:
            require(
                event["add"] and seeded.get(event["key"]) == event,
                "unexpected withdrawal or changed wire payload",
            )
        adds = []
        original = {}
        required = set()
        readded = set()
        ended_keys = set()
        seeded_add = {}
        if self.rust:
            for i, call in enumerate(self.rpc.calls):
                if not call["method"].startswith("Add"):
                    continue
                victim = rpc_victim(call["request"])
                if victim == FOREIGN:
                    continue
                request = call["request"]
                key = export_key(request.get("rule", request.get("path", request)))
                if victim in forbidden:
                    ended_keys.add(key)
                elif i < self.rpc_seed_end and call["status"] == "OK":
                    seeded_add.setdefault(key, i)
        for i, call in enumerate(self.rpc.calls):
            if call["status"] == "NOT_FOUND":
                key = export_key(call["request"])
                before_add = i < self.rpc_seed_end and i < seeded_add.get(key, -1)
                require(key in ended_keys or before_add, "unexpected absent export key")
            if not call["method"].startswith(("Add", "Delete")):
                continue
            if "request" not in call:
                continue
            victim = rpc_victim(call["request"])
            require(victim != FOREIGN, "foreign mutation attempted")
            if call["method"].startswith("Add"):
                request = call["request"]
                age = None
                if self.rust:
                    identity = [
                        request.get("rule", request.get("path", request)),
                        request.get("lease", {}).get("owner"),
                    ]
                else:
                    # GoBGP timestamps each AddPath anew. Compare the rest of
                    # the entire request and verify the timestamp separately.
                    path = request["path"].copy()
                    age = datetime.datetime.fromisoformat(path.pop("age"))
                    require(age.tzinfo == datetime.UTC, "invalid GoBGP announcement time")
                    identity = request | {"path": path}
                payload = json.dumps([call["method"], identity], sort_keys=True)
                if i < self.rpc_seed_end:
                    original[payload] = age
                    if self.rust and victim not in forbidden:
                        required.add(payload)
                if i >= self.rpc_start:
                    require(payload in original, "new or changed announcement during rollback")
                    if not self.rust:
                        require(age > original[payload], "stale GoBGP announcement time")
                    if self.rust and call["status"] == "OK":
                        readded.add(payload)
                    adds.append(victim)
        advertised = [e["victim"] for e in changes if e["add"]]
        if self.control:
            require(
                witness in advertised and witness in adds, "no-commit control missed resurrection"
            )
        else:
            require(
                not forbidden.intersection(advertised + adds),
                "ended rule announced, even transiently",
            )
        if self.rust:
            require(
                len(required) == len(self.survivors) and required <= readded,
                "missing leased survivor re-add",
            )
        self.save(
            "capture.json",
            {
                "rpc_offset": self.rpc_start,
                "peer_offset": self.wire_start,
                "adds": adds,
                "announcements": advertised,
                "through": stamp(),
                "control": self.control,
            },
        )

    def sequences(self):
        return {
            seq: self.sql(f"SELECT last_value,is_called FROM {seq}")
            for seq in ("scrubber_admission_revision", "oidc_sign_in_order")
        }

    def dump(self):
        require(self.schema() == 27 and self.process is None, "backup requires stopped 027")
        self.operation = self.pending(False)
        self.sequence_state = self.sequences()
        require(self.session_counts() == [3, 1, 1], "backup missing credentials")
        self.exec("postgres", "pg_dump", "-U", "postgres", "-Fc", "-f", "/tmp/final.dump", "source")
        self.dump_hash = self.exec("postgres", "sha256sum", "/tmp/final.dump").split()[0]
        require(re.fullmatch("[0-9a-f]{64}", self.dump_hash), "missing dump digest")
        self.save(
            "backup.json",
            {
                **stamp(),
                "sha256": self.dump_hash,
                "schema": 27,
                "old": OLD,
                "cluster": self.containers["postgres"],
                "database": "source",
                "operation": self.operation,
                "sequences": self.sequence_state,
                "target_id": self.target,
            },
        )
        self.restore("rehearsal")
        self.db = "source"

    def restore(self, database):
        require(self.process is None and database in ("rehearsal", "target"), "unsafe restore")
        require(
            self.exec("postgres", "sha256sum", "/tmp/final.dump").split()[0] == self.dump_hash,
            "wrong backup",
        )
        self.exec("postgres", "createdb", "-U", "postgres", database)
        self.exec(
            "postgres",
            "pg_restore",
            "--exit-on-error",
            "-U",
            "postgres",
            "-d",
            database,
            "/tmp/final.dump",
        )
        self.db = database
        require(
            self.schema() == 27 and self.sequences() == self.sequence_state,
            "incomplete schema or sequences",
        )
        require(
            self.pending(False) == self.operation and self.expiries() == self.backup_expiry,
            "incorrect route restore",
        )
        require(self.session_counts() == [3, 1, 1], "incorrect access restore")
        if self.rust:
            require(self.diversion_status() == "active", "restored diversion not outstanding")

    def snapshot(self, database):
        # Compare logical contents, not pg_dump's random delimiters or heap
        # order. Keep credential-bearing rows in PostgreSQL and the digests
        # in memory only. A sequence has no named composite type, so project
        # every column through a subquery before converting the row to JSON.
        state = self.sql(
            r"""
            BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
            SET LOCAL TIME ZONE 'UTC';
            SELECT format(
                $query$SELECT %L, count(*), encode(sha256(convert_to(
                    coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text COLLATE "C")::text, '[]'),
                    'UTF8')), 'hex') FROM (SELECT * FROM %I.%I) AS t$query$,
                n.nspname || '.' || c.relname, n.nspname, c.relname)
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname IN ('public', 'tower_sessions') AND c.relkind IN ('r', 'p', 'S')
            ORDER BY n.nspname, c.relname
            \gexec
            ROLLBACK;
        """,
            database,
        )
        names = {line.partition("|")[0] for line in state.splitlines()}
        require(
            {
                "public.mitigations",
                "tower_sessions.session",
                "public.oidc_sign_in_order",
                "public.scrubber_admission_revision",
            }
            <= names,
            f"incomplete {database} snapshot",
        )
        return state

    def rollback(self, name, *args, table=False, blocker=None):
        require(self.db == "target", "wrong rollback database")
        argv = [
            str(self.base / "candidate" / "prefixdctl"),
            "--format",
            "table" if table else "json",
            "rollback",
            *args,
        ]
        env = self.environment() | {"PREFIXD_ROLLBACK_SOURCE_URL": self.url("source")}
        journal(self.commands, command=argv, database=self.db)
        proc = subprocess.run(
            argv, env=env, capture_output=True, text=True, timeout=60, check=False
        )
        (self.out / (name + (".txt" if table else ".json"))).write_text(proc.stdout)
        require(
            proc.returncode == int(blocker is not None) and proc.stdout.strip(),
            f"{name}: exit {proc.returncode}",
        )
        require(self.snapshot("source") == self.source_before, f"{name} changed the stopped source")
        journal(self.commands, unchanged="source", stage=name)
        if table:
            return proc.stdout
        report = json.loads(proc.stdout)
        if blocker is not None:
            require(
                [b["message"] for b in report["blockers"]] == [blocker],
                f"{name}: expected only {blocker}",
            )
        else:
            require(
                not report["blockers"]
                and (report["source_version"], report["target_version"]) == (28, 27),
                name,
            )
        return report

    def apply(self):
        self.source_before = self.snapshot("source")
        target_before = self.snapshot("target")
        self.rollback("preview", table=True)
        require(self.snapshot("target") == target_before, "table preview changed the restore")
        report = self.rollback("preview")
        require(self.snapshot("target") == target_before, "JSON preview changed the restore")
        journal(self.commands, unchanged="target", stage="both previews")
        counts = report["counts"]
        require(
            (counts["forced"], counts["pending"], counts["shortened"]) == (3, 1, 1),
            "wrong preview plan",
        )
        if not self.control:
            applied = self.rollback("apply", "--commit")
            require(applied["result"] == "rollback applied", "unknown commit")
            self.receipt = str(uuid.UUID(applied["receipt_id"]))
            report = self.rollback("repeat", "--commit")
            require(
                report["receipt_id"] == self.receipt
                and report["result"] == "already applied; 0 changes",
                "repeat not exact",
            )
            require(
                self.sql("SELECT audit_id FROM audit_log WHERE action='rollback.apply'")
                == self.receipt,
                "receipt not unique",
            )
            rows = self.expiries()
            require(
                all(rows[k] == v for k, v in self.expected.items()), "survivor deadline changed"
            )
        require(self.pending(False) == self.operation, "rollback changed pending operation")
        latest = datetime.datetime.fromisoformat(report["times"]["latest_forced_deadline"])
        db_times = [
            datetime.datetime.fromisoformat(self.sql("SELECT clock_timestamp()", db))
            for db in ("source", "target")
        ]
        now = datetime.datetime.now(datetime.UTC)
        require(
            now > latest and all(abs((now - db).total_seconds()) < 1 for db in db_times),
            "clock gate failed",
        )
        if not self.control:
            for label in ("short", "pending", "ended"):
                deadline = datetime.datetime.fromtimestamp(
                    rows[self.ids[label]] / 1_000_000, datetime.UTC
                )
                require(deadline <= latest < now, f"clock gate failed for {label}")
        self.save(
            "clock.json",
            {
                "host": now.isoformat(),
                "forced": latest.isoformat(),
                "databases": [db.isoformat() for db in db_times],
            },
        )

    def verify(self):
        if self.control:
            self.rollback("verify", "verify", blocker="rollback receipt missing or invalid")
            require(self.ids["ended"] in self.expiries(), "control did not restore live intent")
            return
        report = self.rollback("verify", "verify")
        require(
            report["result"] == "rollback verified" and report["receipt_id"] == self.receipt,
            "not verified",
        )
        require(
            report["desired"] == {"lab1": sorted(self.survivors)} and not report["outstanding"],
            "wrong verified set",
        )
        require(self.expiries() == self.expected, "unexpected restored deadlines or IDs")

    def run(self, images, expected_version):
        with self.stack:
            self.services(images, expected_version)
            self.configure()
            self.stack.callback(self.reap)
            self.start("old", "before")
            self.target = str(
                uuid.UUID(self.sql("SELECT target_id FROM speaker_pop_bindings WHERE pop='lab1'"))
            )
            self.owner = (
                "prefixd.lab1." + hashlib.sha256(b"lab1\0" + self.target.encode()).hexdigest()[:16]
            )
            self.access_seed()
            self.foreign()
            self.foreign_start = self.peer.snapshot()[1]
            self.route_seed()
            self.baseline = self.observe("seed", set())
            self.rpc_seed_end = len(self.rpc.calls)
            command(
                self.commands,
                self.base / "candidate" / "prefixd",
                "--check",
                "--config",
                self.new_cfg,
                env=self.environment(),
            )
            self.rpc.reject = True
            self.withdraw("pending", status=500)
            self.stop()
            self.dump()
            self.rpc.reject = False
            self.start("candidate", "upgraded")
            self.wait(
                "first candidate reconciliation",
                lambda: self.metric("reconciliation_runs_total") > 0,
            )
            self.access_change()
            self.route_change()
            self.observe("drained", self.ended)
            self.stop()
            self.restore("target")
            self.apply()
            self.wire_start = self.peer.snapshot()[1]
            self.rpc_start = len(self.rpc.calls)
            journal(
                self.commands,
                stage="rollback observation starts",
                peer=self.wire_start,
                rpc=self.rpc_start,
            )
            self.rpc.reject = True
            self.start("old", "restored")
            self.retry()
            if self.control:
                self.check_control()
            self.verify()
            self.observe("restored", self.ended - {"ended"} if self.control else self.ended)
            if not self.control:
                self.access_verify()
            self.stop()
            # A subsequent KEEPALIVE on the same ordered stream fences earlier UPDATEs.
            mark = time.monotonic()
            self.wait("peer stream after shutdown", lambda: self.peer.keepalive > mark, 15)
        self.peer.verify_closed()
        self.rpc.verify_closed()
        self.check_capture()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("rustbgpd", "gobgp"))
    args = parser.parse_args()
    os.umask(0o077)

    def terminate(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, terminate)
    name = f"prefixd-rollback-{args.profile}-{secrets.token_hex(6)}"
    evidence = ROOT / "target" / "qualification" / name
    evidence.mkdir(parents=True)
    print(f"Private evidence: {evidence}", flush=True)
    try:
        with tempfile.TemporaryDirectory(prefix="prefixd-rollback-", dir="/tmp") as directory:
            work = Path(directory)
            pool = descriptors(work)
            images, expected_version = binaries(work, evidence, args.profile)
            for control in (False, True):
                Run(args.profile, control, work, evidence, pool).run(images, expected_version)
    except BaseException as error:
        journal(evidence / "result.jsonl", status="failed", error=type(error).__name__)
        raise
    journal(
        evidence / "result.jsonl",
        status="passed",
        profile=args.profile,
        arms=["committed", "no-commit"],
    )
    print(f"{args.profile}: committed rollback and resurrection control passed")


if __name__ == "__main__":
    main()
