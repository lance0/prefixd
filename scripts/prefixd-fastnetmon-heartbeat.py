#!/usr/bin/python3 -I
"""One FastNetMon Community observation and at most one heartbeat (ADR 047)."""

import fcntl
import http.client
import json
import os
import re
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

COUNTERS = {
    "netflow": b"fastnetmon_netflow_ipfix_all_protocols_total_flows",
    "sflow": b"fastnetmon_sflow_flow_samples",
}
MARKER = b"fastnetmon_total_simple_packets_processed"
METRICS_PORT = 9209
ROOT_UID = 0
METRICS_LIMIT = 256 * 1024
RUNTIME = Path("/run/prefixd-fastnetmon-heartbeat")


def identity():
    # The kit shares FastNetMon's PID namespace. On a host the service manager
    # identifies the daemon, not an old PID file or the notification helper.
    pid = (
        "1"
        if os.environ.get("FASTNETMON_CONTAINER") == "1"
        else subprocess.check_output(
            ["/usr/bin/systemctl", "show", "--property=MainPID", "--value", "fastnetmon.service"],
            timeout=1,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    )
    if not pid.isdecimal() or int(pid) == 0:
        raise ValueError
    fields = Path(f"/proc/{pid}/stat").read_text().split()
    if fields[1] != "(fastnetmon)" or fields[2] in ("Z", "X"):
        raise ValueError
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    return f"{boot}:{pid}:{int(fields[21])}"


def sample(lines, name):
    # Community 1.2.9 publishes one unlabelled, unsigned integer per input.
    values = [
        line.split() for line in lines if line.startswith((name + b" ", name + b"\t", name + b"{"))
    ]
    if len(values) != 1 or len(values[0]) != 2 or values[0][0] != name:
        return None
    raw = values[0][1]
    if not raw.isdigit() or len(raw) > 20 or int(raw) >= 2**64:
        return None
    return int(raw)


def scrape():
    with closing(http.client.HTTPConnection("127.0.0.1", METRICS_PORT, timeout=2)) as conn:
        conn.request("GET", "/metrics")
        with conn.getresponse() as response:
            if response.status != 200:
                raise ValueError
            data = response.read(METRICS_LIMIT + 1)
            if len(data) > METRICS_LIMIT or response.length:
                raise ValueError
    lines = data.splitlines()
    if sample(lines, MARKER) is None:
        raise ValueError
    return lines


def progress(path, series, value, now):
    """Persist observations before delivery; only comparable increases count."""
    if value is None:
        path.unlink(missing_ok=True)
        return None
    last = -1
    try:
        previous, count, saved = path.read_text().split()
        count, saved = int(count), int(saved)
    except (FileNotFoundError, ValueError):
        pass
    else:
        if previous == series and count >= 0 and -1 <= saved <= now:
            if value == count:
                return None if saved < 0 else (now - saved) // 1_000_000_000
            if value > count:
                last = now
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as tmp:
        tmp.write(f"{series} {value} {last}\n")
    os.replace(tmp.name, path)
    return None if last < 0 else 0


def credential(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != ROOT_UID or info.st_mode & 0o077:
            raise ValueError
        token = stream.read(128).removesuffix(b"\n")
        if not re.fullmatch(rb"prefixd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]", token):
            raise ValueError
        return token


def post(api, token, body):
    url = urlsplit(api)
    if (
        not url.hostname
        or url.username is not None
        or url.path not in ("", "/")
        or url.query
        or url.fragment
    ):
        raise ValueError
    if url.scheme == "https":
        conn = http.client.HTTPSConnection(
            url.hostname, url.port, timeout=2, context=ssl.create_default_context()
        )
    elif url.scheme == "http" and (
        url.hostname in ("127.0.0.1", "::1")
        or (os.environ.get("FASTNETMON_CONTAINER") == "1" and url.netloc == "prefixd:8080")
    ):
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=2)
    else:
        raise ValueError
    headers = {"Authorization": b"Bearer " + token, "Content-Type": "application/json"}
    with closing(conn):
        conn.request("POST", "/v1/detectors/heartbeat", json.dumps(body), headers)
        # No redirects, error bodies, reason phrases or server headers in logs.
        with conn.getresponse() as response:
            return response.status


class Deadline(Exception):
    """Unlike OSError, never caught by a socket's next-address retry."""


def expired(_signum, _frame):
    raise Deadline


def main():
    signal.signal(signal.SIGALRM, expired)
    stage = "configuration"
    try:
        kind = os.environ.get("FASTNETMON_COUNTER", "off")
        if kind != "off" and kind not in COUNTERS:
            raise ValueError
        api = os.environ["PREFIXD_API"]
        stage = "token file"
        token = credential(os.environ.get("PREFIXD_TOKEN_FILE", "/etc/prefixd/heartbeat.token"))
        stage = "runtime directory"
        RUNTIME.mkdir(mode=0o700, exist_ok=True)
        info = RUNTIME.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != ROOT_UID or info.st_mode & 0o077:
            raise ValueError
        with (RUNTIME / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            stage = "FastNetMon process or metrics"
            signal.alarm(4)
            before = identity()
            lines = scrape()
            if identity() != before:
                raise ValueError
            signal.alarm(0)
            stage = "counter state"
            state = RUNTIME / "counter"
            body = {}
            if kind == "off":
                state.unlink(missing_ok=True)
            else:
                value = sample(lines, COUNTERS[kind])
                if value is None:
                    print("heartbeat: counter unavailable", file=sys.stderr)
                body["traffic_age_seconds"] = progress(
                    state, f"{before}:{kind}", value, time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                )
            stage = "controller request"
            signal.alarm(2)
            status = post(api, token, body)
            signal.alarm(0)
            if status != 204:
                print(f"heartbeat: HTTP {status}", file=sys.stderr)
                return 1
            return 0
    except (
        Deadline,
        OSError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
        http.client.HTTPException,
    ):
        print(f"heartbeat: {stage} failed", file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)


if __name__ == "__main__":
    sys.exit(main())
