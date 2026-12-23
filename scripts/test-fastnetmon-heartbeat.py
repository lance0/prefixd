#!/usr/bin/env python3
"""Exercise the one-shot sender with local Community and controller fixtures."""

import contextlib
import importlib.util
import io
import json
import os
import signal
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "heartbeat", Path(__file__).with_name("prefixd-fastnetmon-heartbeat.py")
)
hb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hb)
SECRET = "prefixd_" + "A" * 43
MARKER = b"fastnetmon_total_simple_packets_processed 90\n"
FLOW = b"fastnetmon_netflow_ipfix_all_protocols_total_flows"
SAMPLE = b"fastnetmon_sflow_flow_samples"


class Peer(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path != "/metrics":
            self.send_error(404)
            return
        if self.server.stalled == "collector":
            self.server.release.wait(6)
            return
        self.send_response(self.server.collector_status)
        self.send_header("Content-Length", str(len(self.server.metrics)))
        self.end_headers()
        self.wfile.write(self.server.metrics)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.requests.append((self.path, self.headers, json.loads(body)))
        if self.server.stalled == "receiver":
            self.server.release.wait(6)
            return
        if self.server.reply is not None:
            self.wfile.write(self.server.reply)
            return
        self.send_response(self.server.status)
        self.send_header("Location", "/redirect")
        self.end_headers()


class Heartbeats(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.token = root / "token"
        self.token.write_text(SECRET + "\n")
        self.token.chmod(0o400)
        self.server = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), Peer))
        self.server.status = 204
        self.server.requests = []
        self.server.collector_status = 200
        self.server.reply = None
        self.server.stalled = None
        self.server.release = threading.Event()
        thread = threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.release.set)
        self.addCleanup(signal.signal, signal.SIGALRM, signal.getsignal(signal.SIGALRM))
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "PATH": os.environ["PATH"],
                    "PREFIXD_TOKEN_FILE": str(self.token),
                    "PREFIXD_API": f"http://127.0.0.1:{self.server.server_port}",
                    "FASTNETMON_COUNTER": "netflow",
                },
                clear=True,
            )
        )
        self.enterContext(
            patch.multiple(
                hb,
                METRICS_PORT=self.server.server_port,
                RUNTIME=root / "state",
                ROOT_UID=os.getuid(),
            )
        )
        self.process = self.enterContext(patch.object(subprocess, "check_output", return_value="1"))
        self.boot = "boot"
        self.started = 100
        read = Path.read_text

        def proc(path, *args, **kwargs):
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return self.boot
            if str(path) == "/proc/1/stat":
                return "1 (fastnetmon) S " + "0 " * 18 + str(self.started)
            return read(path, *args, **kwargs)

        self.enterContext(patch.object(Path, "read_text", proc))
        self.now = 100

    def tick(self, value=10, *, lines=None, status=0):
        self.server.metrics = (
            MARKER + FLOW + b" " + str(value).encode() + b"\n" if lines is None else lines
        )
        output = io.StringIO()
        self.now += 30
        with (
            patch.object(time, "clock_gettime_ns", return_value=self.now * 10**9),
            contextlib.redirect_stderr(output),
            contextlib.redirect_stdout(output),
        ):
            result = hb.main()
        self.assertNotIn(SECRET, output.getvalue())
        self.assertEqual(result, status, output.getvalue())
        return output.getvalue()

    def ages(self):
        return [body["traffic_age_seconds"] for _, _, body in self.server.requests]

    def test_normal_still_reset_and_fresh_progress(self):
        for count in [1, 1, 2, 2, 2, 0, 0, 3]:
            self.tick(count)
        self.assertEqual(self.ages(), [None, None, 0, 30, 60, None, None, 0])
        for path, headers, _ in self.server.requests:
            self.assertEqual(path, "/v1/detectors/heartbeat")
            self.assertEqual(headers["Content-Type"], "application/json")
            self.assertEqual(headers["Authorization"], f"Bearer {SECRET}")
        self.assertNotIn(SECRET, (hb.RUNTIME / "counter").read_text())

    def test_restarts_new_series_and_missing_counter_require_baseline(self):
        self.tick(1)
        self.tick(2)
        self.started = 200
        self.tick(20)
        self.boot = "new-boot"
        self.tick(30)
        os.environ["FASTNETMON_COUNTER"] = "sflow"
        self.tick(lines=MARKER + SAMPLE + b" 100\n")
        self.tick(lines=MARKER + SAMPLE + b" 101\n")
        self.tick(lines=MARKER)
        self.tick(lines=MARKER + SAMPLE + b" 200\n")
        self.assertEqual(self.ages(), [None, 0, None, None, None, 0, None, None])
        os.environ["FASTNETMON_COUNTER"] = "off"
        self.tick()
        self.assertEqual(self.server.requests[-1][2], {})
        self.assertFalse((hb.RUNTIME / "counter").exists())

    def test_ambiguous_and_invalid_counters_never_show_progress(self):
        for raw in [
            b" 3.5",
            b" -1",
            b" 18446744073709551616",
            b" 9\n" + FLOW + b" 12",
            b'{feed="x"} 2',
        ]:
            self.tick(1)
            self.assertIn("counter unavailable", self.tick(lines=MARKER + FLOW + raw + b"\n"))
            self.assertIsNone(self.ages()[-1])

    def test_stopped_collector_never_posts_even_if_metrics_still_answer(self):
        self.process.return_value = "0"
        self.tick(status=1)
        self.assertEqual(self.server.requests, [])

    def test_restart_during_read_discards_sample(self):
        self.process.side_effect = ["1", "0"]
        self.tick(status=1)

        def replaced(*_args, **_kwargs):
            self.started += 1  # The same PID, another process.
            return "1"

        self.process.side_effect = replaced
        self.tick(status=1)
        self.assertEqual(self.server.requests, [])

    def test_nonresponsive_or_invalid_collector_never_posts(self):
        self.server.collector_status = 503
        self.tick(status=1)
        self.server.collector_status = 200
        self.tick(lines=b"OK", status=1)
        self.tick(lines=MARKER + b"x" * hb.METRICS_LIMIT, status=1)
        self.server.stalled = "collector"
        self.tick(status=1)
        self.assertEqual(self.server.requests, [])

    def test_status_codes_are_not_retried_or_followed(self):
        for index, status in enumerate((401, 403, 429, 503, 307, 200)):
            self.server.status = status
            self.assertIn(f"HTTP {status}", self.tick(index, status=1))
        self.server.status = 204
        self.tick(5)
        self.assertEqual(self.ages(), [None, 0, 0, 0, 0, 0, 30])

    def test_receiver_deadline(self):
        self.server.stalled = "receiver"
        self.assertIn("controller request failed", self.tick(status=1))
        self.assertEqual(len(self.server.requests), 1)

    def test_hostile_answers_never_reach_errors(self):
        for reply in [
            SECRET,
            "HTTP/1.1 403 " + SECRET + "\r\n\r\n" + SECRET,
            "HTTP/1.1 503 Error\r\nX-Test: " + SECRET * 2000 + "\r\n\r\n",
        ]:
            self.server.reply = reply.encode()
            self.tick(status=1)
        self.assertEqual(len(self.server.requests), 3)

    def test_missing_public_wrong_owner_link_or_malformed_token(self):
        with patch.object(hb, "ROOT_UID", 99999):
            self.assertIn("token file failed", self.tick(status=1))
        self.token.chmod(0o644)
        self.tick(status=1)
        self.token.chmod(0o600)
        self.token.write_text(SECRET + "\nInjected: value")
        self.tick(status=1)
        self.token.unlink()
        self.tick(status=1)
        self.token.symlink_to(self.token.parent / "elsewhere")
        self.tick(status=1)
        self.assertEqual(self.server.requests, [])

    def test_rejects_remote_cleartext_and_url_credentials(self):
        for url in ["http://192.0.2.1", "https://user:password@127.0.0.1"]:
            os.environ["PREFIXD_API"] = url
            self.tick(status=1)
        self.assertEqual(self.server.requests, [])

    def test_untrusted_tls_certificate_never_receives_a_token(self):
        cert = self.token.with_name("cert.pem")
        key = self.token.with_name("key.pem")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                key,
                "-out",
                cert,
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ],
            check=True,
            timeout=10,
            stderr=subprocess.DEVNULL,
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        with ThreadingHTTPServer(("127.0.0.1", 0), Peer) as tls:
            tls.socket = context.wrap_socket(tls.socket, server_side=True)
            tls.status, tls.requests, tls.stalled, tls.reply = 204, [], None, None
            thread = threading.Thread(target=tls.serve_forever, args=(0.02,), daemon=True)
            thread.start()
            try:
                os.environ["PREFIXD_API"] = f"https://127.0.0.1:{tls.server_port}"
                self.tick(status=1)
                self.assertEqual(tls.requests, [])
                os.environ["SSL_CERT_FILE"] = str(cert)
                self.tick()
                self.assertEqual(len(tls.requests), 1)
            finally:
                tls.shutdown()
                thread.join(2)


if __name__ == "__main__":
    unittest.main()
