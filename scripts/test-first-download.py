#!/usr/bin/env python3
"""Live Linux amd64 proof: needs Docker, network and the download guide's tools."""

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("first-download.sh")
TAG = "v0.31.1"
AMD = "prefixd-linux-amd64.tar.gz"
ARM = "prefixd-linux-arm64.tar.gz"
MANIFEST = "prefixd-release-manifest.json"
BUNDLE = "prefixd-release-manifest.sigstore.json"


def executable(path, text):
    path.write_text("#!/bin/sh\nset -eu\n" + text)
    path.chmod(0o700)


class Download(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.uname().machine != "x86_64":
            raise unittest.SkipTest("runs the verified amd64 binary only")
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        cls.cache = Path(work.name)
        for name in (MANIFEST, BUNDLE, AMD, ARM):
            subprocess.run(
                [
                    "curl",
                    "-qfsSL",
                    "-o",
                    cls.cache / name,
                    f"https://github.com/lance0/prefixd/releases/download/{TAG}/{name}",
                ],
                check=True,
                timeout=180,
            )

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.binary = self.work / "prefixdctl"
        self.script = self.work / SCRIPT.name
        self.script.write_bytes(SCRIPT.read_bytes())
        self.env = dict(os.environ, PATH=f"{self.work}:{os.environ['PATH']}")
        # Only replace transport. All checks use real cosign and release bytes.
        for name in (MANIFEST, BUNDLE, AMD, ARM):
            (self.work / name).symlink_to(self.cache / name)
        executable(self.work / "curl", 'while [ "$1" != -o ]; do shift; done\ncp "${3##*/}" "$2"\n')

    def download(self, tag=TAG):
        return subprocess.run(
            ["/bin/sh", self.script, tag],
            cwd=self.work,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=360,
        )

    def refuse(self, reason, tag=TAG):
        result = self.download(tag)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not verified: " + reason, result.stderr)
        self.assertFalse(self.binary.exists())

    def test_amd64(self):
        result = self.download()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            subprocess.check_output([self.binary, "--version"]), b"prefixdctl 0.31.1\n"
        )

    def test_arm64_without_execution(self):
        executable(self.work / "uname", "echo aarch64\n")
        result = self.download()
        self.assertEqual(result.returncode, 0, result.stderr)
        with self.binary.open("rb") as binary:
            header = binary.read(20)
        self.assertEqual(header[:6], b"\x7fELF\x02\x01")
        self.assertEqual(int.from_bytes(header[18:], "little"), 183)  # EM_AARCH64

    def test_changed_byte(self):
        for name in (MANIFEST, BUNDLE, AMD):
            with self.subTest(name=name):
                data = bytearray((self.cache / name).read_bytes())
                if name == BUNDLE:
                    start = data.index(json.loads(data)["messageSignature"]["signature"].encode())
                    data[start] = ord("A") if data[start] != ord("A") else ord("B")
                elif name == MANIFEST:
                    data[data.index(b"\n")] = ord(" ")
                else:
                    data[len(data) // 2] ^= 1
                path = self.work / name
                path.unlink()
                path.write_bytes(data)
                self.refuse(f"{AMD} checksum" if name == AMD else "release signature")
                path.unlink()
                path.symlink_to(self.cache / name)

    def test_wrong_workflow(self):
        self.script.write_text(SCRIPT.read_text().replace("/release.yml@", "/other.yml@"))
        self.refuse("release signature")

    def test_replay(self):
        self.refuse("wrong release", "v0.31.2")

    def test_wrong_architecture(self):
        (self.work / AMD).unlink()
        (self.work / AMD).symlink_to(self.cache / ARM)
        self.refuse(f"{AMD} checksum")

    def test_unknown_image(self):
        self.script.write_text(
            re.sub(r"@sha256:[a-f0-9]{64}", "@sha256:" + "0" * 64, SCRIPT.read_text())
        )
        # Hide any installed cosign, including one in /usr/bin.
        for tool in ("jq", "mktemp", "uname", "rm", "env", "docker", "id", "cp"):
            (self.work / tool).symlink_to(Path("/usr/bin") / tool)
        self.env["PATH"] = str(self.work)
        self.refuse("cannot run cosign")

    def test_half_download(self):
        path = self.work / AMD
        path.unlink()
        with (self.cache / AMD).open("rb") as archive:
            path.write_bytes(archive.read((self.cache / AMD).stat().st_size // 2))
        self.refuse(f"{AMD} checksum")

    def test_existing_binary(self):
        self.binary.write_bytes(b"original")
        result = self.download()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("move the existing prefixdctl first", result.stderr)
        self.assertEqual(self.binary.read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main(verbosity=2)
