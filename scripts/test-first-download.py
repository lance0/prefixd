#!/usr/bin/env python3
"""Live Linux amd64 proof: needs Docker, network and the download guide's tools."""

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("first-download.sh")
TAG = "v0.31.1"
AMD = "prefixd-linux-amd64.tar.gz"
ARM = "prefixd-linux-arm64.tar.gz"
MANIFEST = "prefixd-release-manifest.json"
BUNDLE = "prefixd-release-manifest.sigstore.json"
COSIGN_VERSION = '{"gitVersion":"v3.1.6"}'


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

    def download(self, tag=TAG, cwd=None, env=None):
        return subprocess.run(
            ["/bin/sh", self.script, tag],
            cwd=cwd or self.work,
            env=env or self.env,
            capture_output=True,
            text=True,
            timeout=360,
        )

    def refuse(self, reason, tag=TAG):
        result = self.download(tag)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not verified: " + reason, result.stderr)
        self.assertFalse(self.binary.exists())

    def curl_logging(self):
        log = self.work / "curl.log"
        if log.exists():
            log.unlink()
        executable(
            self.work / "curl",
            'while [ "$1" != -o ]; do shift; done\n'
            f'printf "%s\\n" "${{3##*/}}" >> "{log}"\n'
            'cp "${3##*/}" "$2"\n',
        )
        return log

    def fake_cosign(self, *, init=0, verify=1, log=None, show_env=False):
        lines = []
        if log:
            lines.append(f'printf "%s\\n" "$*" >> "{log}"')
        if show_env:
            lines.append(
                f'printf "cert=%s|%s\\n" "${{SSL_CERT_FILE-}}" "${{SSL_CERT_DIR-}}" >> "{log}"'
            )
        lines.extend(
            [
                "case $1 in",
                f"    version) echo '{COSIGN_VERSION}' ;;",
                f"    initialize) exit {init} ;;",
                f"    verify-blob) exit {verify} ;;",
                "    *) exit 2 ;;",
                "esac",
            ]
        )
        executable(self.work / "cosign", "\n".join(lines) + "\n")

    def tool_path(self, *absent, cosign=False, docker=False):
        """PATH with the script's tools and no host cosign unless requested."""
        bindir = Path(tempfile.mkdtemp(dir=self.work))
        tools = [
            "jq",
            "curl",
            "sha256sum",
            "tar",
            "mktemp",
            "chmod",
            "ln",
            "env",
            "uname",
            "timeout",
            "id",
            "rm",
            "cp",
            "pwd",
        ]
        for tool in tools:
            if tool in absent:
                continue
            if tool == "curl":
                (bindir / "curl").symlink_to(self.work / "curl")
                continue
            found = shutil.which(tool, path=os.environ.get("PATH", "")) or shutil.which(
                tool, path=self.env["PATH"]
            )
            if not found:
                self.fail(f"test host lacks {tool}")
            (bindir / tool).symlink_to(found)
        if cosign:
            executable(bindir / "cosign", "exit 1\n")
        if docker:
            found = shutil.which("docker", path=os.environ.get("PATH", ""))
            if found:
                (bindir / "docker").symlink_to(found)
        return str(bindir)

    def test_amd64(self):
        result = self.download()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            subprocess.check_output([self.binary, "--version"]), b"prefixdctl 0.31.1\n"
        )

    def test_arm64_without_execution(self):
        executable(self.work / "uname", 'case "$1" in -s) echo Linux ;; *) echo aarch64 ;; esac\n')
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
        for tool in (
            "jq",
            "sha256sum",
            "tar",
            "mktemp",
            "chmod",
            "ln",
            "uname",
            "timeout",
            "rm",
            "env",
            "docker",
            "id",
            "cp",
            "pwd",
        ):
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

    def test_bad_directory(self):
        for name in ("file:dir", "line\ndir", "trailing\n"):
            for mode in ("host", "docker"):
                with self.subTest(name=name, mode=mode):
                    folder = self.work / (mode + name)
                    folder.mkdir()
                    env = dict(
                        self.env,
                        PATH=self.tool_path(cosign=mode == "host", docker=mode == "docker"),
                    )
                    result = self.download(cwd=folder, env=env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(
                        "not verified: use a directory without colons or newlines",
                        result.stderr,
                    )
                    self.assertFalse((folder / "prefixdctl").exists())

    def test_unsupported_platform(self):
        for system, machine in (("Darwin", "x86_64"), ("Linux", "i686")):
            with self.subTest(system=system, machine=machine):
                if self.binary.exists():
                    self.binary.unlink()
                log = self.curl_logging()
                executable(
                    self.work / "uname",
                    f'case "$1" in -s) echo {system} ;; *) echo {machine} ;; esac\n',
                )
                result = self.download()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("not verified: needs Linux on x86_64 or arm64", result.stderr)
                self.assertFalse(log.exists())
                self.assertFalse(self.binary.exists())

    def test_missing_tool(self):
        for tool in ("tar", "timeout"):
            with self.subTest(tool=tool):
                if self.binary.exists():
                    self.binary.unlink()
                log = self.curl_logging()
                env = dict(self.env, PATH=self.tool_path(tool))
                result = self.download(env=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"not verified: missing {tool}", result.stderr)
                self.assertFalse(log.exists())
                self.assertFalse(self.binary.exists())

    def test_signature_before_archive(self):
        log = self.curl_logging()
        self.fake_cosign(init=0, verify=1)
        result = self.download()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not verified: release signature", result.stderr)
        self.assertEqual(log.read_text().splitlines(), [MANIFEST, BUNDLE])
        self.assertFalse(self.binary.exists())

    def test_curl_ignores_proxy(self):
        args_log = self.work / "curl-args.log"
        executable(
            self.work / "curl",
            f'printf "%s\\n" "$*" >> "{args_log}"\n'
            'while [ "$1" != -o ]; do shift; done\n'
            'cp "${3##*/}" "$2"\n',
        )
        self.fake_cosign(init=0, verify=0)
        self.env["HTTPS_PROXY"] = "http://127.0.0.1:9"
        result = self.download()
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = args_log.read_text().splitlines()
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertIn("--noproxy *", line)

    def test_initialize_failure(self):
        log = self.work / "cosign.log"
        self.fake_cosign(init=1, verify=0, log=log)
        result = self.download()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "not verified: cannot load the Sigstore trust root; direct HTTPS access is needed",
            result.stderr,
        )
        self.assertEqual(log.read_text().splitlines(), ["version --json", "initialize"])
        self.assertFalse(self.binary.exists())

    def test_initialize_once_before_verifies(self):
        log = self.work / "cosign.log"
        self.fake_cosign(init=0, verify=1, log=log)
        result = self.download()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not verified: release signature", result.stderr)
        calls = log.read_text().splitlines()
        self.assertEqual(calls[:2], ["version --json", "initialize"])
        self.assertEqual(calls.count("initialize"), 1)
        self.assertTrue(all(call.startswith("verify-blob ") for call in calls[2:]))
        self.assertEqual(len(calls), 4)

    def test_host_cosign_certificate_variables(self):
        log = self.work / "cosign.log"
        self.fake_cosign(init=0, verify=1, log=log, show_env=True)
        self.env["SSL_CERT_FILE"] = "/tmp/ca file.pem"
        self.env["SSL_CERT_DIR"] = "/tmp/cert dir"
        result = self.download()
        self.assertNotEqual(result.returncode, 0)
        lines = [line for line in log.read_text().splitlines() if line.startswith("cert=")]
        self.assertTrue(lines)
        for line in lines:
            self.assertEqual(line, "cert=/tmp/ca file.pem|/tmp/cert dir")

    def test_verifier_timeout(self):
        timeout_log = self.work / "timeout.log"
        executable(
            self.work / "timeout",
            f'printf "%s\\n" "$*" >> "{timeout_log}"\nshift\nexec "$@"\n',
        )
        self.fake_cosign(init=0, verify=1)
        result = self.download()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not verified: release signature", result.stderr)
        self.assertTrue(timeout_log.exists())
        lines = timeout_log.read_text().splitlines()
        self.assertEqual(len(lines), 4)
        for line in lines:
            self.assertTrue(line.startswith("300 "), line)

    def test_manifest_schema_and_repository(self):
        for change in ("schema", "repository"):
            with self.subTest(change=change):
                if self.binary.exists():
                    self.binary.unlink()
                path = self.work / MANIFEST
                if path.is_symlink():
                    path.unlink()
                manifest = json.loads((self.cache / MANIFEST).read_text())
                if change == "schema":
                    manifest["schema"] = "prefixd.release-manifest/v2"
                else:
                    manifest["release"]["repository"] = "other/prefixd"
                path.write_text(json.dumps(manifest))
                self.fake_cosign(init=0, verify=0)
                result = self.download()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("not verified: wrong release", result.stderr)
                self.assertFalse(self.binary.exists())

    def test_empty_extraction(self):
        for kind in ("empty", "symlink"):
            with self.subTest(kind=kind):
                if self.binary.exists():
                    self.binary.unlink()
                archive = self.work / AMD
                if archive.is_symlink() or archive.exists():
                    archive.unlink()
                with tarfile.open(archive, "w:gz") as tar:
                    info = tarfile.TarInfo("prefixdctl")
                    info.mode = 0o755
                    if kind == "symlink":
                        info.type = tarfile.SYMTYPE
                        info.linkname = "/etc/passwd"
                        tar.addfile(info)
                    else:
                        info.size = 0
                        tar.addfile(info, io.BytesIO(b""))
                digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                manifest_path = self.work / MANIFEST
                if manifest_path.is_symlink():
                    manifest_path.unlink()
                manifest = json.loads((self.cache / MANIFEST).read_text())
                manifest["artifacts"][AMD] = "sha256:" + digest
                manifest_path.write_text(json.dumps(manifest))
                self.fake_cosign(init=0, verify=0)
                result = self.download()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("not verified: empty prefixdctl", result.stderr)
                self.assertFalse(self.binary.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
