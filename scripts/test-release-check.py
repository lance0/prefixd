#!/usr/bin/env python3
"""Exercise release admission, the release job order, the image join and the
install contract against disposable Git history, recorded workflow runs and a
fake docker."""

import hashlib
import json
import os
import re
import subprocess
import tarfile
import tempfile
import unittest
import unittest.mock
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("release-check.sh")
FAKE_GH = r"""#!/usr/bin/env python3
import json
import os
import subprocess
import sys
from urllib.parse import parse_qs, urlsplit

assert sys.argv[1] == "api", sys.argv
url = urlsplit(sys.argv[2])
workflow = url.path.split("/")[-2]
query = parse_qs(url.query)
assert query["head_sha"] == [os.environ["TEST_SHA"]], query
assert query["branch"] == ["main"], query
assert query["event"] == ["push"], query
runs = json.loads(os.environ["TEST_RUNS"])[workflow]
if "status" in query:
    runs = [run for run in runs if run["conclusion"] == query["status"][0]]
data = {"total_count": len(runs), "workflow_runs": runs[:int(query["per_page"][0])]}
result = subprocess.run(
    ["jq", "-r", sys.argv[sys.argv.index("--jq") + 1]],
    input=json.dumps(data), text=True, check=False, timeout=5,
)
sys.exit(result.returncode)
"""

# Knows the images in TEST_IMAGES, {"repo@digest" or "repo:tag": index}, and logs
# each `imagetools create` that is not a dry run.
FAKE_DOCKER = r"""#!/usr/bin/env python3
import json
import os
import sys

images = json.loads(os.environ["TEST_IMAGES"])
args = sys.argv[1:]
if args[:3] == ["buildx", "imagetools", "create"]:
    sources = [arg for arg in args if "@" in arg]
    if "--dry-run" in args:
        manifests = [m for source in sources for m in images[source]["manifests"]]
        print(json.dumps({"manifests": manifests}))
    else:
        with open(os.environ["TEST_LOG"], "a") as log:
            log.write(" ".join(args[3:]) + "\n")
elif args[:3] == ["buildx", "imagetools", "inspect"]:
    if "{{json .Image}}" in args:
        print(json.dumps({f"linux/{a}": {"os": "linux", "architecture": a, "config": {"Labels": {
            "org.opencontainers.image.version": "1.2.3", "org.opencontainers.image.revision": "c"*40
        }}} for a in ("amd64", "arm64")}))
    else:
        print(json.dumps(images[args[3]]))
elif args[:2] == ["image", "inspect"]:
    print("c" * 40 if ".revision" in args[-1] else "1.2.3")
elif args[0] == "run":
    name = "prefixdctl" if "prefixdctl" in args else "prefixd"
    print({"--version": name + " 1.2.3", "-u": "999"}.get(args[-1], "container"))
elif args[0] == "port":
    print("127.0.0.1:1")
else:
    assert args[0] in ("pull", "rm"), args
"""
REPO = "ghcr.io/lance0/prefixd"
PUBLISHING = ("tag", "image-tags", "release", "install-contract")


def index(digest, *architectures):
    """An index of the given architectures, each with its attestation manifest."""
    platforms = [
        platform
        for architecture in architectures
        for platform in (("linux", architecture), ("unknown", "unknown"))
    ]
    return {
        "digest": digest,
        "manifests": [{"platform": {"os": o, "architecture": a}} for o, a in platforms],
    }


def run(conclusion="success", status="completed"):
    return {"status": status, "conclusion": conclusion}


class ReleaseCheckTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        # Git hooks export repository paths; fixtures must never inherit them.
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        self.git("init", "--quiet", "--initial-branch=main")
        (self.repo / "Cargo.toml").write_text('[package]\nname = "prefixd"\nversion = "0.28.0"\n')
        self.git("add", "Cargo.toml")
        self.git(
            "-c",
            "user.name=Release fixture",
            "-c",
            "user.email=fixture@example.test",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "-m",
            "release fixture",
        )
        self.sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("clone", "--quiet", "--bare", str(self.repo), str(self.root / "origin"))
        self.git("remote", "add", "origin", str(self.root / "origin"))
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        gh = bin_dir / "gh"
        gh.write_text(FAKE_GH)
        gh.chmod(0o755)
        self.env = {
            **self.env,
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "GITHUB_REPOSITORY": "example/prefixd",
            "TEST_SHA": self.sha,
        }

    def git(self, *args):
        return subprocess.run(
            ["git", *args],
            cwd=self.repo,
            env=self.env,
            text=True,
            capture_output=True,
            check=True,
            timeout=10,
        )

    def check(self, ci=None, interop=None, dry_run=False):
        env = {
            **self.env,
            "TEST_RUNS": json.dumps(
                {
                    "ci.yml": [run()] if ci is None else ci,
                    "interop.yml": [run()] if interop is None else interop,
                }
            ),
            "DRY_RUN": "1" if dry_run else "",
        }
        return subprocess.run(
            ["bash", str(SCRIPT), "v0.28.0", self.sha],
            cwd=self.repo,
            env=env,
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )

    def test_both_exact_commit_workflows_pass(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ci.yml passed", result.stdout)
        self.assertIn("interop.yml passed", result.stdout)

    def test_interop_must_exist_and_finish_successfully(self):
        for runs in (
            [],
            [run(None, "queued")],
            [run(None, "in_progress")],
            [run("failure")],
            [run("cancelled")],
            [run("skipped")],
        ):
            with self.subTest(runs=runs):
                result = self.check(interop=runs)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("interop.yml", result.stderr)

    def test_older_success_cannot_hide_a_newer_failed_or_pending_run(self):
        for workflow in ("ci", "interop"):
            for latest in (run("failure"), run(None, "in_progress")):
                with self.subTest(workflow=workflow, latest=latest):
                    result = self.check(**{workflow: [latest, run()]})
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn(f"{workflow}.yml", result.stderr)

    def test_dry_run_also_requires_interop(self):
        result = self.check(interop=[], dry_run=True)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("interop.yml", result.stderr)

    def test_hook_repository_environment_stays_outside_the_fixture(self):
        config = (self.repo / ".git/config").read_bytes()
        index = (self.repo / ".git/index").read_bytes()
        result = subprocess.run(
            [
                "python3",
                str(Path(__file__).resolve()),
                "ReleaseCheckTests.test_both_exact_commit_workflows_pass",
            ],
            env={
                **self.env,
                "GIT_DIR": str(self.repo / ".git"),
                "GIT_WORK_TREE": str(self.repo),
                "GIT_INDEX_FILE": str(self.repo / ".git/index"),
            },
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.repo / ".git/config").read_bytes(), config)
        self.assertEqual((self.repo / ".git/index").read_bytes(), index)
        self.assertEqual(self.git("rev-parse", "HEAD").stdout.strip(), self.sha)


class ReleaseOrderTests(unittest.TestCase):
    """No job may name the version in public before the manifest is signed."""

    def setUp(self):
        workflow = SCRIPT.parent.parent / ".github/workflows/release.yml"
        _, _, text = workflow.read_text().partition("\njobs:\n")
        parts = re.split(r"(?m)^  ([a-z][a-z-]*):\n", text)
        self.jobs = dict(zip(parts[1::2], parts[2::2], strict=True))

    def ancestors(self, job):
        needs = re.search(r"(?m)^    needs: \[?([a-z, -]+)\]?$", self.jobs[job])
        direct = set(needs[1].split(", ")) if needs else set()
        return direct.union(*(self.ancestors(name) for name in direct))

    def test_publication_waits_for_the_signed_manifest(self):
        before = {"verify", "binaries", "images", "index"}
        self.assertEqual(self.ancestors("manifest"), before)
        self.assertEqual(self.jobs.keys() - before, {"manifest", *PUBLISHING})
        for position, job in enumerate(PUBLISHING):
            self.assertEqual(
                self.ancestors(job), {*before, "manifest", *PUBLISHING[:position]}, job
            )

    def test_write_permissions_stay_with_the_jobs_that_need_them(self):
        for permission, jobs in (
            ("id-token", {"manifest"}),
            ("contents", {"tag", "release"}),
            ("packages", {"images", "index", "image-tags"}),
        ):
            holders = {job for job, body in self.jobs.items() if f"{permission}: write" in body}
            self.assertEqual(holders, jobs, permission)


class FakeDockerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.executable(self.bin / "docker", FAKE_DOCKER)
        self.images = {}

    def executable(self, path, text):
        path.write_text(text)
        path.chmod(0o755)

    def run_script(self, name, *args):
        return subprocess.run(
            ["bash", str(SCRIPT.with_name(name)), *args],
            env={
                **os.environ,
                "PATH": f"{self.bin}:{os.environ['PATH']}",
                "GITHUB_REPOSITORY": "example/prefixd",
                "TEST_IMAGES": json.dumps(self.images),
                "TEST_LOG": str(self.root / "log"),
            },
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
        )

    def refused(self, result, message):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)


class JoinImageTests(FakeDockerTests):
    AMD64, ARM64, JOINED = (f"sha256:{c * 64}" for c in "abc")
    TAGS = (f"{REPO}:1.2.3", f"{REPO}:1.2")

    def setUp(self):
        super().setUp()
        self.images = {
            f"{REPO}@{self.AMD64}": index(self.AMD64, "amd64"),
            f"{REPO}@{self.ARM64}": index(self.ARM64, "arm64"),
            **{tag: index(self.JOINED, "amd64", "arm64") for tag in self.TAGS},
        }

    def join(self, *digests, tags=TAGS):
        return self.run_script("release-join-image.sh", REPO, *digests, *tags)

    def assert_no_tag_moved(self):
        self.assertFalse((self.root / "log").exists())

    def test_both_architectures_move_every_tag_to_one_index(self):
        result = self.join(self.AMD64, self.ARM64)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f"{REPO} {self.JOINED}\n")
        self.assertEqual(
            (self.root / "log").read_text(),
            f"--tag {self.TAGS[0]} --tag {self.TAGS[1]} {REPO}@{self.AMD64} {REPO}@{self.ARM64}\n",
        )

    def test_retag_points_every_tag_at_the_signed_index(self):
        def retag(digest, *tags):
            return self.run_script("release-join-image.sh", "--retag", REPO, digest, *tags)

        self.refused(retag("", *self.TAGS), "bad digest ''")
        self.refused(retag(self.JOINED, "ghcr.io/example/other:1.2.3"), "is not in")
        self.assert_no_tag_moved()
        result = retag(self.JOINED, *self.TAGS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            (self.root / "log").read_text(),
            f"--tag {self.TAGS[0]} --tag {self.TAGS[1]} {REPO}@{self.JOINED}\n",
        )
        # Both tags agree, but not on the signed digest.
        self.refused(retag(self.AMD64, *self.TAGS), f"expected {self.AMD64}")

    def test_preflight_checks_both_images_without_tagging(self):
        owner = REPO.rsplit("/", 1)[0]
        for image in ("prefixd", "prefixd-dashboard"):
            for arch, digest in (("amd64", self.AMD64), ("arm64", self.ARM64)):
                (self.root / f"{image}-{arch}").write_text(digest + "\n")
                self.images[f"{owner}/{image}@{digest}"] = index(digest, arch)

        def check():
            return self.run_script("release-join-image.sh", "--check-pair", owner, str(self.root))

        result = check()
        self.assertEqual(result.returncode, 0, result.stderr)
        (self.root / "prefixd-dashboard-arm64").write_text(self.AMD64)
        self.refused(check(), f"{REPO}-dashboard would hold 'linux/amd64 linux/amd64'")
        self.assert_no_tag_moved()

    def test_index_without_arm64_moves_no_tag(self):
        self.images[f"{REPO}@{self.ARM64}"] = index(self.ARM64)
        self.refused(self.join(self.AMD64, self.ARM64), "would hold 'linux/amd64'")
        self.refused(self.join(self.AMD64, self.AMD64), "would hold 'linux/amd64")
        self.assert_no_tag_moved()

    def test_missing_digest_or_foreign_tag_moves_no_tag(self):
        self.refused(self.join(self.AMD64, ""), "bad digest ''")
        self.refused(
            self.join(self.AMD64, self.ARM64, tags=["ghcr.io/example/other:1.2.3"]), "is not in"
        )
        self.assert_no_tag_moved()

    def test_tags_must_resolve_to_one_index(self):
        self.images[self.TAGS[1]] = index(self.AMD64, "amd64")
        self.refused(self.join(self.AMD64, self.ARM64), f"expected {self.JOINED}")


class InstallContractTests(FakeDockerTests):
    DIGEST = f"sha256:{'d' * 64}"
    COMMIT = "c" * 40

    def setUp(self):
        super().setUp()
        self.executable(self.bin / "uname", '#!/bin/sh\necho "$TEST_MACHINE"\n')
        self.executable(self.bin / "curl", "#!/bin/sh\nprintf 200\n")
        self.executable(self.bin / "cosign", "#!/bin/sh\nexit 0\n")
        self.executable(
            self.bin / "gh",
            "#!/usr/bin/env python3\n"
            "import sys\n"
            'if sys.argv[1:2] == ["api"]:\n'
            f'    print("{self.COMMIT}")\n'
            "else:\n"
            '    print("example/prefixd")\n',
        )
        self.assets = self.root / "assets"
        self.assets.mkdir()
        for architecture, machine in (("amd64", "x86_64"), ("arm64", "aarch64")):
            # Each tarball's programs run only on their own architecture.
            with tarfile.open(self.assets / f"prefixd-linux-{architecture}.tar.gz", "w:gz") as tar:
                for name in ("prefixd", "prefixdctl"):
                    program = self.root / name
                    self.executable(
                        program,
                        f'#!/bin/sh\n[ "$(uname -m)" = {machine} ] && echo "{name} 1.2.3"\n',
                    )
                    tar.add(program, name)
        (self.assets / "prefixd-sbom.cdx.json").write_text('{"bomFormat": "CycloneDX"}')
        repos = (REPO, f"{REPO}-dashboard")
        (self.assets / "image-digests.txt").write_text(
            "".join(f"{repo} {self.DIGEST}\n" for repo in repos)
        )
        artifacts = {
            name: "sha256:" + hashlib.sha256((self.assets / name).read_bytes()).hexdigest()
            for name in (
                "prefixd-linux-amd64.tar.gz",
                "prefixd-linux-arm64.tar.gz",
                "prefixd-sbom.cdx.json",
            )
        }
        manifest = {
            "schema": "prefixd.release-manifest/v1",
            "release": {
                "repository": "lance0/prefixd",
                "version": "1.2.3",
                "tag": "v1.2.3",
                "commit": self.COMMIT,
                "channel": "stable",
            },
            "signing": {
                "kind": "sigstore-keyless",
                "issuer": "https://token.actions.githubusercontent.com",
                "repository": "lance0/prefixd",
                "workflow": ".github/workflows/release.yml",
            },
            "images": {
                "controller": {"repository": REPO, "index_digest": self.DIGEST},
                "dashboard": {
                    "repository": f"{REPO}-dashboard",
                    "index_digest": self.DIGEST,
                },
            },
            "platforms": ["linux/amd64", "linux/arm64"],
            "artifacts": artifacts,
            "speaker": {
                "rustbgpd": {
                    "minimum_version": "0.83.0",
                    "qualified_versions": ["0.83.0"],
                }
            },
            "upgrades": [],
        }
        (self.assets / "prefixd-release-manifest.json").write_text(json.dumps(manifest))
        (self.assets / "prefixd-release-manifest.sigstore.json").write_text("{}\n")
        self.checksum()
        self.images = {
            f"{repo}{reference}": index(self.DIGEST, "amd64", "arm64")
            for repo in repos
            for reference in (":1.2.3", ":1.2", f"@{self.DIGEST}")
        }

    def checksum(self):
        (self.assets / "SHA256SUMS").write_text(
            "".join(
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                for path in sorted(self.assets.glob("prefixd-*"))
            )
        )

    def contract(self, machine):
        with unittest.mock.patch.dict(os.environ, {"TEST_MACHINE": machine}):
            return self.run_script("release-install-contract.sh", "v1.2.3", str(self.assets))

    def test_each_architecture_runs_its_own_tarball(self):
        for machine, architecture in (("x86_64", "amd64"), ("aarch64", "arm64")):
            with self.subTest(machine=machine):
                result = self.contract(machine)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"ok: {architecture} tarball binaries run", result.stdout)

    def test_missing_arm64_tarball_fails_on_both_architectures(self):
        (self.assets / "prefixd-linux-arm64.tar.gz").unlink()
        self.checksum()
        for machine in ("x86_64", "aarch64"):
            with self.subTest(machine=machine):
                self.refused(self.contract(machine), "v1.2.3 has no prefixd-linux-arm64.tar.gz")

    def test_arm64_tarball_must_be_in_the_checksums(self):
        sums = self.assets / "SHA256SUMS"
        lines = sums.read_text().splitlines(keepends=True)
        sums.write_text("".join(line for line in lines if "arm64" not in line))
        self.refused(self.contract("x86_64"), "SHA256SUMS does not record")

    def test_missing_manifest_has_no_unsigned_fallback(self):
        (self.assets / "prefixd-release-manifest.json").unlink()
        self.checksum()
        self.refused(self.contract("x86_64"), "unsigned releases are not accepted")

    def test_index_without_arm64_fails_on_both_architectures(self):
        self.images[f"{REPO}-dashboard@{self.DIGEST}"] = index(self.DIGEST, "amd64")
        for machine in ("x86_64", "aarch64"):
            with self.subTest(machine=machine):
                self.refused(self.contract(machine), "holds linux/amd64")


if __name__ == "__main__":
    unittest.main()
