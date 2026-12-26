#!/usr/bin/env python3
"""Exercise the signed release manifest tool and its negative controls."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# Git hooks export repository paths; fixtures must never inherit them.
for name in [name for name in os.environ if name.startswith("GIT_")]:
    del os.environ[name]

SCRIPT = Path(__file__).resolve().with_name("release-manifest.py")
COMMIT = "a" * 40
CONTROLLER = "ghcr.io/lance0/prefixd"
DASHBOARD = "ghcr.io/lance0/prefixd-dashboard"
AMD64_DIGEST = "sha256:" + "1" * 64
ARM64_DIGEST = "sha256:" + "2" * 64
# Where a finished 1.2.0 release leaves the version tags.
SIGNED = {
    f"{CONTROLLER}:1.2.0": AMD64_DIGEST,
    f"{CONTROLLER}:1.2": AMD64_DIGEST,
    f"{DASHBOARD}:1.2.0": ARM64_DIGEST,
    f"{DASHBOARD}:1.2": ARM64_DIGEST,
}
FAKE_COSIGN = r"""#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path
import os
import sys

args = sys.argv[1:]
with open(os.environ["TEST_COSIGN_LOG"], "a") as log:
    log.write(json.dumps(args) + "\n")
if os.environ.get("TEST_COSIGN_FAIL") == "1":
    print("signature does not match", file=sys.stderr)
    sys.exit(1)
bundle = Path(args[args.index("--bundle") + 1])
digest = hashlib.sha256(Path(args[-1]).read_bytes()).hexdigest()
# Model independent certificate claims and signed payload bytes, and refuse in
# cosign 3.1.6's words. Only the hosted dispatch signs/verifies a real keyless
# Sigstore bundle.
claims = {
    "identity": "https://github.com/lance0/prefixd/.github/workflows/release.yml@refs/heads/main",
    "oidc-issuer": "https://token.actions.githubusercontent.com",
    "github-workflow-repository": "lance0/prefixd", "github-workflow-sha": "a"*40,
    "github-workflow-name": "Release", "github-workflow-ref": "refs/heads/main",
    "github-workflow-trigger": os.environ.get("TEST_COSIGN_TRIGGER", "workflow_run")
}
if args[0] == "sign-blob":
    bundle.write_text(json.dumps({"digest": digest, **claims}))
else:
    cert = json.loads(bundle.read_text())
    if cert["digest"] != digest:
        sys.exit("failed to verify signature")
    for key in claims:
        want = args[args.index("--certificate-" + key) + 1]
        if want == os.environ.get("TEST_COSIGN_OUTAGE"):
            sys.exit("cannot fetch the trusted root")
        if cert[key] != want:
            field = "SAN value" if key == "identity" else key.title().replace("-", "") + " to be"
            sys.exit(f'expected {field} "{want}", got "{cert[key]}"')
"""
FAKE_DOCKER = r"""#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
assert args[:3] == ["buildx", "imagetools", "inspect"], args
images = json.loads(os.environ["TEST_IMAGES"])
value = images[args[3]]
if "{{json .Image}}" in args:
    print(json.dumps({f"linux/{arch}": {"os": "linux", "architecture": arch, "config": {"Labels": {
        "org.opencontainers.image.version": "1.2.0", "org.opencontainers.image.revision": os.environ.get("TEST_IMAGE_SHA", "a"*40)
    }}} for arch in ("amd64", "arm64")}))
elif "--raw" in args:
    print(json.dumps({"manifests": value["manifests"]}))
else:
    print(json.dumps({"digest": value["digest"], "manifests": value["manifests"]}))
"""

# A registry and a GitHub Releases service that keep their state in files, so a
# test can interleave release runs. Refs or tags in "broken" fail their lookup.
FAKE_REGISTRY = r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

path = Path(os.environ["TEST_STATE"])
state = json.loads(path.read_text())
images = state["images"]
args = sys.argv[1:]
assert args[:2] == ["buildx", "imagetools"], args
if args[2] == "inspect":
    ref, template = args[3], args[5]
    if ref in state["broken"]:
        sys.exit(f"ERROR: unexpected status from HEAD request to {ref}: 503 Service Unavailable")
    if ref not in images:
        sys.exit(f"ERROR: {ref}: not found")
    image = {"config": {"Labels": {"org.opencontainers.image.version": images[ref]["version"]}}}
    if not images[ref].get("single"):
        image = {"linux/amd64": image, "linux/arm64": image}
    print(json.dumps({"digest": images[ref]["digest"]} if "Manifest" in template else image))
else:
    assert args[2] == "create", args
    source = args[-1]
    for flag, tag in zip(args[3:-1:2], args[4:-1:2], strict=True):
        assert flag == "--tag", args
        state["writes"].append(tag)
        images[tag] = images[source]
    path.write_text(json.dumps(state))
"""
FAKE_GITHUB = r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

path = Path(os.environ["TEST_STATE"])
state = json.loads(path.read_text())
releases = state["releases"]
args = sys.argv[1:]
value = lambda flag: args[args.index(flag) + 1]
if args[0] == "api":
    assert "--paginate" in args and "/releases?" in args[2], args
    if "releases" in state["broken"]:
        sys.exit("gh: Service Unavailable (HTTP 503)")
    for tag, release in releases.items():
        print(json.dumps({
            "tag": tag,
            "draft": release["draft"],
            "prerelease": release.get("prerelease", "-" in tag),
        }))
elif args[:2] == ["release", "download"]:
    assets = releases[args[2]]["assets"]
    if "--output" in args:
        sys.stdout.write(assets[value("--pattern")])
    else:
        for name, text in assets.items():
            (Path(value("--dir")) / name).write_text(text)
else:
    assert args[:2] == ["release", "create"] and args[2] not in releases, args
    assert "--verify-tag" in args, args
    assets = args[args.index("--latest" if "--latest" in args else "--latest=false") + 1 :]
    releases[args[2]] = {
        "draft": False, "assets": {Path(name).name: Path(name).read_text() for name in assets}
    }
    if "--latest" in args:
        state["latest"] = args[2]
    state["writes"].append(args[2])
    path.write_text(json.dumps(state))
"""


def platform(os_name, architecture):
    return {"platform": {"os": os_name, "architecture": architecture}}


class ManifestFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source"
        (self.source / "src/bgp").mkdir(parents=True)
        (self.source / "src/bgp/rustbgpd.rs").write_text(
            "const MINIMUM_DAEMON_VERSION: [u64; 3] = [0, 88, 0];\n"
        )
        (self.source / "migrations").mkdir()
        (self.source / "migrations/001_initial.sql").write_text("-- initial\n")
        (self.source / "migrations/002_next.sql").write_text("-- next\n")

        # Snapshot the migrations as tagged Git trees, without committing or
        # touching the caller's repository.
        def git(*args, data=None):
            return subprocess.run(
                ["git", "-C", str(self.source), *args],
                input=data,
                text=True,
                capture_output=True,
                check=True,
            ).stdout.strip()

        self.git = git
        git("init", "-q")
        self.commit_migrations()
        entries = ""
        for tag, migration in zip(
            ("1.0.0", "1.1.0"), sorted((self.source / "migrations").iterdir()), strict=True
        ):
            oid = git("hash-object", "-w", str(migration))
            entries += f"100644 blob {oid}\t{migration.name}\n"
            tree = git("mktree", data=entries)
            cargo = git("hash-object", "-w", "--stdin", data=f'[package]\nversion = "{tag}"\n')
            tree = git(
                "mktree", data=f"100644 blob {cargo}\tCargo.toml\n040000 tree {tree}\tmigrations\n"
            )
            git("update-ref", f"refs/tags/v{tag}", tree)
        (self.source / "Cargo.toml").write_text('[package]\nversion = "1.2.0"\n')
        (self.source / "CHANGELOG.md").write_text("## [Unreleased]\n\n## [1.2.0]\n\n## [1.1.0]\n")

        guide = self.source / "docs/how-to/upgrading.md"
        guide.parent.mkdir(parents=True)
        guide.write_text(
            "# Upgrading\n\n"
            "### v1.1.0 → 1.2.0\n\n"
            "Install directly.\n\n"
            "### v1.0.0 → 1.2.0\n\n"
            "Stop before migration.\n\n"
            "### v0.9.0 → 1.2.0\n\n"
            "Skip this superseded procedure.\n"
        )

        self.assets = self.root / "assets"
        self.assets.mkdir()
        for name in (
            "prefixd-linux-amd64.tar.gz",
            "prefixd-linux-arm64.tar.gz",
            "prefixd-sbom.cdx.json",
        ):
            (self.assets / name).write_text(f"{name} fixture\n")

        self.digests = self.root / "digests.txt"
        self.digests.write_text(f"{CONTROLLER} {AMD64_DIGEST}\n{DASHBOARD} {ARM64_DIGEST}\n")

        self.policy_path = self.root / "policy.json"
        self.policy_path.write_text(json.dumps(self.policy()))

        self.manifest = self.root / "prefixd-release-manifest.json"
        self.bundle = self.root / "prefixd-release-manifest.sigstore.json"

        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.cosign = self.bin / "cosign"
        self.cosign.write_text(FAKE_COSIGN)
        self.cosign.chmod(0o755)
        self.docker = self.bin / "docker"
        self.docker.write_text(FAKE_DOCKER)
        self.docker.chmod(0o755)
        self.cosign_log = self.root / "cosign.log"

        services = self.root / "services"
        services.mkdir()
        for name, program in (("docker", FAKE_REGISTRY), ("gh", FAKE_GITHUB)):
            (services / name).write_text(program)
            (services / name).chmod(0o755)
        self.path = f"{services}:{self.bin}:{os.environ['PATH']}"
        self.state_path = self.root / "state.json"
        self.state = {"images": {}, "releases": {}, "latest": None, "broken": [], "writes": []}
        self.save()

    def commit_migrations(self):
        self.git("add", "migrations")
        identity = ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test")
        self.git(*identity, "-c", "commit.gpgsign=false", "commit", "-qm", "migrations")

    def save(self):
        self.state_path.write_text(json.dumps(self.state))

    def load(self):
        self.state = json.loads(self.state_path.read_text())
        return self.state

    def policy(self):
        return {
            "schema": "prefixd.release-policy/v1",
            "repository": "lance0/prefixd",
            "images": {
                "controller": CONTROLLER,
                "dashboard": DASHBOARD,
            },
            "platforms": ["linux/amd64", "linux/arm64"],
            "rustbgpd": {
                "minimum": "0.88.0",
                "qualified": ["0.88.0"],
            },
            "releases": {
                "1.2.0": {
                    "upgrades": [
                        {
                            "from": "1.1.0",
                            "guide": "docs/how-to/upgrading.md#v110--120",
                            "compose": "images_only",
                            "points": [],
                            "not_shown": {},
                            "migration": {"kind": "none", "schema_before": 2},
                        },
                        {
                            "from": "1.0.0",
                            "guide": "docs/how-to/upgrading.md#v100--120",
                            "compose": "files",
                            "points": [],
                            "not_shown": {},
                            "migration": {"kind": "one_way", "schema_before": 1},
                        },
                    ]
                }
            },
        }

    def env(self, **extra):
        return {
            **os.environ,
            "PATH": self.path,
            "TEST_COSIGN_LOG": str(self.cosign_log),
            "TEST_STATE": str(self.state_path),
            **extra,
        }

    def run_tool(self, *args, **extra_env):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
            env=self.env(**extra_env),
        )

    def generate(self, policy=None, **overrides):
        policy_path = self.policy_path
        if policy is not None:
            policy_path = self.root / "policy-under-test.json"
            policy_path.write_text(json.dumps(policy))
        args = {
            "version": "1.2.0",
            "tag": "v1.2.0",
            "commit": COMMIT,
            "digests": str(self.digests),
            "policy": str(policy_path),
            "source_root": str(self.source),
            "assets": str(self.assets),
            "out": str(self.manifest),
        }
        args.update(overrides)
        result = self.run_tool(
            "generate",
            "--version",
            args["version"],
            "--tag",
            args["tag"],
            "--commit",
            args["commit"],
            "--digests",
            args["digests"],
            "--policy",
            args["policy"],
            "--source-root",
            args["source_root"],
            "--assets",
            args["assets"],
            "--out",
            args["out"],
        )
        return result

    def check_source(self, command, *args, policy=None):
        """Run qualify or check-policy on the fixture source."""
        if policy is not None:
            self.policy_path.write_text(json.dumps(policy))
        return self.run_tool(
            command,
            *args,
            "--policy",
            str(self.policy_path),
            "--source-root",
            str(self.source),
        )

    def qualify(self, policy=None):
        return self.check_source("qualify", "--version", "1.2.0", policy=policy)

    def generated_manifest(self):
        result = self.generate()
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(self.manifest.read_text())

    def validate(
        self,
        manifest=None,
        expected_version=None,
        expected_tag=None,
        expected_commit=None,
        signing_repository="lance0/prefixd",
    ):
        path = self.manifest
        if manifest is not None:
            path = self.root / "manifest-under-test.json"
            path.write_text(json.dumps(manifest))
        args = [
            "validate",
            "--manifest",
            str(path),
            "--signing-repository",
            signing_repository,
        ]
        if expected_version is not None:
            args += ["--expected-version", expected_version]
        if expected_tag is not None:
            args += ["--expected-tag", expected_tag]
        if expected_commit is not None:
            args += ["--expected-commit", expected_commit]
        return self.run_tool(*args)

    def mutate(self, mutate):
        manifest = self.generated_manifest()
        mutate(manifest)
        return self.validate(manifest)

    def assert_refused(self, result, message):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)

    def make_release(self):
        manifest = self.generated_manifest()
        release = self.root / "release"
        shutil.rmtree(release, ignore_errors=True)
        release.mkdir()
        for path in self.assets.iterdir():
            shutil.copy2(path, release / path.name)
        shutil.copy2(self.manifest, release / self.manifest.name)
        bundle = release / self.bundle.name
        signed = self.run_tool(
            "sign",
            "--manifest",
            str(self.manifest),
            "--bundle",
            str(bundle),
            "--cosign",
            str(self.cosign),
        )
        self.assertEqual(signed.returncode, 0, signed.stderr)
        (release / "image-digests.txt").write_text(
            f"{CONTROLLER} {AMD64_DIGEST}\n{DASHBOARD} {ARM64_DIGEST}\n"
        )
        self.checksum(release)
        return release, manifest, bundle

    @staticmethod
    def checksum(release):
        sums = []
        for path in sorted(release.iterdir()):
            if path.name in {"SHA256SUMS", "image-digests.txt"}:
                continue
            sums.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
        (release / "SHA256SUMS").write_text("".join(sums))

    def verify_release(
        self,
        release=None,
        check_registry=False,
        tag="v1.2.0",
        version="1.2.0",
        commit=COMMIT,
        env=None,
        from_version=None,
    ):
        release = release or self.root / "release"
        args = [
            "verify-release",
            "--manifest",
            str(release / self.manifest.name),
            "--bundle",
            str(release / self.bundle.name),
            "--tag",
            tag,
            "--version",
            version,
            "--commit",
            commit,
            "--assets",
            str(release),
            "--cosign",
            str(self.cosign),
            "--docker",
            str(self.docker),
        ]
        if check_registry:
            args.append("--check-registry")
        if from_version is not None:
            args += ["--from-version", from_version]
        return self.run_tool(*args, **(env or {}))

    def registry(self, **overrides):
        manifests = [
            platform("linux", "amd64"),
            platform("linux", "arm64"),
            platform("unknown", "unknown"),
        ]
        controller = {"digest": AMD64_DIGEST, "manifests": manifests}
        dashboard = {"digest": ARM64_DIGEST, "manifests": manifests}
        images = {
            f"{CONTROLLER}:1.2.0": controller,
            f"{CONTROLLER}@{AMD64_DIGEST}": controller,
            f"{DASHBOARD}:1.2.0": dashboard,
            f"{DASHBOARD}@{ARM64_DIGEST}": dashboard,
        }
        images.update(overrides)
        return images


class GenerateTests(ManifestFixture):
    def test_generates_the_signed_manifest_contract(self):
        manifest = self.generated_manifest()
        self.assertEqual(manifest["schema"], "prefixd.release-manifest/v1")
        self.assertEqual(manifest["release"]["version"], "1.2.0")
        self.assertEqual(manifest["release"]["tag"], "v1.2.0")
        self.assertEqual(manifest["release"]["commit"], COMMIT)
        self.assertEqual(manifest["release"]["channel"], "stable")
        self.assertEqual(manifest["images"]["controller"]["index_digest"], AMD64_DIGEST)
        self.assertEqual(manifest["images"]["dashboard"]["index_digest"], ARM64_DIGEST)
        self.assertEqual(manifest["platforms"], ["linux/amd64", "linux/arm64"])
        self.assertEqual(manifest["speaker"]["rustbgpd"]["minimum_version"], "0.88.0")
        self.assertEqual(len(manifest["artifacts"]), 3)
        self.assertEqual(manifest["upgrades"][0]["migration"]["schema_after"], 2)
        self.assertEqual(manifest["upgrades"][1]["migration"]["kind"], "one_way")
        self.assertTrue(manifest["upgrades"][0]["guide"].endswith("#v110--120"))

    def test_output_is_deterministic(self):
        self.assertEqual(self.generate().returncode, 0)
        first = self.manifest.read_bytes()
        self.assertEqual(self.generate().returncode, 0)
        self.assertEqual(self.manifest.read_bytes(), first)

    def test_requires_an_explicit_policy_entry_for_the_release(self):
        policy = self.policy()
        policy["releases"] = {}
        self.policy_path.write_text(json.dumps(policy))
        self.assert_refused(self.generate(), "has no entry for 1.2.0")

    def test_rejects_a_policy_without_a_migration_kind(self):
        policy = self.policy()
        del policy["releases"]["1.2.0"]["upgrades"][0]["migration"]["kind"]
        self.policy_path.write_text(json.dumps(policy))
        self.assert_refused(self.generate(), "migration is missing kind")

    def test_none_requires_the_current_schema(self):
        policy = self.policy()
        policy["releases"]["1.2.0"]["upgrades"][0]["migration"]["schema_before"] = 1
        self.assert_refused(
            self.generate(policy=policy),
            "says no migration from 1.1.0, but the source schema is 2",
        )

    def test_one_way_requires_a_schema_increase(self):
        policy = self.policy()
        policy["releases"]["1.2.0"]["upgrades"][1]["migration"]["schema_before"] = 2
        self.assert_refused(
            self.generate(policy=policy),
            "declares a one-way migration from 1.0.0 at schema 2",
        )

    def test_guide_must_exist_and_name_the_transition(self):
        policy = self.policy()
        policy["releases"]["1.2.0"]["upgrades"][0]["guide"] = "docs/how-to/upgrading.md#v999--120"
        self.assert_refused(self.generate(policy=policy), "has no heading")

    def test_superseded_guide_is_not_qualified(self):
        policy = self.policy()
        policy["releases"]["1.2.0"]["upgrades"][0]["guide"] = "docs/how-to/upgrading.md#v090--120"
        self.assert_refused(self.generate(policy=policy), "superseded")

    def test_minimum_rustbgpd_must_match_source(self):
        policy = self.policy()
        policy["rustbgpd"]["minimum"] = "0.87.0"
        policy["rustbgpd"]["qualified"] = ["0.87.0", "0.88.0"]
        self.assert_refused(self.generate(policy=policy), "does not match source minimum")

    def test_rustbgpd_qualified_list_must_be_ordered_and_include_minimum(self):
        policy = self.policy()
        policy["rustbgpd"]["qualified"] = ["0.89.0", "0.88.0"]
        self.assert_refused(self.generate(policy=policy), "ascending order")
        policy["rustbgpd"]["qualified"] = ["0.89.0"]
        self.assert_refused(self.generate(policy=policy), "include the minimum")

    def test_digests_must_be_exactly_the_two_policy_images(self):
        self.digests.write_text(f"{CONTROLLER} {AMD64_DIGEST}\n")
        self.assert_refused(self.generate(), "missing")
        self.digests.write_text(
            f"{CONTROLLER} {AMD64_DIGEST}\n{DASHBOARD} {ARM64_DIGEST}\n"
            f"ghcr.io/example/foreign {ARM64_DIGEST}\n"
        )
        self.assert_refused(self.generate(), "unknown ghcr.io/example/foreign")

    def test_missing_release_asset_is_refused(self):
        (self.assets / "prefixd-sbom.cdx.json").unlink()
        self.assert_refused(self.generate(), "prefixd-sbom.cdx.json is missing")

    def test_artifacts_are_hashed(self):
        manifest = self.generated_manifest()
        expected = (
            "sha256:"
            + hashlib.sha256((self.assets / "prefixd-linux-amd64.tar.gz").read_bytes()).hexdigest()
        )
        self.assertEqual(manifest["artifacts"]["prefixd-linux-amd64.tar.gz"], expected)


class QualifyTests(ManifestFixture):
    def test_accepts_the_release_policy(self):
        result = self.qualify()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_wrong_repositories_before_generate(self):
        for mutate, message in (
            (lambda p: p.update(repository="lance0/prefix"), "must identify lance0/prefixd"),
            (
                lambda p: p["images"].update(dashboard=DASHBOARD + "-typo"),
                f"policy.images.dashboard must name {DASHBOARD}",
            ),
            (
                lambda p: p.update(images={"controller": DASHBOARD, "dashboard": CONTROLLER}),
                f"policy.images.controller must name {CONTROLLER}",
            ),
        ):
            policy = self.policy()
            mutate(policy)
            with self.subTest(message=message):
                self.assert_refused(self.qualify(policy), message)

    def test_requires_the_release_entry_and_a_matching_transition(self):
        policy = self.policy()
        policy["releases"] = {}
        self.assert_refused(self.qualify(policy), "has no entry for 1.2.0")
        policy = self.policy()
        policy["releases"]["1.2.0"]["upgrades"][1]["migration"]["kind"] = "none"
        self.assert_refused(self.qualify(policy), "says no migration from 1.0.0")

    def test_previous_release_must_be_a_source_unless_none_is_qualified(self):
        policy = self.policy()
        previous = policy["releases"]["1.2.0"]["upgrades"].pop(0)
        self.assertEqual(previous["from"], "1.1.0")
        self.assert_refused(self.qualify(policy), "leaves out the previous release 1.1.0")
        policy["releases"]["1.2.0"]["upgrades"] = []
        result = self.qualify(policy)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_source_migrations_follow_the_rule_the_next_release_checks(self):
        # Each entry would otherwise pass now and fail when 1.2.0 is a source.
        names = ("003_foo-bar.sql", "3_next.sql", "README.md", ".003_next.sql", "004_gap.sql")
        for name in names:
            path = self.source / "migrations" / name
            path.write_text("-- next\n")
            self.commit_migrations()
            with self.subTest(name=name):
                self.assert_refused(self.qualify(), f"HEAD migrations/{name} is not migrations/00")
            path.unlink()
            self.commit_migrations()
        self.assertEqual(self.qualify().returncode, 0)
        self.git("update-index", "--chmod=+x", "migrations/002_next.sql")
        identity = ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test")
        self.git(*identity, "-c", "commit.gpgsign=false", "commit", "-qm", "mode only")
        self.assert_refused(self.qualify(), "002_next.sql is not migrations/002_name.sql with mode")

    def unpublished_policy(self):
        """1.0.0 shipped, 1.1.0 spent its tag without publishing, 1.2.0 is next."""
        policy = self.policy()
        policy["releases"]["1.2.0"]["upgrades"].pop(0)
        policy["unpublished"] = {"1.1.0": "The arm64 image failed its smoke test."}
        return policy

    def test_unpublished_version_is_skipped_for_the_last_shipped_one(self):
        policy = self.unpublished_policy()
        result = self.qualify(policy)
        self.assertEqual(result.returncode, 0, result.stderr)
        policy["releases"]["1.2.0"]["upgrades"][0]["from"] = "0.9.0"
        self.assert_refused(self.qualify(policy), "leaves out the previous release 1.0.0")
        policy = self.unpublished_policy()
        policy["unpublished"]["1.1.0"] = ""
        self.assert_refused(self.qualify(policy), "unpublished.1.1.0 reason must be a nonempty")
        policy = self.policy()
        policy["unpublished"] = {"1.1.0": "Contradicts the upgrade list."}
        self.assert_refused(self.qualify(policy), "from 1.1.0 is listed as unpublished")

    def test_published_version_cannot_be_listed_as_unpublished(self):
        self.qualify(self.unpublished_policy())
        published = {"digest": AMD64_DIGEST, "version": "1.1.0"}
        for key, name, value, message in (
            ("releases", "v1.1.0", {"draft": False, "assets": {}}, "its GitHub Release is"),
            ("images", f"{CONTROLLER}:1.1.0", published, f"{CONTROLLER}:1.1.0 is published"),
            ("images", f"{DASHBOARD}:1.1.0", published, f"{DASHBOARD}:1.1.0 is published"),
        ):
            with self.subTest(name=name):
                self.state[key][name] = value
                self.save()
                self.assert_refused(self.qualify(), message)
                del self.state[key][name]
        for name in ("releases", f"{DASHBOARD}:1.1.0"):
            with self.subTest(broken=name):
                self.state["broken"] = [name]
                self.save()
                self.assert_refused(self.qualify(), "503" if ":" in name else "HTTP 503")

    def test_unpublished_is_verified_with_an_empty_upgrade_list(self):
        policy = self.unpublished_policy()
        policy["releases"]["1.2.0"]["upgrades"] = []
        published = {"digest": AMD64_DIGEST, "version": "1.1.0"}
        for key, name, value, message in (
            ("releases", "v1.1.0", {"draft": False, "assets": {}}, "its GitHub Release is"),
            ("images", f"{CONTROLLER}:1.1.0", published, f"{CONTROLLER}:1.1.0 is published"),
            ("images", f"{DASHBOARD}:1.1.0", published, f"{DASHBOARD}:1.1.0 is published"),
        ):
            with self.subTest(name=name):
                self.state[key][name] = value
                self.save()
                self.assert_refused(self.qualify(policy), message)
                del self.state[key][name]
                self.save()

    def test_unpublished_lookup_error_fails_with_an_empty_upgrade_list(self):
        policy = self.unpublished_policy()
        policy["releases"]["1.2.0"]["upgrades"] = []
        for name in ("releases", f"{CONTROLLER}:1.1.0", f"{DASHBOARD}:1.1.0"):
            with self.subTest(name=name):
                self.state["broken"] = [name]
                self.save()
                self.assert_refused(self.qualify(policy), "503" if ":" in name else "HTTP 503")
                self.state["broken"] = []
                self.save()


class SpeakerPinTests(unittest.TestCase):
    """Every qualified rustbgpd release is tested, and the newest one ships."""

    def test_pins_agree(self):
        root = SCRIPT.parents[1]
        releases = json.loads((root / "tests/fixtures/rustbgpd/releases.json").read_text())
        policy = json.loads((root / "release/upgrades.json").read_text())
        qualified = policy["rustbgpd"]["qualified"]
        self.assertEqual(list(releases), qualified)
        workflow = (root / ".github/workflows/ci.yml").read_text()
        matrix = re.findall(r"^        version: (\[.*\])$", workflow, re.MULTILINE)
        self.assertEqual([json.loads(versions) for versions in matrix], [qualified])
        shipped = releases[qualified[-1]]["image"]
        for path in (
            "docker-compose.yml",
            ".env.example",
            "lab/interop/frr-rustbgpd.clab.yml",
            "lab/interop/fastnetmon-rustbgpd.clab.yml",
        ):
            pins = re.findall(r"ghcr\.io/lance0/rustbgpd:[\w.@:-]+", (root / path).read_text())
            self.assertEqual(pins, [shipped], path)


class CheckPolicyTests(ManifestFixture):
    def test_upgrade_note_coverage(self):
        fragments = self.source / "changelog.d"
        fragments.mkdir()
        fragment = fragments / "upgrade.md"
        guide = self.source / "docs/how-to/upgrading.md"
        with guide.open("a") as file:
            file.write("\n### First\n\n### Second\n\n### Skipped\n")
        fragment.write_text(
            "### Upgrade notes\n\n- See [alerts](../docs/how-to/alerting.md#first), "
            "not `[example](docs/how-to/upgrading.md#first)`.\n"
        )
        self.assert_refused(self.check("1.1.0"), "Link this Upgrade notes bullet")
        fragment.write_text(
            "### Upgrade notes\n\n- [First change](../docs/how-to/upgrading.md#first); "
            "see also [skipped release](../docs/how-to/upgrading.md#skipped).\n"
            "- [Second change](../docs/how-to/upgrading.md#second).\n"
        )
        self.assert_refused(self.check("1.1.0"), "uncovered upgrade note")
        covered = fragment.read_text()
        fragment.write_text(covered + "- [Third change](../docs/how-to/upgrading.md#second).\n")
        self.assert_refused(self.check("1.1.0"), "Two Upgrade notes link first to #second")
        fragment.write_text(covered)
        policy = self.policy()
        hops = policy["releases"]["1.2.0"]["upgrades"]
        for hop in hops:
            hop["points"] = [
                {
                    "when": "before",
                    "text": "Read the first change.",
                    "guide": "docs/how-to/upgrading.md#first",
                },
                {"when": "after", "text": "Review the upgrade.", "guide": hop["guide"]},
            ]
            hop["not_shown"] = {"second": "Only affects standalone installs."}
        result = self.check("1.1.0", policy)
        self.assertEqual(result.returncode, 0, result.stderr)
        path = hops[0]["guide"]
        hops[0]["guide"] = "docs/how-to/upgrading.md#first"
        self.assert_refused(self.check("1.1.0", policy), "does not name v")
        hops[0]["guide"] = path
        first = hops[0]["points"][0]
        first["note"] = "old-hash"
        self.assert_refused(self.check("1.1.0", policy), "unknown field note")
        del first["note"]
        fragment.unlink()
        log = self.source / "CHANGELOG.md"
        log.write_text(
            "## [Unreleased]\n\n## [1.2.0]\n\n### Upgrade notes\n\n"
            "- [Reworded\n  notice](docs/how-to/upgrading.md#first).\n"
            "- [Another edit](docs/how-to/upgrading.md#second).\n"
            "## [1.1.0]\n\n### Upgrade notes\n\n- [Skipped](docs/how-to/upgrading.md#skipped).\n"
        )
        self.assert_refused(self.qualify(policy), "uncovered upgrade note")
        hops[1]["not_shown"]["skipped"] = "   "
        self.assert_refused(self.qualify(policy), "reason")
        hops[1]["not_shown"]["skipped"] = "No change to bundled deployments."
        result = self.generate(policy=policy)
        self.assertEqual(result.returncode, 0, result.stderr)
        for hop in json.loads(self.manifest.read_text())["upgrades"]:
            self.assertEqual(set(hop), {"from", "guide", "migration"})
        hops[0]["not_shown"]["skipped"] = "Not on this path."
        self.assert_refused(self.qualify(policy), "no upgrade note")
        del hops[0]["not_shown"]["skipped"]
        hops[0]["not_shown"]["first"] = "Duplicate disposition."
        self.assert_refused(self.qualify(policy), "more than once")

    def test_upgrade_notes_cannot_hide_outside_bullets_or_under_a_similar_heading(self):
        log = self.source / "CHANGELOG.md"
        for heading in (
            "### Upgrade Notes",
            "### Upgrade note",
            "#### Upgrade notes",
            "### Upgarde notes",
        ):
            with self.subTest(heading=heading):
                log.write_text(f"## [Unreleased]\n\n{heading}\n\n- Hidden.\n")
                self.assert_refused(self.check("1.1.0"), "exact heading")
        for line in ("Hidden.", "* Hidden.", "+ Hidden.", "1. Hidden.", "  No previous bullet."):
            with self.subTest(line=line):
                log.write_text(
                    f"## [Unreleased]\n\n## [1.2.0]\n\n### Upgrade notes\n\n{line}\n\n## [1.1.0]\n"
                )
                self.assert_refused(self.qualify(), "start a bullet")
        log.write_text("## [Unreleased]\n\n### Upgrade notes\n\n- A note.\nStray paragraph.\n")
        self.assert_refused(self.check("1.1.0"), "start a bullet")

    def test_invalid_plan_policy(self):
        for key, value in (("compose", "maybe"), ("points", {}), ("not_shown", [])):
            policy = self.policy()
            policy["releases"]["1.2.0"]["upgrades"][0][key] = value
            self.assert_refused(self.qualify(policy), key)

    def check(self, version, policy=None):
        (self.source / "Cargo.toml").write_text(f'[package]\nversion = "{version}"\n')
        return self.check_source("check-policy", "--base", "refs/tags/v1.1.0", policy=policy)

    def test_unchanged_version_needs_no_entry_but_a_valid_policy(self):
        policy = self.policy()
        policy["releases"] = {}
        result = self.check("1.1.0", policy)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1.1.0 is unchanged", result.stdout)
        policy["rustbgpd"] = {"minimum": "0.87.0", "qualified": ["0.87.0"]}
        self.assert_refused(self.check("1.1.0", policy), "does not match source minimum 0.88.0")
        policy["schema"] = "prefixd.release-policy/v2"
        self.assert_refused(self.check("1.1.0", policy), "unsupported release policy schema")

    def test_new_version_must_qualify(self):
        result = self.check("1.2.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1.2.0 qualifies upgrades from 1.1.0, 1.0.0", result.stdout)
        self.assert_refused(self.check("1.3.0"), "has no entry for 1.3.0")
        policy = self.policy()
        policy["releases"]["1.2.0"]["upgrades"][0]["guide"] = "docs/how-to/upgrading.md#v110-120"
        self.assert_refused(self.check("1.2.0", policy), "has no heading")

    def test_unreadable_base_is_refused(self):
        result = self.check_source("check-policy", "--base", "refs/heads/missing")
        self.assert_refused(result, "read refs/heads/missing version failed")

    def test_unchanged_version_verifies_unpublished_entries(self):
        policy = self.policy()
        policy["releases"] = {}
        policy["unpublished"] = {"1.1.0": "The arm64 image failed its smoke test."}
        published = {"digest": AMD64_DIGEST, "version": "1.1.0"}
        for key, name, value, message in (
            ("releases", "v1.1.0", {"draft": False, "assets": {}}, "its GitHub Release is"),
            ("images", f"{CONTROLLER}:1.1.0", published, f"{CONTROLLER}:1.1.0 is published"),
            ("images", f"{DASHBOARD}:1.1.0", published, f"{DASHBOARD}:1.1.0 is published"),
        ):
            with self.subTest(name=name):
                self.state[key][name] = value
                self.save()
                self.assert_refused(self.check("1.1.0", policy), message)
                del self.state[key][name]
                self.save()

    def test_unchanged_version_unpublished_lookup_error_fails(self):
        policy = self.policy()
        policy["releases"] = {}
        policy["unpublished"] = {"1.1.0": "The arm64 image failed its smoke test."}
        for name in ("releases", f"{CONTROLLER}:1.1.0"):
            with self.subTest(name=name):
                self.state["broken"] = [name]
                self.save()
                self.assert_refused(
                    self.check("1.1.0", policy), "503" if ":" in name else "HTTP 503"
                )
                self.state["broken"] = []
                self.save()

    def test_unchanged_version_without_unpublished_entries_needs_no_network(self):
        policy = self.policy()
        policy["releases"] = {}
        self.policy_path.write_text(json.dumps(policy))
        (self.source / "Cargo.toml").write_text('[package]\nversion = "1.1.0"\n')
        git_only = self.root / "git-only"
        git_only.mkdir()
        (git_only / "git").symlink_to(shutil.which("git"))
        result = self.run_tool(
            "check-policy",
            "--base",
            "refs/tags/v1.1.0",
            "--policy",
            str(self.policy_path),
            "--source-root",
            str(self.source),
            PATH=str(git_only),
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class ValidateTests(ManifestFixture):
    def test_rejects_unsupported_schema(self):
        def mutate(manifest):
            manifest["schema"] = "prefixd.release-manifest/v2"

        self.assert_refused(self.mutate(mutate), "unsupported manifest schema")

    def test_rejects_unknown_fields(self):
        def mutate(manifest):
            manifest["release"]["unexpected"] = True

        self.assert_refused(self.mutate(mutate), "unknown field unexpected")

    def test_rejects_version_tag_and_commit_drift(self):
        for field, value, message in (
            ("version", "1.2.1", "does not match version"),
            ("tag", "v1.3.0", "does not match version"),
            ("commit", "b" * 40, "is not"),
            ("channel", "stable.1", "channel must be"),
        ):
            with self.subTest(field=field):
                manifest = self.generated_manifest()
                manifest["release"][field] = value
                expected = {"expected_commit": COMMIT} if field == "commit" else {}
                self.assert_refused(self.validate(manifest, **expected), message)

    def test_rejects_wrong_signer_or_workflow(self):
        def signing(manifest):
            manifest["signing"]["issuer"] = "https://accounts.example.test"

        self.assert_refused(self.mutate(signing), "issuer must be")

        def workflow(manifest):
            manifest["signing"]["workflow"] = ".github/workflows/other.yml"

        self.assert_refused(self.mutate(workflow), "workflow must be")

        def repository(manifest):
            manifest["signing"]["repository"] = "someone/else"

        self.assert_refused(self.mutate(repository), "must equal")

    def test_rejects_unsupported_or_missing_platforms(self):
        for platforms, message in (
            (["linux/amd64"], "must be exactly"),
            (["linux/amd64", "linux/arm64", "linux/riscv64"], "must be exactly"),
            (["linux/amd64", "linux/amd64"], "duplicate"),
            (["linux/amd64", "windows/amd64"], "not linux"),
        ):
            with self.subTest(platforms=platforms):

                def mutate(manifest, platforms=platforms):
                    manifest["platforms"] = platforms

                self.assert_refused(self.mutate(mutate), message)

    def test_rejects_changed_or_missing_image_metadata(self):
        def digest(manifest):
            manifest["images"]["controller"]["index_digest"] = ARM64_DIGEST

        self.assertEqual(self.mutate(digest).returncode, 0)  # structurally valid

        def missing(manifest):
            del manifest["images"]["dashboard"]

        self.assert_refused(self.mutate(missing), "missing dashboard")

        def duplicated(manifest):
            manifest["images"]["dashboard"]["repository"] = CONTROLLER

        self.assert_refused(self.mutate(duplicated), f"dashboard must name {DASHBOARD}")

    def test_rejects_missing_or_invalid_migration_information(self):
        def missing(manifest):
            del manifest["upgrades"][0]["migration"]["schema_after"]

        self.assert_refused(self.mutate(missing), "migration is missing schema_after")

        def none_changes(manifest):
            manifest["upgrades"][0]["migration"]["schema_after"] = 3

        self.assert_refused(self.mutate(none_changes), "says none but changes schema")

        def one_way_unchanged(manifest):
            manifest["upgrades"][1]["migration"]["schema_before"] = 2

        self.assert_refused(self.mutate(one_way_unchanged), "says one_way")

    def test_rejects_duplicate_or_forward_upgrade_paths(self):
        def duplicate(manifest):
            manifest["upgrades"].append(dict(manifest["upgrades"][0]))

        self.assert_refused(self.mutate(duplicate), "unique version")

        def forward(manifest):
            manifest["upgrades"][0]["from"] = "1.3.0"
            manifest["upgrades"][0]["guide"] = (
                "https://github.com/lance0/prefixd/blob/v1.2.0/docs/how-to/upgrading.md#x"
            )

        self.assert_refused(self.mutate(forward), "below the target")

    def test_rejects_unpinned_guides(self):
        def mutate(manifest):
            manifest["upgrades"][0]["guide"] = (
                "https://github.com/lance0/prefixd/blob/main/docs/how-to/upgrading.md#x"
            )

        self.assert_refused(self.mutate(mutate), "pinned to v1.2.0")

    def test_rejects_missing_artifact_digest(self):
        def mutate(manifest):
            del manifest["artifacts"]["prefixd-sbom.cdx.json"]

        self.assert_refused(self.mutate(mutate), "artifacts is missing")

    def test_rejects_rustbgpd_versions_below_the_minimum(self):
        def mutate(manifest):
            manifest["speaker"]["rustbgpd"]["qualified_versions"] = [
                "0.87.0",
                "0.88.0",
            ]

        self.assert_refused(self.mutate(mutate), "below the minimum")

    def test_expected_bindings_are_enforced(self):
        self.assertEqual(self.generate().returncode, 0)
        self.assert_refused(self.validate(expected_version="1.2.1"), "is not 1.2.1")
        self.assert_refused(self.validate(signing_repository="someone/else"), "is not someone/else")


class SignatureTests(ManifestFixture):
    def test_sign_writes_a_bundle_and_verification_pins_the_workflow(self):
        self.assertEqual(self.generate().returncode, 0)
        signed = self.run_tool(
            "sign",
            "--manifest",
            str(self.manifest),
            "--bundle",
            str(self.bundle),
            "--cosign",
            str(self.cosign),
        )
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertTrue(self.bundle.is_file())
        verified = self.run_tool(
            "verify-signature",
            "--manifest",
            str(self.manifest),
            "--bundle",
            str(self.bundle),
            "--tag",
            "v1.2.0",
            "--commit",
            COMMIT,
            "--cosign",
            str(self.cosign),
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)
        args = json.loads(self.cosign_log.read_text().splitlines()[-1])
        self.assertEqual(args[0], "verify-blob")
        self.assertEqual(args[args.index("--certificate-github-workflow-sha") + 1], COMMIT)
        self.assertEqual(
            args[args.index("--certificate-github-workflow-repository") + 1],
            "lance0/prefixd",
        )
        self.assertEqual(args[args.index("--certificate-github-workflow-name") + 1], "Release")
        self.assertEqual(
            args[args.index("--certificate-identity") + 1],
            "https://github.com/lance0/prefixd/.github/workflows/release.yml@refs/heads/main",
        )
        self.assertEqual(
            args[args.index("--certificate-oidc-issuer") + 1],
            "https://token.actions.githubusercontent.com",
        )

    def test_refuses_other_publishers_events_or_changed_manifest_bytes(self):
        release, _, bundle = self.make_release()
        original = json.loads(bundle.read_text())
        pushed = {
            **original,
            "identity": original["identity"].replace("heads/main", "tags/v1.2.0"),
            "github-workflow-ref": "refs/tags/v1.2.0",
            "github-workflow-trigger": "push",
        }
        # Both release events verify; one changed claim refuses either.
        for signed in (original, pushed):
            bundle.write_text(json.dumps(signed))
            self.checksum(release)
            result = self.verify_release(release)
            self.assertEqual(result.returncode, 0, result.stderr)
            for field, bad in (
                ("identity", signed["identity"].replace("release.yml", "ci.yml")),
                ("identity", signed["identity"].replace("lance0", "other")),
                ("identity", signed["identity"].partition("@")[0] + "@refs/tags/v1.1.0"),
                ("github-workflow-sha", "f" * 40),
                ("github-workflow-ref", "refs/tags/v1.1.0"),
                ("github-workflow-ref", "refs/heads/other"),
                ("github-workflow-trigger", "workflow_dispatch"),
                ("oidc-issuer", "https://other.invalid"),
            ):
                with self.subTest(event=signed["github-workflow-trigger"], field=field, bad=bad):
                    bundle.write_text(json.dumps({**signed, field: bad}))
                    self.checksum(release)
                    self.assert_refused(self.verify_release(release), f'got "{bad}"')
        bundle.write_text(json.dumps(original))
        with (release / self.manifest.name).open("a") as manifest:
            manifest.write("\n")
        self.checksum(release)
        self.assert_refused(self.verify_release(release), "failed to verify signature")

    def test_signature_of_an_older_release_is_refused(self):
        # The tag's commit and signature can both be genuine for the wrong release.
        _, _, bundle = self.make_release()
        args = ["verify-signature", "--manifest", str(self.manifest), "--bundle", str(bundle)]
        args += ["--commit", COMMIT, "--cosign", str(self.cosign)]
        self.assertEqual(self.run_tool(*args, "--tag", "v1.2.0").returncode, 0)
        self.assert_refused(self.run_tool(*args, "--tag", "v1.3.0"), "tag v1.2.0 is not v1.3.0")
        self.assert_refused(self.run_tool(*args), "arguments are required: --tag")

    def test_failed_signature_is_refused(self):
        self.assertEqual(self.generate().returncode, 0)
        self.bundle.write_text("{}\n")
        result = self.run_tool(
            "verify-signature",
            "--manifest",
            str(self.manifest),
            "--bundle",
            str(self.bundle),
            "--tag",
            "v1.2.0",
            "--commit",
            COMMIT,
            "--cosign",
            str(self.cosign),
            TEST_COSIGN_FAIL="1",
        )
        self.assert_refused(result, "signature")

    def test_missing_bundle_has_no_unsigned_fallback(self):
        self.assertEqual(self.generate().returncode, 0)
        result = self.run_tool(
            "verify-signature",
            "--manifest",
            str(self.manifest),
            "--bundle",
            str(self.bundle),
            "--tag",
            "v1.2.0",
            "--commit",
            COMMIT,
            "--cosign",
            str(self.cosign),
        )
        self.assert_refused(result, "unsigned releases are not accepted")


class DryRunTests(ManifestFixture):
    def dry_run(self, **extra_env):
        return subprocess.run(
            ["bash", str(SCRIPT.with_name("release-manifest-dry-run.sh")), COMMIT],
            cwd=SCRIPT.parent.parent,
            text=True,
            capture_output=True,
            check=False,
            timeout=60,
            env=self.env(**extra_env),
        )

    def test_requires_each_specific_refusal(self):
        result = self.dry_run(TEST_COSIGN_TRIGGER="workflow_dispatch")
        self.assertEqual(result.returncode, 0, result.stderr)
        identity = "https://github.com/lance0/prefixd/.github/workflows/ci.yml@refs/heads/main"
        for outage in ("workflow_run", identity):
            with self.subTest(outage=outage):
                self.assert_refused(
                    self.dry_run(
                        TEST_COSIGN_TRIGGER="workflow_dispatch", TEST_COSIGN_OUTAGE=outage
                    ),
                    "failed without the refusal",
                )


class PublishTests(ManifestFixture):
    """Interleave release runs against a registry and GitHub that keep their state."""

    OTHER = ("sha256:" + "3" * 64, "sha256:" + "4" * 64)

    def setUp(self):
        super().setUp()
        self.assertEqual(self.generate().returncode, 0)
        self.notes = self.root / "notes.md"
        self.notes.write_text("Notes\n")
        for repository, digest in ((CONTROLLER, AMD64_DIGEST), (DASHBOARD, ARM64_DIGEST)):
            self.image(f"{repository}@{digest}", digest, "1.2.0")

    def image(self, reference, digest, version, **fields):
        self.state["images"][reference] = {"digest": digest, "version": version, **fields}
        self.save()

    def images(self, *args):
        return self.run_tool("publish-images", "--manifest", str(self.manifest), *args)

    def release(self):
        assets = self.root / "upload"
        shutil.rmtree(assets, ignore_errors=True)
        shutil.copytree(self.assets, assets)
        shutil.copy2(self.manifest, assets)
        return self.run_tool(
            "publish-release",
            "--manifest",
            str(self.manifest),
            "--assets",
            str(assets),
            "--notes",
            str(self.notes),
        )

    def accepted(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)

    def refused_without_writing(self, result, message):
        before = self.state
        self.assert_refused(result, message)
        self.assertEqual(self.load(), before)

    def tags(self):
        return {
            name: image["digest"]
            for name, image in self.load()["images"].items()
            if "@" not in name
        }

    def test_publishes_once_and_a_rerun_accepts_its_own_work(self):
        self.accepted(self.images("--check"))
        self.assertEqual(self.load()["writes"], [])
        for _ in range(2):
            self.accepted(self.images())
            self.assertEqual(self.tags(), SIGNED)
            self.accepted(self.release())
            self.assertEqual(self.load()["latest"], "v1.2.0")
        self.assertEqual(self.load()["writes"].count("v1.2.0"), 1)

    def test_resumed_run_cannot_replace_another_runs_release(self):
        # Run A signs these digests and fails. Run B rebuilds the same commit,
        # signs other digests and publishes. Then A's failed jobs resume.
        run_a = self.manifest.read_text()
        for repository, digest in zip((CONTROLLER, DASHBOARD), self.OTHER, strict=True):
            self.image(f"{repository}@{digest}", digest, "1.2.0")
        self.digests.write_text(f"{CONTROLLER} {self.OTHER[0]}\n{DASHBOARD} {self.OTHER[1]}\n")
        self.accepted(self.generate())
        self.accepted(self.images())
        published = self.load()["images"]
        self.manifest.write_text(run_a)
        self.refused_without_writing(self.images(), f"{CONTROLLER}:1.2.0 is {self.OTHER[0]}")
        self.refused_without_writing(self.images("--check"), "no image tag moved")
        # B stopped after only its second repository.
        for name in (f"{CONTROLLER}:1.2.0", f"{CONTROLLER}:1.2"):
            del self.state["images"][name]
        self.save()
        self.refused_without_writing(self.images(), f"{DASHBOARD}:1.2.0 is {self.OTHER[1]}")
        # B's release alone also stops A, before any image lookup could pass.
        self.state["images"] = {k: v for k, v in published.items() if "@" in k}
        self.state["releases"]["v1.2.0"] = {
            "draft": False,
            "assets": {self.manifest.name: run_a.replace("1" * 64, "3" * 64)},
        }
        self.save()
        self.refused_without_writing(self.images(), "already published with another manifest")
        self.refused_without_writing(self.release(), "already published with other assets")

    def test_one_repository_already_moved_finishes(self):
        self.image(f"{CONTROLLER}:1.2.0", AMD64_DIGEST, "1.2.0")
        self.accepted(self.images())
        self.assertEqual(self.tags(), SIGNED)

    def test_failed_lookup_is_not_absence(self):
        for name in ("releases", *SIGNED):
            with self.subTest(name=name):
                self.state["broken"] = [name]
                self.save()
                self.refused_without_writing(self.images(), "503")
        self.state["broken"] = ["releases"]
        self.save()
        self.refused_without_writing(self.release(), "HTTP 503")

    def test_older_release_never_moves_a_pointer_backward(self):
        # 1.2.1 published while 1.2.0 was stuck.
        for repository, digest in zip((CONTROLLER, DASHBOARD), self.OTHER, strict=True):
            self.image(f"{repository}:1.2.1", digest, "1.2.1")
            self.image(f"{repository}:1.2", digest, "1.2.1")
        self.state["releases"]["v1.2.1"] = {"draft": False, "assets": {}}
        self.state["latest"] = "v1.2.1"
        self.save()
        self.accepted(self.images())
        self.assertEqual(self.load()["writes"], [f"{CONTROLLER}:1.2.0", f"{DASHBOARD}:1.2.0"])
        self.accepted(self.release())
        self.assertEqual(self.load()["latest"], "v1.2.1")
        self.assertIn("v1.2.0", self.state["releases"])

    def test_newer_release_moves_both_pointers(self):
        # The images of releases through 0.29.1 hold a single platform.
        for repository, digest in zip((CONTROLLER, DASHBOARD), self.OTHER, strict=True):
            self.image(f"{repository}:1.2", digest, "1.2.0-rc.9", single=True)
        self.state["releases"] = {
            "v1.1.9": {"draft": False, "assets": {}},
            "v1.3.0-rc.1": {"draft": False, "assets": {}},
            "v1.4.0": {"draft": True, "assets": {}},
        }
        self.state["latest"] = "v1.1.9"
        self.save()
        self.accepted(self.images())
        self.assertEqual(self.tags(), SIGNED)
        self.accepted(self.release())
        self.assertEqual(self.load()["latest"], "v1.2.0")

    def test_non_v_tag_does_not_block_latest(self):
        self.state["releases"]["x9.9.9"] = {"draft": False, "assets": {}}
        self.save()
        self.accepted(self.release())
        self.assertEqual(self.load()["latest"], "v1.2.0")

    def test_prerelease_tag_with_flag_unset_does_not_block_latest(self):
        self.state["releases"]["v9.9.9-rc.1"] = {
            "draft": False,
            "assets": {},
            "prerelease": False,
        }
        self.save()
        self.accepted(self.release())
        self.assertEqual(self.load()["latest"], "v1.2.0")

    def test_unknown_minor_tag_is_refused(self):
        self.image(f"{DASHBOARD}:1.2", self.OTHER[1], "main")
        self.refused_without_writing(self.images(), f"{DASHBOARD}:1.2 version 'main'")

    def test_draft_release_must_be_deleted_first(self):
        self.state["releases"]["v1.2.0"] = {"draft": True, "assets": {}}
        self.save()
        self.refused_without_writing(self.release(), "delete the draft")


class ReleaseTests(ManifestFixture):
    def test_verifies_downloaded_release_and_registry(self):
        release, _, _ = self.make_release()
        result = self.verify_release(
            release,
            check_registry=True,
            env={"TEST_IMAGES": json.dumps(self.registry())},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("release manifest verified", result.stdout)

    def test_rejects_missing_manifest_or_bundle(self):
        release, _, _ = self.make_release()
        (release / self.manifest.name).unlink()
        self.assert_refused(self.verify_release(release), "manifest")
        release, _, _ = self.make_release()
        (release / self.bundle.name).unlink()
        self.assert_refused(self.verify_release(release), "signature bundle")

    def test_rejects_tampered_tarball(self):
        release, _, _ = self.make_release()
        with (release / "prefixd-linux-amd64.tar.gz").open("a") as handle:
            handle.write("tampered")
        self.assert_refused(self.verify_release(release), "signed manifest records")

    def test_rejects_checksums_without_the_manifest(self):
        release, _, _ = self.make_release()
        sums = release / "SHA256SUMS"
        sums.write_text(
            "".join(
                line
                for line in sums.read_text().splitlines(keepends=True)
                if "release-manifest" not in line
            )
        )
        self.assert_refused(self.verify_release(release), "SHA256SUMS")

    def test_rejects_changed_image_digest_file(self):
        release, _, _ = self.make_release()
        (release / "image-digests.txt").write_text(
            f"{CONTROLLER} {ARM64_DIGEST}\n{DASHBOARD} {ARM64_DIGEST}\n"
        )
        self.assert_refused(self.verify_release(release), "does not match")

    def test_rejects_wrong_tag_or_commit_as_replay(self):
        release, _, _ = self.make_release()
        self.assert_refused(self.verify_release(release, tag="v1.3.0"), "is not v1.3.0")
        self.assert_refused(self.verify_release(release, commit="b" * 40), "is not")

    def test_only_direct_forward_upgrade_is_qualified(self):
        release, _, _ = self.make_release()
        self.assertEqual(self.verify_release(release, from_version="1.0.0").returncode, 0)
        for source in ("0.9.9", "1.2.0", "1.3.0"):
            self.assert_refused(
                self.verify_release(release, from_version=source), "no qualified direct upgrade"
            )

    def test_rewriting_previous_migration_cannot_be_signed(self):
        (self.source / "migrations/001_initial.sql").write_text("-- rewritten\n")
        self.commit_migrations()
        self.assert_refused(self.generate(), "migration changed since")

    def test_staged_registry_check_needs_no_version_tag(self):
        self.assertEqual(self.generate().returncode, 0)
        staged = {name: image for name, image in self.registry().items() if "@" in name}

        def check(images):
            return self.run_tool(
                "check-registry",
                "--manifest",
                str(self.manifest),
                "--docker",
                str(self.docker),
                TEST_IMAGES=json.dumps(images),
            )

        result = check(staged)
        self.assertEqual(result.returncode, 0, result.stderr)
        staged[f"{DASHBOARD}@{ARM64_DIGEST}"]["manifests"].pop(1)
        self.assert_refused(check(staged), "holds linux/amd64")
        # A downloaded release must still resolve by its version tag.
        release, _, _ = self.make_release()
        self.assert_refused(
            self.verify_release(
                release, check_registry=True, env={"TEST_IMAGES": json.dumps(staged)}
            ),
            f"inspect {CONTROLLER}:1.2.0 failed",
        )

    def test_check_registry_rejects_moved_tag_and_bad_platforms(self):
        release, _, _ = self.make_release()
        self.assert_refused(
            self.verify_release(
                release,
                check_registry=True,
                env={
                    "TEST_IMAGES": json.dumps(self.registry()),
                    "TEST_IMAGE_SHA": "b" * 40,
                },
            ),
            "revision label does not match",
        )
        bad_digest = self.registry()
        bad_digest[f"{CONTROLLER}:1.2.0"] = {
            "digest": ARM64_DIGEST,
            "manifests": [platform("linux", "amd64"), platform("linux", "arm64")],
        }
        self.assert_refused(
            self.verify_release(
                release,
                check_registry=True,
                env={"TEST_IMAGES": json.dumps(bad_digest)},
            ),
            "resolves to",
        )
        bad_platform = self.registry()
        bad_platform[f"{DASHBOARD}@{ARM64_DIGEST}"] = {
            "digest": ARM64_DIGEST,
            "manifests": [platform("linux", "amd64")],
        }
        self.assert_refused(
            self.verify_release(
                release,
                check_registry=True,
                env={"TEST_IMAGES": json.dumps(bad_platform)},
            ),
            "holds linux/amd64",
        )


if __name__ == "__main__":
    unittest.main()
