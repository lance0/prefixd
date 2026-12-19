#!/usr/bin/env python3
"""Exercise the signed release manifest tool and its negative controls."""

import hashlib
import json
import os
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
            "const MINIMUM_DAEMON_VERSION: [u64; 3] = [0, 83, 0];\n"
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

        git("init", "-q")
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
                "minimum": "0.83.0",
                "qualified": ["0.83.0", "0.86.0"],
            },
            "releases": {
                "1.2.0": {
                    "upgrades": [
                        {
                            "from": "1.1.0",
                            "guide": "docs/how-to/upgrading.md#v110--120",
                            "migration": {"kind": "none", "schema_before": 2},
                        },
                        {
                            "from": "1.0.0",
                            "guide": "docs/how-to/upgrading.md#v100--120",
                            "migration": {"kind": "one_way", "schema_before": 1},
                        },
                    ]
                }
            },
        }

    def env(self, **extra):
        return {
            **os.environ,
            "TEST_COSIGN_LOG": str(self.cosign_log),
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
        self.assertEqual(manifest["speaker"]["rustbgpd"]["minimum_version"], "0.83.0")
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
        policy["rustbgpd"]["minimum"] = "0.82.0"
        policy["rustbgpd"]["qualified"] = ["0.82.0", "0.83.0", "0.86.0"]
        self.assert_refused(self.generate(policy=policy), "does not match source minimum")

    def test_rustbgpd_qualified_list_must_be_ordered_and_include_minimum(self):
        policy = self.policy()
        policy["rustbgpd"]["qualified"] = ["0.86.0", "0.83.0"]
        self.assert_refused(self.generate(policy=policy), "ascending order")
        policy["rustbgpd"]["qualified"] = ["0.86.0"]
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
        # Each name would otherwise pass now and fail when 1.2.0 is a source.
        for name in ("003_foo-bar.sql", "3_next.sql", "README.md", ".003_next.sql"):
            path = self.source / "migrations" / name
            path.write_text("-- next\n")
            with self.subTest(name=name):
                self.assert_refused(self.qualify(), f"migrations/{name} is not NNN_name.sql")
            path.unlink()


class CheckPolicyTests(ManifestFixture):
    def check(self, version, policy=None):
        (self.source / "Cargo.toml").write_text(f'[package]\nversion = "{version}"\n')
        return self.check_source("check-policy", "--base", "refs/tags/v1.1.0", policy=policy)

    def test_unchanged_version_needs_no_entry_but_a_valid_policy(self):
        policy = self.policy()
        policy["releases"] = {}
        result = self.check("1.1.0", policy)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1.1.0 is unchanged", result.stdout)
        policy["rustbgpd"] = {"minimum": "0.82.0", "qualified": ["0.82.0"]}
        self.assert_refused(self.check("1.1.0", policy), "does not match source minimum 0.83.0")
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
                "0.82.0",
                "0.83.0",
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
            env=self.env(PATH=f"{self.bin}:{os.environ['PATH']}", **extra_env),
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
