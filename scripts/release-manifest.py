#!/usr/bin/env python3
"""Generate, sign and verify the prefixd release manifest.

The manifest is the signed identity of a stable release. It binds the version,
tag and source commit to both image index digests, the supported platforms, the
release binaries and SBOM, the rustbgpd minimum, and every qualified upgrade
path with its operator guide and migration information. An omitted path is not
safe: consumers must refuse a source version the manifest does not list.

Usage:
  scripts/release-manifest.py check-policy --base REF
  scripts/release-manifest.py qualify --version X.Y.Z
  scripts/release-manifest.py generate --version X.Y.Z --tag vX.Y.Z \\
      --commit SHA --digests FILE --policy release/upgrades.json \\
      --source-root . --assets DIR --out prefixd-release-manifest.json
  scripts/release-manifest.py validate --manifest FILE \\
      [--expected-version X.Y.Z] [--expected-tag vX.Y.Z] [--expected-commit SHA]
  scripts/release-manifest.py sign --manifest FILE --bundle FILE
  scripts/release-manifest.py verify-signature --manifest FILE --bundle FILE \\
      --tag vX.Y.Z --commit SHA
  scripts/release-manifest.py check-registry --manifest FILE \\
      [--tag vX.Y.Z] [--docker docker]
  scripts/release-manifest.py verify-release --manifest FILE --bundle FILE \\
      --tag vX.Y.Z --version X.Y.Z --commit SHA --assets DIR [--check-registry]

Signing is Sigstore keyless. Verification pins the Fulcio OIDC issuer, the
GitHub repository, the reviewed release workflow and the workflow commit (the
release source commit); a signature from any other workflow or repository is
refused. The install contract never falls back to an unsigned release.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

SCHEMA = "prefixd.release-manifest/v1"
POLICY_SCHEMA = "prefixd.release-policy/v1"
DEFAULT_REPOSITORY = "lance0/prefixd"
DEFAULT_WORKFLOW = ".github/workflows/release.yml"
DEFAULT_WORKFLOW_NAME = "Release"
DEFAULT_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
DEFAULT_PLATFORMS = ("linux/amd64", "linux/arm64")
IMAGE_REPOSITORIES = {
    "controller": f"ghcr.io/{DEFAULT_REPOSITORY}",
    "dashboard": f"ghcr.io/{DEFAULT_REPOSITORY}-dashboard",
}
REQUIRED_ARTIFACTS = (
    "prefixd-linux-amd64.tar.gz",
    "prefixd-linux-arm64.tar.gz",
    "prefixd-sbom.cdx.json",
)

VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_REPOSITORY_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
PLATFORM_RE = re.compile(r"^linux/[a-z0-9]+$")
GUIDE_RE = re.compile(r"^(docs/[A-Za-z0-9._/-]+)#([A-Za-z0-9_-]+)$")
MIGRATION_RE = re.compile(r"^(\d{3})_\w+\.sql$", re.ASCII)
HEADING_RE = re.compile(r"^#{3,6}\s+(.+?)\s*$")
RUSTBGPD_MINIMUM_RE = re.compile(
    r"const\s+MINIMUM_DAEMON_VERSION:\s*\[u64;\s*3\]\s*=\s*"
    r"\[\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\];"
)


class ManifestError(Exception):
    """A release manifest, policy, artifact or signature failed a check."""


def fail(message: str):
    raise ManifestError(message)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def load_json(path: Path, what: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    except OSError as error:
        fail(f"cannot read {what} {path}: {error.strerror or error}")
    except json.JSONDecodeError as error:
        fail(f"{what} {path} is not JSON: {error.msg} at line {error.lineno}")
    if not isinstance(value, dict):
        fail(f"{what} {path} must be a JSON object")
    return value


def write_json(path: Path, value: dict):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def require_object(value: object, where: str) -> dict:
    if not isinstance(value, dict):
        fail(f"{where} must be an object")
    return value


def require_keys(value: dict, required: set[str], where: str, optional: set[str] = frozenset()):
    missing = required - value.keys()
    unknown = value.keys() - required - optional
    if missing:
        fail(f"{where} is missing {', '.join(sorted(missing))}")
    if unknown:
        fail(f"{where} has unknown field {', '.join(sorted(unknown))}")


def require_string(value: object, where: str) -> str:
    if not isinstance(value, str) or not value:
        fail(f"{where} must be a nonempty string")
    return value


def require_int(value: object, where: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        fail(f"{where} must be a positive integer")
    return value


def parse_version(value: object, where: str) -> str:
    text = require_string(value, where)
    if not VERSION_RE.fullmatch(text):
        fail(f"{where} '{text}' is not X.Y.Z")
    return text


def version_key(value: str) -> tuple:
    match = VERSION_RE.fullmatch(value)
    if match is None:
        fail(f"'{value}' is not X.Y.Z")
    core = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    prerelease = match.group(4)
    if prerelease is None:
        return (core, (1, ()))
    parts = []
    for part in prerelease.split("."):
        parts.append((0, int(part)) if part.isdigit() else (1, part))
    return (core, (0, tuple(parts)))


def require_commit(value: object, where: str) -> str:
    text = require_string(value, where)
    if not COMMIT_RE.fullmatch(text):
        fail(f"{where} must be a 40-character lowercase Git commit")
    return text


def require_digest(value: object, where: str) -> str:
    text = require_string(value, where)
    if not DIGEST_RE.fullmatch(text):
        fail(f"{where} must be sha256:<64 lowercase hex>")
    return text


def require_repository(value: object, where: str) -> str:
    text = require_string(value, where)
    if not REPOSITORY_RE.fullmatch(text):
        fail(f"{where} must be OWNER/REPOSITORY")
    return text


def require_image_repository(value: object, where: str) -> str:
    text = require_string(value, where)
    if not IMAGE_REPOSITORY_RE.fullmatch(text) or "@" in text or ":" in text:
        fail(f"{where} must be an image repository without a tag or digest")
    return text


def require_images(repositories: dict, where: str):
    """Both the policy and the manifest must give each role its published repository."""
    for role, expected in IMAGE_REPOSITORIES.items():
        if repositories[role] != expected:
            fail(f"{where}.{role} must name {expected}, not {repositories[role]!r}")


def require_platforms(value: object, where: str) -> list[str]:
    if not isinstance(value, list) or not value:
        fail(f"{where} must be a nonempty list")
    platforms = []
    for index, item in enumerate(value):
        text = require_string(item, f"{where}[{index}]")
        if not PLATFORM_RE.fullmatch(text):
            fail(f"{where}[{index}] '{text}' is not linux/<architecture>")
        platforms.append(text)
    if len(set(platforms)) != len(platforms):
        fail(f"{where} has duplicate platforms")
    expected = sorted(DEFAULT_PLATFORMS)
    if sorted(platforms) != expected:
        fail(f"{where} must be exactly {', '.join(DEFAULT_PLATFORMS)}")
    return platforms


def parse_guide(value: object, where: str) -> tuple[str, str]:
    text = require_string(value, where)
    match = GUIDE_RE.fullmatch(text)
    if match is None:
        fail(f"{where} must be docs/<path>#<heading-anchor>")
    path, anchor = match.groups()
    if ".." in path.split("/"):
        fail(f"{where} escapes the documentation directory")
    return path, anchor


def github_slug(heading: str) -> str:
    """Approximate GitHub's Markdown heading anchor."""
    slug = heading.strip().lower()
    slug = re.sub(r"[^a-z0-9 _-]", "", slug)
    return slug.replace(" ", "-")


def guide_heading(source_root: Path, path: str, anchor: str, where: str) -> tuple[str, str]:
    file = source_root / path
    try:
        lines = file.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        fail(f"{where} points at unreadable {path}: {error.strerror or error}")
    for index, line in enumerate(lines):
        match = HEADING_RE.match(line)
        if match is None or github_slug(match.group(1)) != anchor:
            continue
        heading = match.group(1)
        for following in lines[index + 1 :]:
            if not following.strip():
                continue
            if following.strip().startswith("Skip "):
                fail(f"{where} points at a superseded guide section '{heading}'")
            break
        return heading, path
    fail(f"{where} anchor '{anchor}' has no heading in {path}")


def check_guide_target(heading: str, source: str, target: str, where: str):
    if heading != f"v{source} → {target}":
        fail(f"{where} heading '{heading}' does not name v{source} -> {target}")


def migration_number(name: str) -> int:
    match = MIGRATION_RE.fullmatch(name)
    if match is None:
        fail(f"migrations/{name} is not NNN_name.sql")
    return int(match[1])


def latest_migration(source_root: Path) -> int:
    versions = [migration_number(path.name) for path in (source_root / "migrations").glob("*")]
    if not versions:
        fail(f"{source_root}/migrations has no numbered migration")
    latest = max(versions)
    if sorted(versions) != list(range(1, latest + 1)):
        fail(f"{source_root}/migrations numbering has a gap")
    return latest


def minimum_rustbgpd(source_root: Path) -> str:
    path = source_root / "src/bgp/rustbgpd.rs"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        fail(f"cannot read {path}: {error.strerror or error}")
    match = RUSTBGPD_MINIMUM_RE.search(text)
    if match is None:
        fail(f"cannot read MINIMUM_DAEMON_VERSION from {path}")
    return ".".join(match.groups())


def version_at(source_root: Path, ref: str) -> str:
    cargo = run(["git", "-C", str(source_root), "show", f"{ref}:Cargo.toml"], f"read {ref} version")
    return tomllib.loads(cargo)["package"]["version"]


def load_policy(path: Path, source_root: Path) -> dict:
    policy = load_json(path, "release policy")
    require_keys(
        policy,
        {"schema", "repository", "images", "platforms", "rustbgpd", "releases"},
        "release policy",
    )
    if policy["schema"] != POLICY_SCHEMA:
        fail(f"unsupported release policy schema '{policy['schema']}'")
    if policy["repository"] != DEFAULT_REPOSITORY:
        fail(f"release policy must identify {DEFAULT_REPOSITORY}")
    require_platforms(policy["platforms"], "policy.platforms")

    images = require_object(policy["images"], "policy.images")
    require_keys(images, {"controller", "dashboard"}, "policy.images")
    require_images(images, "policy.images")

    speaker = require_object(policy["rustbgpd"], "policy.rustbgpd")
    require_keys(speaker, {"minimum", "qualified"}, "policy.rustbgpd")
    minimum = parse_version(speaker["minimum"], "policy.rustbgpd.minimum")
    qualified = speaker["qualified"]
    if not isinstance(qualified, list) or not qualified:
        fail("policy.rustbgpd.qualified must be a nonempty list")
    versions = [
        parse_version(item, f"policy.rustbgpd.qualified[{index}]")
        for index, item in enumerate(qualified)
    ]
    if len(set(versions)) != len(versions):
        fail("policy.rustbgpd.qualified has duplicate versions")
    if versions != sorted(versions, key=version_key):
        fail("policy.rustbgpd.qualified must be in ascending order")
    if minimum not in versions:
        fail("policy.rustbgpd.qualified must include the minimum")
    if any(version_key(item) < version_key(minimum) for item in versions):
        fail("policy.rustbgpd.qualified has a version below the minimum")
    source_minimum = minimum_rustbgpd(source_root)
    if minimum != source_minimum:
        fail(f"policy minimum rustbgpd {minimum} does not match source minimum {source_minimum}")

    releases = require_object(policy["releases"], "policy.releases")
    for target, entry in releases.items():
        if not VERSION_RE.fullmatch(target):
            fail(f"policy.releases key '{target}' is not X.Y.Z")
        entry = require_object(entry, f"policy.releases.{target}")
        require_keys(entry, {"upgrades"}, f"policy.releases.{target}")
        upgrades = entry["upgrades"]
        if not isinstance(upgrades, list):
            fail(f"policy.releases.{target}.upgrades must be a list")
        sources = set()
        for index, upgrade in enumerate(upgrades):
            where = f"policy.releases.{target}.upgrades[{index}]"
            upgrade = require_object(upgrade, where)
            require_keys(upgrade, {"from", "guide", "migration"}, where)
            source = parse_version(upgrade["from"], f"{where}.from")
            if source == target:
                fail(f"{where}.from must differ from the target release")
            if source in sources:
                fail(f"{where}.from {source} is listed twice")
            sources.add(source)
            parse_guide(upgrade["guide"], f"{where}.guide")
            migration = require_object(upgrade["migration"], f"{where}.migration")
            require_keys(migration, {"kind", "schema_before"}, f"{where}.migration")
            if migration["kind"] not in ("none", "one_way"):
                fail(f"{where}.migration.kind must be none or one_way")
            require_int(migration["schema_before"], f"{where}.migration.schema_before")
    return policy


def parse_digests(path: Path, images: dict) -> dict:
    digests = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        fail(f"cannot read image digests {path}: {error.strerror or error}")
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2:
            fail(f"image digests line {number} must read 'REPOSITORY DIGEST'")
        repository, digest = parts
        require_image_repository(repository, f"image digests line {number} repository")
        require_digest(digest, f"image digests line {number} digest")
        if repository in digests:
            fail(f"image digests line {number} repeats {repository}")
        digests[repository] = digest
    expected = set(images.values())
    if set(digests) != expected:
        missing = expected - set(digests)
        unknown = set(digests) - expected
        detail = []
        if missing:
            detail.append("missing " + ", ".join(sorted(missing)))
        if unknown:
            detail.append("unknown " + ", ".join(sorted(unknown)))
        fail(f"image digests do not match the policy: {'; '.join(detail)}")
    return digests


def artifacts_from_dir(directory: Path) -> dict:
    artifacts = {}
    for name in REQUIRED_ARTIFACTS:
        path = directory / name
        if not path.is_file() or path.is_symlink():
            fail(f"release asset {name} is missing or not a regular file")
        artifacts[name] = sha256_file(path)
    return artifacts


def build_upgrades(policy: dict, target: str, latest_schema: int, source_root: Path) -> list:
    upgrades = []
    for index, raw in enumerate(policy["releases"][target]["upgrades"]):
        where = f"release/upgrades.json upgrades[{index}]"
        source = raw["from"]
        path, anchor = parse_guide(raw["guide"], f"{where}.guide")
        heading, _ = guide_heading(source_root, path, anchor, f"{where}.guide")
        check_guide_target(heading, source, target, f"{where}.guide")
        migration = raw["migration"]
        schema_before = migration["schema_before"]
        if migration["kind"] == "none":
            if schema_before != latest_schema:
                fail(
                    f"{where} says no migration from {source}, but the source schema is "
                    f"{latest_schema}; declare one_way with schema_before {schema_before}"
                )
        elif schema_before >= latest_schema:
            fail(
                f"{where} declares a one-way migration from {source} at schema "
                f"{schema_before}, but the source schema is {latest_schema}"
            )
        item = {
            "from": source,
            "guide": f"https://github.com/{policy['repository']}/blob/v{target}/{path}#{anchor}",
            "migration": {
                "kind": migration["kind"],
                "schema_before": schema_before,
                "schema_after": latest_schema,
            },
        }
        source_tag = f"refs/tags/v{source}"
        if version_at(source_root, source_tag) != source:
            fail(f"{source_tag} does not contain version {source}")
        entries = run(
            ["git", "-C", str(source_root), "ls-tree", source_tag, "migrations/"],
            f"read {source_tag} migrations",
        ).splitlines()
        if not entries or len(entries) != schema_before:
            fail(
                f"{where} schema_before {schema_before} disagrees with {source_tag} ({len(entries)} migrations)"
            )
        for number, entry in enumerate(entries, 1):
            meta, name = entry.split("\t")
            file = source_root / name
            if migration_number(Path(name).name) != number or not file.is_file():
                fail(f"{where} migration history diverges at {name}")
            data = file.read_bytes()
            # Compare with the immutable source tag's Git blob ID.
            blob = hashlib.sha1(
                f"blob {len(data)}\0".encode() + data, usedforsecurity=False
            ).hexdigest()
            if meta != f"100644 blob {blob}":
                fail(f"{where} migration changed since {source_tag}: {name}")
        upgrades.append(item)
    return upgrades


def qualify(args):
    version = parse_version(args.version, "--version")
    source_root = Path(args.source_root)
    policy = load_policy(Path(args.policy), source_root)
    target = policy["releases"].get(version)
    if target is None:
        fail(
            f"release policy has no entry for {version}; qualify its upgrade paths "
            "in release/upgrades.json before signing"
        )

    # An empty list states that no upgrade is qualified. Any other list must
    # cover the newest older final release.
    sources = {upgrade["from"] for upgrade in target["upgrades"]}
    tags = run(["git", "-C", str(source_root), "tag", "--list", "v*"], "list release tags")
    older = [
        tag[1:]
        for tag in tags.split()
        if VERSION_RE.fullmatch(tag[1:])
        and "-" not in tag
        and version_key(tag[1:]) < version_key(version)
    ]
    previous = max(older, key=version_key, default=None)
    if sources and previous is not None and previous not in sources:
        fail(f"release policy for {version} leaves out the previous release {previous}")

    latest_schema = latest_migration(source_root)
    upgrades = build_upgrades(policy, version, latest_schema, source_root)
    validate_upgrades(
        {"upgrades": upgrades, "release": {"repository": DEFAULT_REPOSITORY, "tag": f"v{version}"}},
        version,
    )
    return policy, latest_schema, upgrades


def check_policy(args):
    """Check the policy in a pull request; qualify it when the PR sets a new version."""
    source_root = Path(args.source_root)
    load_policy(Path(args.policy), source_root)
    cargo = (source_root / "Cargo.toml").read_text(encoding="utf-8")
    version = tomllib.loads(cargo)["package"]["version"]
    if version == version_at(source_root, args.base):
        print(f"release policy ok; version {version} is unchanged from {args.base}")
        return
    args.version = version
    _, _, upgrades = qualify(args)
    sources = ", ".join(upgrade["from"] for upgrade in upgrades) or "no source version"
    print(f"release policy ok; {version} qualifies upgrades from {sources}")


def generate(args: argparse.Namespace):
    version = parse_version(args.version, "--version")
    tag = require_string(args.tag, "--tag")
    if tag != f"v{version}":
        fail(f"--tag {tag} must be v{version}")
    commit = require_commit(args.commit, "--commit")
    policy, latest_schema, upgrades = qualify(args)
    digests = parse_digests(Path(args.digests), policy["images"])
    images = {
        "controller": {
            "repository": policy["images"]["controller"],
            "index_digest": digests[policy["images"]["controller"]],
        },
        "dashboard": {
            "repository": policy["images"]["dashboard"],
            "index_digest": digests[policy["images"]["dashboard"]],
        },
    }
    manifest = {
        "schema": SCHEMA,
        "release": {
            "repository": policy["repository"],
            "version": version,
            "tag": tag,
            "commit": commit,
            "channel": "prerelease" if "-" in version else "stable",
        },
        "signing": {
            "kind": "sigstore-keyless",
            "issuer": DEFAULT_OIDC_ISSUER,
            "repository": policy["repository"],
            "workflow": DEFAULT_WORKFLOW,
        },
        "images": images,
        "platforms": policy["platforms"],
        "artifacts": artifacts_from_dir(Path(args.assets)),
        "speaker": {
            "rustbgpd": {
                "minimum_version": policy["rustbgpd"]["minimum"],
                "qualified_versions": policy["rustbgpd"]["qualified"],
            }
        },
        "upgrades": upgrades,
    }
    validate_manifest(
        manifest,
        expected_repository=policy["repository"],
        expected_version=version,
        expected_tag=tag,
        expected_commit=commit,
        expected_schema=latest_schema,
    )
    write_json(Path(args.out), manifest)
    print(f"wrote {args.out}")


def validate_upgrades(manifest: dict, target: str):
    upgrades = manifest["upgrades"]
    if not isinstance(upgrades, list):
        fail("manifest.upgrades must be a list")
    seen = set()
    target_schema = None
    for index, upgrade in enumerate(upgrades):
        where = f"manifest.upgrades[{index}]"
        upgrade = require_object(upgrade, where)
        require_keys(upgrade, {"from", "guide", "migration"}, where)
        source = parse_version(upgrade["from"], f"{where}.from")
        if source == target or source in seen:
            fail(f"{where}.from must be a unique version below {target}")
        if version_key(source) >= version_key(target):
            fail(f"{where}.from must be below the target version")
        seen.add(source)
        guide = require_string(upgrade["guide"], f"{where}.guide")
        prefix = f"https://github.com/{manifest['release']['repository']}/blob/"
        if not guide.startswith(prefix):
            fail(f"{where}.guide must be pinned to {manifest['release']['repository']}")
        remainder = guide[len(prefix) :]
        if not remainder.startswith(f"{manifest['release']['tag']}/docs/"):
            fail(f"{where}.guide must be pinned to {manifest['release']['tag']}")
        anchor = github_slug(f"v{source} → {target}")
        if remainder != f"v{target}/docs/how-to/upgrading.md#{anchor}":
            fail(f"{where}.guide must name the exact version-pair heading in the upgrade guide")
        migration = require_object(upgrade["migration"], f"{where}.migration")
        require_keys(
            migration,
            {"kind", "schema_before", "schema_after"},
            f"{where}.migration",
        )
        kind = migration["kind"]
        if kind not in ("none", "one_way"):
            fail(f"{where}.migration.kind must be none or one_way")
        before = require_int(migration["schema_before"], f"{where}.migration.schema_before")
        after = require_int(migration["schema_after"], f"{where}.migration.schema_after")
        if kind == "none" and before != after:
            fail(f"{where}.migration says none but changes schema {before} -> {after}")
        if kind == "one_way" and before >= after:
            fail(f"{where}.migration says one_way but has schema {before} -> {after}")
        if target_schema is not None and after != target_schema:
            fail(f"{where}.migration disagrees with the target schema {target_schema}")
        target_schema = after


def validate_manifest(
    manifest: dict,
    expected_repository: str | None = None,
    expected_version: str | None = None,
    expected_tag: str | None = None,
    expected_commit: str | None = None,
    expected_schema: int | None = None,
):
    require_keys(
        manifest,
        {"schema", "release", "signing", "images", "platforms", "artifacts", "speaker", "upgrades"},
        "manifest",
    )
    if manifest["schema"] != SCHEMA:
        fail(f"unsupported manifest schema '{manifest['schema']}'")

    release = require_object(manifest["release"], "manifest.release")
    require_keys(
        release,
        {"repository", "version", "tag", "commit", "channel"},
        "manifest.release",
    )
    repository = require_repository(release["repository"], "manifest.release.repository")
    version = parse_version(release["version"], "manifest.release.version")
    tag = require_string(release["tag"], "manifest.release.tag")
    if tag != f"v{version}":
        fail(f"manifest tag {tag} does not match version {version}")
    expected_channel = "prerelease" if "-" in version else "stable"
    if release["channel"] != expected_channel:
        fail(f"manifest channel must be {expected_channel} for {version}")
    commit = require_commit(release["commit"], "manifest.release.commit")

    signing = require_object(manifest["signing"], "manifest.signing")
    require_keys(
        signing,
        {"kind", "issuer", "repository", "workflow"},
        "manifest.signing",
    )
    if signing["kind"] != "sigstore-keyless":
        fail("manifest.signing.kind must be sigstore-keyless")
    if signing["issuer"] != DEFAULT_OIDC_ISSUER:
        fail(f"manifest.signing.issuer must be {DEFAULT_OIDC_ISSUER}")
    if signing["repository"] != repository:
        fail("manifest.signing.repository must equal manifest.release.repository")
    if signing["workflow"] != DEFAULT_WORKFLOW:
        fail(f"manifest.signing.workflow must be {DEFAULT_WORKFLOW}")

    images = require_object(manifest["images"], "manifest.images")
    require_keys(images, {"controller", "dashboard"}, "manifest.images")
    for key in ("controller", "dashboard"):
        image = require_object(images[key], f"manifest.images.{key}")
        require_keys(image, {"repository", "index_digest"}, f"manifest.images.{key}")
        require_digest(image["index_digest"], f"manifest.images.{key}.index_digest")
    require_images({key: image["repository"] for key, image in images.items()}, "manifest.images")

    require_platforms(manifest["platforms"], "manifest.platforms")

    artifacts = require_object(manifest["artifacts"], "manifest.artifacts")
    require_keys(artifacts, set(REQUIRED_ARTIFACTS), "manifest.artifacts")
    for name in REQUIRED_ARTIFACTS:
        require_digest(artifacts[name], f"manifest.artifacts.{name}")

    speaker = require_object(manifest["speaker"], "manifest.speaker")
    require_keys(speaker, {"rustbgpd"}, "manifest.speaker")
    rustbgpd = require_object(speaker["rustbgpd"], "manifest.speaker.rustbgpd")
    require_keys(
        rustbgpd,
        {"minimum_version", "qualified_versions"},
        "manifest.speaker.rustbgpd",
    )
    minimum = parse_version(
        rustbgpd["minimum_version"], "manifest.speaker.rustbgpd.minimum_version"
    )
    qualified = rustbgpd["qualified_versions"]
    if not isinstance(qualified, list) or not qualified:
        fail("manifest.speaker.rustbgpd.qualified_versions must be a nonempty list")
    versions = [
        parse_version(item, f"manifest.speaker.rustbgpd.qualified_versions[{index}]")
        for index, item in enumerate(qualified)
    ]
    if len(set(versions)) != len(versions):
        fail("manifest.speaker.rustbgpd.qualified_versions repeats a version")
    if versions != sorted(versions, key=version_key):
        fail("manifest.speaker.rustbgpd.qualified_versions must be in ascending order")
    if minimum not in versions:
        fail("manifest.speaker.rustbgpd.qualified_versions must include the minimum")
    if any(version_key(item) < version_key(minimum) for item in versions):
        fail("manifest.speaker.rustbgpd.qualified_versions has a version below the minimum")

    validate_upgrades(manifest, version)

    if expected_schema is not None:
        for upgrade in manifest["upgrades"]:
            if upgrade["migration"]["schema_after"] != expected_schema:
                fail(
                    f"upgrade from {upgrade['from']} ends at schema "
                    f"{upgrade['migration']['schema_after']}, source schema is {expected_schema}"
                )
    if expected_repository is not None and repository != expected_repository:
        fail(f"manifest repository {repository} is not {expected_repository}")
    if expected_version is not None and version != expected_version:
        fail(f"manifest version {version} is not {expected_version}")
    if expected_tag is not None and tag != expected_tag:
        fail(f"manifest tag {tag} is not {expected_tag}")
    if expected_commit is not None and commit != expected_commit:
        fail(f"manifest commit {commit} is not {expected_commit}")


def run(command: list[str], what: str) -> str:
    try:
        result = subprocess.run(command, text=True, capture_output=True, check=False)
    except OSError as error:
        fail(f"{what} could not run {command[0]}: {error.strerror or error}")
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        if detail:
            fail(f"{what} failed: {detail}")
        fail(f"{what} failed with exit {result.returncode}")
    return result.stdout


def sign(args: argparse.Namespace):
    manifest = Path(args.manifest)
    bundle = Path(args.bundle)
    if not manifest.is_file():
        fail(f"manifest {manifest} is missing")
    run(
        [args.cosign, "sign-blob", "--yes", "--bundle", str(bundle), str(manifest)],
        f"cosign signing {manifest}",
    )
    if not bundle.is_file() or bundle.stat().st_size == 0:
        fail(f"cosign did not write a signature bundle to {bundle}")
    print(f"signed {manifest} -> {bundle}")


def verify_signature(args: argparse.Namespace, value=None):
    manifest = Path(args.manifest)
    bundle = Path(args.bundle)
    if not manifest.is_file():
        fail(f"manifest {manifest} is missing; unsigned releases are not accepted")
    if not bundle.is_file() or bundle.stat().st_size == 0:
        fail(f"signature bundle {bundle} is missing; unsigned releases are not accepted")
    commit = require_commit(args.commit, "--commit")
    if value is None:
        value = load_json(manifest, "manifest")
        validate_manifest(
            value,
            expected_repository=DEFAULT_REPOSITORY,
            expected_tag=args.tag,
            expected_commit=commit,
        )
    command = [
        args.cosign,
        "verify-blob",
        "--bundle",
        str(bundle),
        "--certificate-oidc-issuer",
        DEFAULT_OIDC_ISSUER,
        "--certificate-github-workflow-repository",
        DEFAULT_REPOSITORY,
        "--certificate-github-workflow-sha",
        commit,
        "--certificate-github-workflow-name",
        DEFAULT_WORKFLOW_NAME,
    ]
    # A manual dispatch exercises signing but must not issue release credentials.
    # Constrain the event, ref and identity together, not as independent allowlists.
    failures = []
    for event, ref in (
        ("workflow_run", "refs/heads/main"),
        ("push", f"refs/tags/{args.tag}"),
    ):
        try:
            run(
                [
                    *command,
                    "--certificate-identity",
                    f"https://github.com/{DEFAULT_REPOSITORY}/{DEFAULT_WORKFLOW}@{ref}",
                    "--certificate-github-workflow-trigger",
                    event,
                    "--certificate-github-workflow-ref",
                    ref,
                    str(manifest),
                ],
                f"cosign verification of {manifest}",
            )
            break
        except ManifestError as error:
            failures.append(str(error))
    else:
        fail("; ".join(failures))
    print(f"signature ok: {manifest} by {DEFAULT_REPOSITORY}/{DEFAULT_WORKFLOW} at {commit}")


def inspect_image(docker: str, reference: str, template: str | None = None) -> dict:
    command = [docker, "buildx", "imagetools", "inspect", reference]
    command.extend(["--format", template] if template else ["--raw"])
    output = run(command, f"inspect {reference}")
    try:
        value = json.loads(output)
    except json.JSONDecodeError as error:
        fail(f"inspect {reference} did not return JSON: {error.msg}")
    return require_object(value, f"inspect {reference}")


def check_registry(manifest: dict, docker: str, version_tag: bool):
    version = manifest["release"]["version"]
    platforms = manifest["platforms"]
    for key in ("controller", "dashboard"):
        image = manifest["images"][key]
        repository = image["repository"]
        digest = image["index_digest"]
        if version_tag:
            tagged = inspect_image(docker, f"{repository}:{version}", "{{json .Manifest}}")
            if tagged.get("digest") != digest:
                fail(
                    f"{repository}:{version} resolves to {tagged.get('digest')}, "
                    f"manifest records {digest}"
                )
        ref = f"{repository}@{digest}"
        index = inspect_image(docker, ref)
        manifests = index.get("manifests")
        if not isinstance(manifests, list) or not manifests:
            fail(f"{repository}@{digest} is not a multi-platform image index")
        found = []
        for entry in manifests:
            platform = require_object(entry, f"{repository} manifest entry").get("platform")
            if not isinstance(platform, dict):
                fail(f"{repository} manifest entry has no platform")
            value = f"{platform.get('os')}/{platform.get('architecture')}"
            if value != "unknown/unknown":
                found.append(value)
        if sorted(found) != sorted(platforms):
            fail(
                f"{repository}@{digest} holds {', '.join(sorted(found)) or 'no platforms'}, "
                f"manifest records {', '.join(platforms)}"
            )
        configs = inspect_image(docker, ref, "{{json .Image}}")
        for platform in platforms:
            config = configs.get(platform)
            if config is None and platform == "linux/arm64":
                config = configs.get("linux/arm64/v8")
            config = require_object(config, f"{ref} config for {platform}")
            if f"{config.get('os')}/{config.get('architecture')}" != platform:
                fail(f"{ref} config disagrees with index platform {platform}")
            labels = require_object(
                require_object(config.get("config"), ref).get("Labels"), f"{ref} labels"
            )
            for field in ("version", "revision"):
                expected = version if field == "version" else manifest["release"]["commit"]
                if labels.get(f"org.opencontainers.image.{field}") != expected:
                    fail(f"{ref} {platform} {field} label does not match the release")
        name = f"{repository}:{version} -> {digest}" if version_tag else ref
        print(f"registry ok: {name} ({', '.join(platforms)})")


def read_sums(path: Path) -> dict:
    sums = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        fail(f"cannot read {path}: {error.strerror or error}")
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            fail(f"{path} line {number} is not '<hex>  <file>'")
        name = parts[1].removeprefix("*")
        if name in sums:
            fail(f"{path} lists {name} twice")
        sums[name] = "sha256:" + parts[0]
    return sums


def check_registry_command(args: argparse.Namespace):
    manifest = load_json(Path(args.manifest), "manifest")
    validate_manifest(manifest, expected_tag=args.tag)
    check_registry(manifest, args.docker, version_tag=False)


def verify_release(args: argparse.Namespace):
    manifest_path = Path(args.manifest)
    manifest = load_json(manifest_path, "manifest")
    validate_manifest(
        manifest,
        expected_repository=DEFAULT_REPOSITORY,
        expected_version=args.version,
        expected_tag=args.tag,
        expected_commit=args.commit,
    )
    verify_signature(args, manifest)
    if args.from_version is not None and not any(
        p["from"] == args.from_version for p in manifest["upgrades"]
    ):
        fail(f"no qualified direct upgrade from {args.from_version} to {args.version}")

    assets = Path(args.assets)
    sums = read_sums(assets / "SHA256SUMS")
    for name in REQUIRED_ARTIFACTS:
        path = assets / name
        if not path.is_file() or path.is_symlink():
            fail(f"release asset {name} is missing or not a regular file")
        actual = sha256_file(path)
        expected = manifest["artifacts"][name]
        if actual != expected:
            fail(f"{name} is {actual}, signed manifest records {expected}")
        if sums.get(name) != expected:
            fail(f"SHA256SUMS does not record the signed digest of {name}")
    for name, expected in (
        ("prefixd-release-manifest.json", sha256_file(manifest_path)),
        ("prefixd-release-manifest.sigstore.json", sha256_file(Path(args.bundle))),
    ):
        if sums.get(name) != expected:
            fail(f"SHA256SUMS does not record the signed digest of {name}")

    allowed_sums = {
        *REQUIRED_ARTIFACTS,
        "prefixd-release-manifest.json",
        "prefixd-release-manifest.sigstore.json",
    }
    if sums.keys() != allowed_sums:
        fail("unexpected names in SHA256SUMS")
    expected_images = {
        image["repository"]: image["index_digest"] for image in manifest["images"].values()
    }
    digest_lines = parse_digests(
        assets / "image-digests.txt", {k: v["repository"] for k, v in manifest["images"].items()}
    )
    if digest_lines != expected_images:
        fail("image-digests.txt does not match the signed manifest")
    if args.check_registry:
        check_registry(manifest, args.docker, version_tag=True)
    print(f"release manifest verified for {args.tag} at {args.commit}")


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)

    qualification = sub.add_parser(
        "qualify", help="check source and direct transitions before tagging"
    )
    qualification.add_argument("--version", required=True)
    qualification.add_argument("--policy", default="release/upgrades.json")
    qualification.add_argument("--source-root", default=".")
    qualification.set_defaults(func=qualify)

    policy_parser = sub.add_parser(
        "check-policy", help="check the policy, and qualify a version that differs from --base"
    )
    policy_parser.add_argument("--base", required=True, help="Git ref to compare the version with")
    policy_parser.add_argument("--policy", default="release/upgrades.json")
    policy_parser.add_argument("--source-root", default=".")
    policy_parser.set_defaults(func=check_policy)

    generate_parser = sub.add_parser(
        "generate", help="build a manifest from source, assets and image digests"
    )
    generate_parser.add_argument("--version", required=True)
    generate_parser.add_argument("--tag", required=True)
    generate_parser.add_argument("--commit", required=True)
    generate_parser.add_argument("--digests", required=True)
    generate_parser.add_argument("--policy", required=True)
    generate_parser.add_argument("--source-root", default=".")
    generate_parser.add_argument("--assets", required=True)
    generate_parser.add_argument("--out", required=True)
    generate_parser.set_defaults(func=generate)

    validate_parser = sub.add_parser("validate", help="validate manifest structure and bindings")
    validate_parser.add_argument("--manifest", required=True)
    validate_parser.add_argument("--expected-version")
    validate_parser.add_argument("--expected-tag")
    validate_parser.add_argument("--expected-commit")
    validate_parser.add_argument("--signing-repository", default=DEFAULT_REPOSITORY)
    validate_parser.set_defaults(
        func=lambda args: validate_manifest(
            load_json(Path(args.manifest), "manifest"),
            expected_repository=args.signing_repository,
            expected_version=args.expected_version,
            expected_tag=args.expected_tag,
            expected_commit=args.expected_commit,
        )
    )

    sign_parser = sub.add_parser("sign", help="sign the manifest with Sigstore keyless")
    sign_parser.add_argument("--manifest", required=True)
    sign_parser.add_argument("--bundle", required=True)
    sign_parser.add_argument("--cosign", default="cosign")
    sign_parser.set_defaults(func=sign)

    verify_parser = sub.add_parser("verify-signature", help="verify only the Sigstore signature")
    verify_parser.add_argument("--manifest", required=True)
    verify_parser.add_argument("--bundle", required=True)
    verify_parser.add_argument("--tag", required=True)
    verify_parser.add_argument("--commit", required=True)
    verify_parser.add_argument("--cosign", default="cosign")
    verify_parser.set_defaults(func=verify_signature)

    registry_parser = sub.add_parser(
        "check-registry", help="check image digests before any version tag points at them"
    )
    registry_parser.add_argument("--manifest", required=True)
    registry_parser.add_argument("--tag")
    registry_parser.add_argument("--docker", default="docker")
    registry_parser.set_defaults(func=check_registry_command)

    release_parser = sub.add_parser("verify-release", help="verify a downloaded signed release")
    release_parser.add_argument("--manifest", required=True)
    release_parser.add_argument("--bundle", required=True)
    release_parser.add_argument("--tag", required=True)
    release_parser.add_argument("--version", required=True)
    release_parser.add_argument("--commit", required=True)
    release_parser.add_argument("--assets", required=True)
    release_parser.add_argument("--check-registry", action="store_true")
    release_parser.add_argument(
        "--from-version", help="require a qualified direct upgrade from this installed version"
    )
    release_parser.add_argument("--docker", default="docker")
    release_parser.add_argument("--cosign", default="cosign")
    release_parser.set_defaults(func=verify_release)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        args.func(args)
    except ManifestError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
