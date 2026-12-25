#!/usr/bin/env bash
# Run the checks that read the package version at the next, unpublished minor
# version, so a fault that a version bump would expose fails before release day.
# HEAD is cloned, bumped there with scripts/release-prepare.sh and committed;
# this checkout stays unchanged. Needs Docker Compose, and cosign 3.1.6 on PATH.
#
# Usage: scripts/test-next-version.sh                 bump a temporary clone and run the checks
#        scripts/test-next-version.sh --checkout DIR  only create the bumped clone in DIR
#
# ci.yml runs the Compose suites from such a clone. Its default images have no
# published tag, so a test that would pull them instead of using the built image
# fails there as it would in a release PR.
set -euo pipefail

root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"

bump() {
    local dir=$1 next
    git clone --quiet "$root" "$dir"
    cd "$dir"
    git config user.name next-version
    git config user.email next-version@example.invalid
    next="$(
        python3 - <<'PY'
import json
import re
import tomllib
from pathlib import Path

version = tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
major, minor = version.split(".")[:2]
version = f"{major}.{int(minor) + 1}.0"

# A release PR writes these two by hand: a CHANGELOG entry, and the policy
# entry. An empty upgrade list qualifies no upgrade, so it needs no guide.
changelog = Path("CHANGELOG.md")
text, found = re.subn(
    r"(?m)^## \[Unreleased\]$",
    "## [Unreleased]\n\n### Changed\n\n- Version bump check.",
    changelog.read_text(),
    count=1,
)
assert found, "CHANGELOG.md has no [Unreleased] heading"
changelog.write_text(text)
policy = Path("release/upgrades.json")
data = json.loads(policy.read_text())
data["releases"].setdefault(version, {"upgrades": []})
policy.write_text(json.dumps(data, indent=2) + "\n")
print(version)
PY
    )"
    git commit --quiet --all --message "seed $next"
    scripts/release-prepare.sh "$next" >prepare.log || {
        cat prepare.log
        exit 1
    }
    rm prepare.log
    git commit --quiet --all --message "bump to $next"
    echo "bumped clone: $next in $dir"
}

if [ "${1:-}" = --checkout ]; then
    bump "${2:?usage: scripts/test-next-version.sh --checkout DIR}"
    exit 0
fi

# Share this checkout's build, so only the prefixd crate compiles again.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
bump "$tmp/prefixd"

failed=0
check() {
    echo "--- $*"
    "$@" || {
        echo "error: failed at the next version: $*" >&2
        failed=1
    }
}
check scripts/release-manifest.py check-policy --base HEAD~2
check python3 scripts/test-release-check.py
check python3 scripts/test-release-manifest.py
check python3 scripts/test-compose.py Profiles
check cargo test --locked --all-features --bin prefixdctl --test integration_update_verify
# The ignored tests read the Compose defaults with the package version.
check just test-recorded-release
exit "$failed"
