#!/usr/bin/env bash
# Prepare the release PR's changes for X.Y.Z in the current checkout:
#   - set the Cargo.toml [package] version and refresh both Cargo.lock files,
#     which must then change only the prefixd entry;
#   - point the Compose application image defaults at X.Y.Z, so a fresh install
#     runs the release rather than main;
#   - merge the changelog.d/ fragments into CHANGELOG.md's [Unreleased] section
#     and delete them;
#   - roll CHANGELOG.md's [Unreleased] entries into `## [X.Y.Z] - <UTC date>`
#     under a fresh empty [Unreleased], and move the compare links at the end;
#   - preview the release body with scripts/release-notes.py;
#   - print the checks that stay manual.
# Refuses when tracked files have changes, X.Y.Z is not greater than the
# current version, the Compose defaults do not name the current version, or
# [Unreleased] is empty. It commits and pushes nothing.
#
# Usage: scripts/release-prepare.sh X.Y.Z
#        scripts/release-prepare.sh --selftest   (runs against a temp copy of HEAD)
set -euo pipefail

scripts="$(cd "$(dirname "$0")" && pwd)"
self="$scripts/$(basename "$0")"

fail() {
    echo "error: $*" >&2
    exit 1
}

package_version() {
    python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])'
}

# Both prefixd image references (controller and initializer) and the dashboard
# use the version default, so a fresh Compose install never trails or leads the
# release. A checkout without these pins is not a release base.
check_compose_pins() {
    local version=$1
    if ! python3 - "$version" <<'PY'
import sys

version = sys.argv[1]
text = open("docker-compose.yml", encoding="utf-8").read()
for variable, repo, expected in (
    ("PREFIXD_IMAGE", "prefixd", 2),
    ("PREFIXD_DASHBOARD_IMAGE", "prefixd-dashboard", 1),
):
    pin = f"${{{variable}:-ghcr.io/lance0/{repo}:{version}}}"
    found = text.count(pin)
    if found != expected:
        sys.exit(
            f"docker-compose.yml has {found} occurrences of {pin}, expected {expected}"
        )
PY
    then
        fail "docker-compose.yml does not pin both application images to $version"
    fi
}

bump_compose_pins() {
    local cur=$1 new=$2
    if ! python3 - "$cur" "$new" <<'PY'
import sys

cur, new = sys.argv[1:]
path = "docker-compose.yml"
text = open(path, encoding="utf-8").read()
for variable, repo, expected in (
    ("PREFIXD_IMAGE", "prefixd", 2),
    ("PREFIXD_DASHBOARD_IMAGE", "prefixd-dashboard", 1),
):
    old = f"${{{variable}:-ghcr.io/lance0/{repo}:{cur}}}"
    if text.count(old) != expected:
        sys.exit(f"docker-compose.yml has {text.count(old)} occurrences of {old}, expected {expected}")
    text = text.replace(old, f"${{{variable}:-ghcr.io/lance0/{repo}:{new}}}")
open(path, "w", encoding="utf-8").write(text)
PY
    then
        fail "could not update docker-compose.yml application image defaults"
    fi
}

selftest() {
    local repo cur next
    repo="$(git -C "$scripts" rev-parse --show-toplevel)"
    tmp="$(mktemp -d)" # global: the EXIT trap runs after this function returns
    trap 'rm -rf "$tmp"' EXIT
    mkdir "$tmp/r"
    git -C "$repo" archive HEAD | tar -x -C "$tmp/r"
    cd "$tmp/r"
    cur="$(package_version)"
    next="$(python3 -c 'import sys; v = sys.argv[1].split("-")[0].split("."); print(f"{v[0]}.{v[1]}.{int(v[2]) + 1}")' "$cur")"
    cat >CHANGELOG.md <<EOF
# Changelog

## [Unreleased]

## [$cur] - 2026-01-01

- Older entry.

[Unreleased]: https://github.com/lance0/prefixd/compare/v$cur...HEAD
[$cur]: https://github.com/lance0/prefixd/compare/v0.0.1...v$cur
EOF
    find changelog.d -type f ! -name README.md -delete
    git init --quiet
    git add --all
    git -c user.name=selftest -c user.email=selftest@example.invalid commit --quiet -m base
    git tag "v$cur"
    commit() { git -c user.name=selftest -c user.email=selftest@example.invalid commit --quiet --all -m "$1"; }
    refuse() {
        local why="$1" before
        shift
        before="$(git diff)"
        if "$self" "$@" >"$tmp/out" 2>&1; then
            cat "$tmp/out"
            fail "selftest: expected refusal ($why)"
        fi
        grep -q "$why" "$tmp/out" || fail "selftest: wrong refusal for '$why': $(cat "$tmp/out")"
        [ "$(git diff)" = "$before" ] || fail "selftest: refusal changed files ($why)"
        echo "ok: refuses $* ($why)"
    }

    refuse "is empty" "$next"
    python3 -c 'from pathlib import Path; p=Path("CHANGELOG.md"); s=p.read_text(); old="## [Unreleased]"; assert s.count(old) == 1; p.write_text(s.replace(old, old + "\n\nA summary.\n\n### Fixed\n\n- A fix.", 1))'
    printf '### Fixed\n\n- A fragment.\n' >changelog.d/fixed-a.md
    printf '### Upgrade notes\n\n- A step.\n' >changelog.d/upgrade-notes-a.md
    git add changelog.d
    commit unreleased
    refuse "not greater" "$cur"
    refuse "not greater" "0.0.1"
    refuse "not greater" "$cur-rc.1"
    refuse "not X.Y.Z" "1.2"
    echo >>README.md
    refuse "uncommitted" "$next"
    git checkout --quiet README.md
    python3 - "$cur" <<'PY'
import sys

version = sys.argv[1]
path = "docker-compose.yml"
text = open(path, encoding="utf-8").read()
old = f"${{PREFIXD_IMAGE:-ghcr.io/lance0/prefixd:{version}}}"
assert text.count(old) == 2, text.count(old)
open(path, "w", encoding="utf-8").write(
    text.replace(old, "${PREFIXD_IMAGE:-ghcr.io/lance0/prefixd:main}")
)
PY
    commit compose-main
    refuse "docker-compose.yml" "$next"
    git reset --hard --quiet HEAD^

    "$self" "$next" >"$tmp/out" || {
        cat "$tmp/out"
        fail "selftest: prepare $next failed"
    }
    [ "$(package_version)" = "$next" ] || fail "selftest: Cargo.toml version is not $next"
    python3 - "$next" <<'PY' || fail "selftest: docker-compose.yml release pins"
import sys

version = sys.argv[1]
text = open("docker-compose.yml", encoding="utf-8").read()
for variable, repo, expected in (
    ("PREFIXD_IMAGE", "prefixd", 2),
    ("PREFIXD_DASHBOARD_IMAGE", "prefixd-dashboard", 1),
):
    pin = f"${{{variable}:-ghcr.io/lance0/{repo}:{version}}}"
    assert text.count(pin) == expected, (pin, text.count(pin))
assert ":main}" not in text, "an application image default still follows main"
PY
    for lock in Cargo.lock fuzz/Cargo.lock; do
        [ "$(git diff --numstat -- "$lock")" = "$(printf '1\t1\t%s' "$lock")" ] || fail "selftest: $lock diff"
    done
    python3 - "$cur" "$next" "$(date -u +%F)" <<'EOF' || fail "selftest: CHANGELOG.md roll"
import sys
cur, new, day = sys.argv[1:]
want = f"""# Changelog

## [Unreleased]

## [{new}] - {day}

A summary.

### Upgrade notes

- A step.

### Fixed

- A fix.
- A fragment.

## [{cur}] - 2026-01-01

- Older entry.

[Unreleased]: https://github.com/lance0/prefixd/compare/v{new}...HEAD
[{new}]: https://github.com/lance0/prefixd/compare/v{cur}...v{new}
[{cur}]: https://github.com/lance0/prefixd/compare/v0.0.1...v{cur}
"""
got = open("CHANGELOG.md").read()
assert got == want, got
EOF
    [ "$(ls changelog.d)" = README.md ] || fail "selftest: fragments remain"
    grep -q "^A summary.$" "$tmp/out" || fail "selftest: release-notes preview missing"
    grep -Fxq "Release notes: 76 of 120,000 characters" "$tmp/out" || fail "selftest: preview length"
    echo "ok: prepares $next"
    echo "release-prepare selftest: ok"
}

if [ "${1:-}" = --selftest ]; then
    selftest
    exit 0
fi

new="${1:?usage: scripts/release-prepare.sh X.Y.Z}"
[[ "$new" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "$new is not X.Y.Z (no leading v)"
cd "$(git rev-parse --show-toplevel)"
[ -z "$(git status --porcelain --untracked-files=no)" ] ||
    fail "tracked files have uncommitted changes; start from a clean checkout"

cur="$(package_version)"
check_compose_pins "$cur"
python3 - "$cur" "$new" <<'EOF' || fail "$new is not greater than the current version $cur"
import re, sys

def key(v):
    core, _, pre = v.partition("-")
    ids = [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")] if pre else []
    # A prerelease sorts before its final release.
    return [int(n) for n in core.split(".")], not pre, ids

cur, new = sys.argv[1:]
sys.exit(0 if key(new) > key(cur) else 1)
EOF

"$scripts/assemble-changelog.py" --root .
previous="$("$scripts/release-notes.py" --tag-info "v$new" | sed -n 's/^previous=//p')"
python3 - "$new" "$(date -u +%F)" "$previous" <<'EOF' || exit 1
import re, sys

new, day, previous = sys.argv[1:]
text = open("CHANGELOG.md", encoding="utf-8").read()
m = re.search(r"^## \[Unreleased\]\n(.*?)(?=^## |^\[Unreleased\]: |\Z)", text, re.M | re.S)
if not m:
    sys.exit("error: CHANGELOG.md has no '## [Unreleased]' section")
body = m.group(1).strip("\n")
if not body.strip():
    sys.exit("error: CHANGELOG.md [Unreleased] section is empty; add the release's entries first")
text = text[: m.start()] + f"## [Unreleased]\n\n## [{new}] - {day}\n\n{body}\n\n" + text[m.end() :]
link = re.search(r"^\[Unreleased\]: (\S+)/compare/\S+$", text, re.M)
if link:
    lines = f"[Unreleased]: {link.group(1)}/compare/v{new}...HEAD"
    if previous:
        lines += f"\n[{new}]: {link.group(1)}/compare/{previous}...v{new}"
    text = text[: link.start()] + lines + text[link.end() :]
open("CHANGELOG.md", "w", encoding="utf-8").write(text)
EOF

# [package] comes first in Cargo.toml; the tomllib read below confirms the edit.
python3 - "$cur" "$new" <<'PY'
import re
import sys
from pathlib import Path

cur, new = sys.argv[1], sys.argv[2]
path = Path("Cargo.toml")
text = path.read_text()
pattern = rf'(?m)^version = "{re.escape(cur)}"$'
if len(re.findall(pattern, text)) != 1:
    sys.exit("error: Cargo.toml does not contain exactly one [package] version line")
path.write_text(re.sub(pattern, f'version = "{new}"', text, count=1))
PY
[ "$(package_version)" = "$new" ] || fail "could not set the Cargo.toml [package] version to $new"
bump_compose_pins "$cur" "$new"
check_compose_pins "$new"

cargo update --workspace --quiet
cargo update --workspace --quiet --manifest-path fuzz/Cargo.toml
for lock in Cargo.lock fuzz/Cargo.lock; do
    lock_diff="$(git diff -U1 -- "$lock")"
    if [ "$(git diff --numstat -- "$lock")" != "$(printf '1\t1\t%s' "$lock")" ] ||
        [[ "$lock_diff" != *$'\n name = "prefixd"\n-version = '* ]]; then
        fail "$lock changed more than the prefixd version; inspect git diff $lock"
    fi
done

echo "--- release body preview (scripts/release-notes.py $new) ---"
"$scripts/release-notes.py" --preview "$new"
cat <<EOF
--- prepared $cur -> $new; nothing is committed ---
Still check by hand before opening "chore(release): prepare v$new":
  - docker-compose.yml now defaults both application images to $new; keep it.
  - README.md Status line names v$new and is accurate.
  - docs/how-to/upgrading.md has a section for ${previous:-the previous release} -> $new.
  - release/upgrades.json qualifies $new: scripts/release-manifest.py qualify --version $new
  - /openapi.json reports info.version $new (it comes from CARGO_PKG_VERSION).
  - Review the CHANGELOG section against: git log ${previous:-<previous tag>}..HEAD --oneline
  - Move current examples that pin the previous version; leave history alone.
EOF
