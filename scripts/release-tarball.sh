#!/usr/bin/env bash
# Build one Linux release tarball.
#
# Usage: scripts/release-tarball.sh BIN_DIR OUTPUT
#   BIN_DIR holds the release builds of prefixd and prefixdctl.
#
# The archive holds prefixd, prefixdctl, LICENSE and systemd/ copied from
# dist/systemd with the same tree. Programs are 0755, units and LICENSE are
# 0644, directories are 0755, and ownership is numeric root, independent of
# the build machine.
set -euo pipefail

bins="${1:?usage: scripts/release-tarball.sh BIN_DIR OUTPUT}"
out="${2:?usage: scripts/release-tarball.sh BIN_DIR OUTPUT}"
root="$(cd "$(dirname "$0")/.." && pwd)"
units="$root/dist/systemd"
for path in \
    "$units/prefixd.service" \
    "$units/prefixd.service.d/gobgp.conf" \
    "$units/rustbgpd.service.d/prefixd.conf"; do
    [ -f "$path" ] || {
        echo "missing release unit: ${path#"$root/"}" >&2
        exit 1
    }
done
for program in prefixd prefixdctl; do
    [ -x "$bins/$program" ] || {
        echo "missing release program: $bins/$program" >&2
        exit 1
    }
done
[ -f "$root/LICENSE" ] || {
    echo "missing $root/LICENSE" >&2
    exit 1
}

staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
install -m 0755 "$bins/prefixd" "$bins/prefixdctl" "$staging/"
install -m 0644 "$root/LICENSE" "$staging/LICENSE"
cp -R "$units" "$staging/systemd"
find "$staging/systemd" -type d -exec chmod 0755 {} +
find "$staging/systemd" -type f -exec chmod 0644 {} +

mkdir -p "$(dirname "$out")"
tar -C "$staging" --owner=0 --group=0 --numeric-owner --sort=name \
    -czf "$out" prefixd prefixdctl LICENSE systemd
