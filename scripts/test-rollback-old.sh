#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

tag=v0.29.1
target_dir="${CARGO_TARGET_DIR:-$root/target}/rollback-old"
if [[ $target_dir != /* ]]; then
    target_dir="$root/$target_dir"
fi
binary="$target_dir/debug/prefixd"
build_only=0
for arg in "$@"; do
    case "$arg" in
        --build-only) build_only=1 ;;
        *)
            echo "usage: $0 [--build-only]" >&2
            exit 2
            ;;
    esac
done

commit="$(git rev-parse --verify "refs/tags/$tag^{commit}")"
source_dir="$(mktemp -d "${TMPDIR:-/tmp}/prefixd-rollback-old.XXXXXX")"
trap 'rm -rf "$source_dir"' EXIT
git archive "$commit" | tar -x -C "$source_dir"
for migration in "$source_dir"/migrations/*.sql; do
    cmp "$migration" "migrations/${migration##*/}"
done
(
    cd "$source_dir"
    CARGO_TARGET_DIR="$target_dir" CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 \
        cargo build --locked --bin prefixd
)
if [ ! -x "$binary" ]; then
    echo "old prefixd binary was not built at $binary" >&2
    exit 1
fi
if [ "$build_only" = 1 ]; then
    printf '%s\n' "$binary"
    exit 0
fi

PREFIXD_ROLLBACK_OLD_BIN="$binary" \
    cargo test --locked --all-features --test integration_rollback \
    -- --ignored --test-threads=1 --nocapture rollback_old
