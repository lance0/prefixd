#!/usr/bin/env bash
# Join one image's amd64 and arm64 builds, already pushed by digest, into one
# multi-arch index and move every TAG to it. ci.yml and release.yml both use it.
#
# Usage: scripts/release-join-image.sh REPOSITORY AMD64_DIGEST ARM64_DIGEST REPOSITORY:TAG...
#
# No tag moves unless the joined index holds exactly linux/amd64 and
# linux/arm64. Each build's provenance attestation stays in the index. The last
# output line is "REPOSITORY INDEX_DIGEST", the form image-digests.txt records.
set -euo pipefail

fail() {
    echo "::error::$*" >&2
    exit 1
}

[ "$#" -ge 4 ] || fail "usage: scripts/release-join-image.sh REPOSITORY AMD64_DIGEST ARM64_DIGEST REPOSITORY:TAG..."
repo="$1"
sources=()
for digest in "$2" "$3"; do
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "bad digest '$digest' for $repo"
    sources+=("$repo@$digest")
done
shift 3
tags=()
for t in "$@"; do
    [[ "$t" == "$repo:"?* ]] || fail "tag '$t' is not in $repo"
    tags+=(--tag "$t")
done

# An attestation manifest's platform is unknown/unknown.
platforms="$(docker buildx imagetools create --dry-run "${sources[@]}" |
    jq -r '[.manifests[].platform | "\(.os)/\(.architecture)" | select(. != "unknown/unknown")] | sort | join(" ")')"
[ "$platforms" = "linux/amd64 linux/arm64" ] ||
    fail "$repo would hold '$platforms', expected 'linux/amd64 linux/arm64'; no tag moved"

docker buildx imagetools create "${tags[@]}" "${sources[@]}" >&2

index=""
for t in "$@"; do
    got="$(docker buildx imagetools inspect "$t" --format '{{json .Manifest}}' | jq -r .digest)"
    [[ "$got" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "cannot read the digest of $t"
    [ "${index:=$got}" = "$got" ] || fail "$t is $got, expected $index"
done
echo "$repo $index"
