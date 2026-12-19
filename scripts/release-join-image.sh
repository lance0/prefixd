#!/usr/bin/env bash
# Join one image's amd64 and arm64 builds, already pushed by digest, into one
# multi-arch index and move every TAG to it. ci.yml and release.yml both use it.
#
# Usage: scripts/release-join-image.sh REPOSITORY AMD64_DIGEST ARM64_DIGEST REPOSITORY:TAG...
#        scripts/release-join-image.sh --check-pair REGISTRY/OWNER DIGEST_DIRECTORY
#        scripts/release-join-image.sh --retag REPOSITORY INDEX_DIGEST REPOSITORY:TAG...
#
# --retag points every TAG at an existing index instead of joining one. Buildx
# copies a single index source byte for byte, so the digest can't change.
#
# No tag moves unless the joined index holds exactly linux/amd64 and
# linux/arm64. Each build's provenance attestation stays in the index. The last
# output line is "REPOSITORY INDEX_DIGEST", the form image-digests.txt records.
set -euo pipefail

fail() {
    echo "::error::$*" >&2
    exit 1
}

check_index() {
    local repo=$1 digest platforms
    sources=()
    for digest in "$2" "$3"; do
        [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "bad digest '$digest' for $repo"
        sources+=("$repo@$digest")
    done

    # An attestation manifest's platform is unknown/unknown.
    platforms="$(docker buildx imagetools create --dry-run "${sources[@]}" |
        jq -r '[.manifests[].platform | "\(.os)/\(.architecture)" | select(. != "unknown/unknown")] | sort | join(" ")')"
    [ "$platforms" = "linux/amd64 linux/arm64" ] ||
        fail "$repo would hold '$platforms', expected 'linux/amd64 linux/arm64'; no tag moved"
}

# Check both images without moving a tag.
if [ "${1:-}" = --check-pair ]; then
    [ "$#" -eq 3 ] || fail "usage: scripts/release-join-image.sh --check-pair REGISTRY/OWNER DIGEST_DIRECTORY"
    for image in prefixd prefixd-dashboard; do
        amd64=$(cat "$3/$image-amd64")
        arm64=$(cat "$3/$image-arm64")
        check_index "$2/$image" "$amd64" "$arm64"
    done
    exit 0
fi

index=""
if [ "${1:-}" = --retag ]; then
    [ "$#" -ge 4 ] || fail "usage: scripts/release-join-image.sh --retag REPOSITORY INDEX_DIGEST REPOSITORY:TAG..."
    repo="$2" index="$3"
    [[ "$index" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "bad digest '$index' for $repo"
    sources=("$repo@$index")
else
    [ "$#" -ge 4 ] || fail "usage: scripts/release-join-image.sh REPOSITORY AMD64_DIGEST ARM64_DIGEST REPOSITORY:TAG..."
    repo="$1"
    check_index "$repo" "$2" "$3"
fi
shift 3
tags=()
for t in "$@"; do
    [[ "$t" == "$repo:"?* ]] || fail "tag '$t' is not in $repo"
    tags+=(--tag "$t")
done

docker buildx imagetools create "${tags[@]}" "${sources[@]}" >&2

for t in "$@"; do
    got="$(docker buildx imagetools inspect "$t" --format '{{json .Manifest}}' | jq -r .digest)"
    [[ "$got" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "cannot read the digest of $t"
    [ "${index:=$got}" = "$got" ] || fail "$t is $got, expected $index"
done
echo "$repo $index"
