#!/usr/bin/env bash
# Check that a GitHub Release's published artifacts install and start.
#
# Usage: scripts/release-install-contract.sh vX.Y.Z [ASSET_DIR]
#   Without ASSET_DIR, downloads the published release's assets with gh.
#   Run it once on a native runner of each architecture: the binaries and images
#   it starts are this machine's.
#
# Checks:
#   - the release has a signed prefixd-release-manifest.json and its Sigstore
#     bundle; there is no unsigned path and no fallback for older releases;
#   - the tag resolves to the manifest's source commit, the signature names this
#     repository's reviewed release workflow at that commit, and the manifest is
#     structurally valid;
#   - every tarball and the SBOM match the digest in the signed manifest, and
#     SHA256SUMS covers and verifies every asset except itself and
#     image-digests.txt;
#   - both architectures' tarballs exist. A release before arm64 artifacts fails
#     here; see the release checklist for archived releases;
#   - this architecture's prefixd and prefixdctl run and report the release version;
#   - from v0.30.1 on, the tarball's systemd/ units equal dist/systemd at the tag;
#   - the SBOM is CycloneDX JSON;
#   - each image in the signed manifest resolves by its X.Y.Z tag to the recorded
#     index digest, that digest is an index of exactly linux/amd64 and
#     linux/arm64, image-digests.txt repeats those exact digests, and this
#     architecture's image passes scripts/release-smoke-image.sh.
set -euo pipefail

fail() {
    echo "::error::$*" >&2
    exit 1
}

tag="${1:?usage: scripts/release-install-contract.sh vX.Y.Z [ASSET_DIR]}"
version="${tag#v}"
case "$(uname -m)" in
x86_64) arch=amd64 ;;
aarch64) arch=arm64 ;;
*) fail "no release artifacts for $(uname -m)" ;;
esac
scripts="$(cd "$(dirname "$0")" && pwd)"
smoke="$scripts/release-smoke-image.sh"
manifest_tool="$scripts/release-manifest.py"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

dir="${2:-}"
if [ -z "$dir" ]; then
    dir="$work/assets"
    gh release download "$tag" --repo lance0/prefixd --dir "$dir"
fi
cd "$dir"

for a in amd64 arm64; do
    [ -f "prefixd-linux-$a.tar.gz" ] ||
        fail "$tag has no prefixd-linux-$a.tar.gz. Releases through v0.29.1 are amd64 only; see Archived releases in docs/project/release-checklist.md"
done
[ -f prefixd-release-manifest.json ] ||
    fail "$tag has no prefixd-release-manifest.json; unsigned releases are not accepted"
[ -s prefixd-release-manifest.sigstore.json ] ||
    fail "$tag has no Sigstore bundle; unsigned releases are not accepted"

repo=lance0/prefixd
commit="$(gh api "repos/$repo/commits/refs/tags/$tag" --jq .sha)" ||
    fail "cannot resolve $tag to a commit in $repo"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "$tag resolved to an invalid commit '$commit'"
"$manifest_tool" verify-release \
    --manifest prefixd-release-manifest.json \
    --bundle prefixd-release-manifest.sigstore.json \
    --tag "$tag" --version "$version" --commit "$commit" --assets . \
    --check-registry
echo "ok: signed release manifest and registry digests"

# verify-release has already checked each signed asset against SHA256SUMS.
# Refuse extra files too, before extracting or running anything.
shopt -s dotglob
for f in *; do
    case "$f" in
        SHA256SUMS | image-digests.txt | prefixd-release-manifest.json | prefixd-release-manifest.sigstore.json | \
        prefixd-linux-amd64.tar.gz | prefixd-linux-arm64.tar.gz | prefixd-sbom.cdx.json) ;;
        *) fail "unexpected release asset: $f" ;;
    esac
done

mkdir "$work/bin"
tar -xzf "prefixd-linux-$arch.tar.gz" -C "$work/bin"
reported="$("$work/bin/prefixdctl" --version)"
[ "$reported" = "prefixdctl $version" ] || fail "tarball prefixdctl reports '$reported'"
reported="$("$work/bin/prefixd" --version)"
[ "$reported" = "prefixd $version" ] || fail "tarball prefixd reports '$reported'"
echo "ok: $arch tarball binaries run"

# Releases through v0.30.0 predate the units in the tarball.
has_units() {
    local major minor patch _
    IFS=. read -r major minor patch _ <<<"${1%%-*}"
    [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ && "$patch" =~ ^[0-9]+$ ]] || return 1
    if [ "$major" -gt 0 ] || [ "$minor" -gt 30 ]; then
        return 0
    fi
    [ "$minor" -eq 30 ] && [ "$patch" -gt 0 ]
}
if has_units "$version"; then
    [ -d "$work/bin/systemd" ] ||
        fail "$tag $arch tarball has no systemd/ units; releases after v0.30.0 ship them"
    expected="$work/units"
    mkdir -p "$expected"
    tree="$(gh api "repos/$repo/git/trees/$commit?recursive=1" \
        --jq '.tree[] | select(.type == "blob" and (.path | startswith("dist/systemd/"))) | [.path, .sha] | @tsv')" ||
        fail "cannot read dist/systemd from $repo at $tag"
    [ -n "$tree" ] || fail "$tag has no dist/systemd units in the tag"
    while IFS=$'\t' read -r path sha; do
        [ -n "$path" ] || continue
        rel="${path#dist/systemd/}"
        mkdir -p "$expected/$(dirname "$rel")"
        gh api "repos/$repo/git/blobs/$sha" \
            -H "Accept: application/vnd.github.raw" >"$expected/$rel" ||
            fail "cannot read $path from $repo at $tag"
    done <<<"$tree"
    diff -r "$expected" "$work/bin/systemd" >/dev/null ||
        fail "$tag $arch tarball systemd/ units differ from dist/systemd at the tag"
    echo "ok: $arch tarball units match $tag"
fi

jq -e '.bomFormat == "CycloneDX"' prefixd-sbom.cdx.json >/dev/null || fail "prefixd-sbom.cdx.json is not CycloneDX"
echo "ok: SBOM is CycloneDX"

for role in controller dashboard; do
    image=$(jq -er --arg role "$role" '.images[$role] | .repository + "@" + .index_digest' prefixd-release-manifest.json)
    docker pull --quiet "$image" >/dev/null
    name=${image%@*}
    "$smoke" "${name##*/}" "$image" "$version" "$commit"
done
echo "ok: $tag release install contract on $arch"
