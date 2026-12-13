#!/usr/bin/env bash
# Check that a GitHub Release's published artifacts install and start.
#
# Usage: scripts/release-install-contract.sh vX.Y.Z [ASSET_DIR]
#   Without ASSET_DIR, downloads the published release's assets with gh.
#   Run it once on a native runner of each architecture: the binaries and images
#   it starts are this machine's.
#
# Checks:
#   - SHA256SUMS verifies, and lists every asset except itself and image-digests.txt;
#   - both architectures' tarballs exist. A release before arm64 artifacts fails
#     here; run the contract from its own tag instead;
#   - this architecture's prefixd and prefixdctl run and report the release version;
#   - the SBOM is CycloneDX JSON;
#   - each image in image-digests.txt resolves to the recorded digest by its
#     X.Y.Z tag and, for a final release, its X.Y tag; that digest is an index
#     of exactly linux/amd64 and linux/arm64, and this architecture's image
#     passes scripts/release-smoke-image.sh.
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
smoke="$(cd "$(dirname "$0")" && pwd)/release-smoke-image.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

dir="${2:-}"
if [ -z "$dir" ]; then
    dir="$work/assets"
    gh release download "$tag" --dir "$dir"
fi
cd "$dir"

for a in amd64 arm64; do
    [ -f "prefixd-linux-$a.tar.gz" ] ||
        fail "$tag has no prefixd-linux-$a.tar.gz. Releases up to v0.29.0 are amd64 only; check one with its own contract: gh workflow run release-install-contract.yml --ref $tag -f tag=$tag"
done
sha256sum --check --strict SHA256SUMS
for f in *; do
    case "$f" in SHA256SUMS | image-digests.txt) continue ;; esac
    awk -v f="$f" '$2 == f { found = 1 } END { exit !found }' SHA256SUMS ||
        fail "$f is not covered by SHA256SUMS"
done
echo "ok: SHA256SUMS covers and verifies every asset"

mkdir "$work/bin"
tar -xzf "prefixd-linux-$arch.tar.gz" -C "$work/bin"
reported="$("$work/bin/prefixdctl" --version)"
[ "$reported" = "prefixdctl $version" ] || fail "tarball prefixdctl reports '$reported'"
reported="$("$work/bin/prefixd" --version)"
[ "$reported" = "prefixd $version" ] || fail "tarball prefixd reports '$reported'"
echo "ok: $arch tarball binaries run"

jq -e '.bomFormat == "CycloneDX"' prefixd-sbom.cdx.json >/dev/null || fail "prefixd-sbom.cdx.json is not CycloneDX"
echo "ok: SBOM is CycloneDX"

tags=("$version")
[[ "$version" == *-* ]] || tags+=("${version%.*}")
images=0
while read -r repo digest; do
    [ -n "$repo" ] || continue
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "bad digest '$digest' for $repo"
    for t in "${tags[@]}"; do
        got="$(docker buildx imagetools inspect "$repo:$t" --format '{{json .Manifest}}' | jq -r .digest)"
        [ "$got" = "$digest" ] || fail "$repo:$t is $got, release records $digest"
    done
    # An attestation manifest's platform is unknown/unknown.
    platforms="$(docker buildx imagetools inspect "$repo@$digest" --raw |
        jq -r '[.manifests[]?.platform | "\(.os)/\(.architecture)" | select(. != "unknown/unknown")] | sort | join(" ")')"
    [ "$platforms" = "linux/amd64 linux/arm64" ] ||
        fail "$repo@$digest holds '$platforms', expected 'linux/amd64 linux/arm64'"
    docker pull --quiet "$repo@$digest" >/dev/null
    "$smoke" "${repo##*/}" "$repo@$digest" "$version"
    images=$((images + 1))
done <image-digests.txt
[ "$images" -eq 2 ] || fail "image-digests.txt lists $images images, expected 2"
echo "ok: $tag release install contract on $arch"
