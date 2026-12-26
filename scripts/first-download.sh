#!/bin/sh
# Run in a trusted, writable Linux directory: sh first-download.sh v0.31.1
set -eu
umask 077
fail() { echo "not verified: $*" >&2; exit 1; }
[ "$#" = 1 ] || fail 'usage: first-download.sh vX.Y.Z'
nl=$(printf '\n_'); nl=${nl%_}
here=$(pwd -P; printf x); here=${here%?}; here=${here%?}
case $here in *:*|*"$nl"*) fail 'use a directory without colons or newlines' ;; esac
case $(uname -s):$(uname -m) in
    Linux:x86_64) arch=amd64 ;;
    Linux:aarch64) arch=arm64 ;;
    *) fail 'needs Linux on x86_64 or arm64' ;;
esac
for tool in jq curl sha256sum tar mktemp chmod ln env uname timeout id; do
    command -v "$tool" >/dev/null || fail "missing $tool"
done
jq -en --arg t "$1" '$t | test("^v[0-9]+\\.[0-9]+\\.[0-9]+\\z")' >/dev/null ||
    fail 'expected a release tag such as v0.31.1'
[ ! -e prefixdctl ] && [ ! -L prefixdctl ] || fail 'move the existing prefixdctl first'
# Stage beside the destination so the final hard link cannot replace a file.
dir=$(mktemp -d "$here/.prefixd.XXXXXXXX")
trap 'rm -rf "$dir"' EXIT
trap 'exit 1' HUP INT TERM
tag=$1
archive=prefixd-linux-$arch.tar.gz
manifest=$dir/prefixd-release-manifest.json
bundle=$dir/prefixd-release-manifest.sigstore.json
image=ghcr.io/sigstore/cosign/cosign@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769
if command -v cosign >/dev/null; then
    verifier() {
        set -- cosign "$@"
        [ -z "${SSL_CERT_DIR-}" ] || set -- SSL_CERT_DIR="$SSL_CERT_DIR" "$@"
        [ -z "${SSL_CERT_FILE-}" ] || set -- SSL_CERT_FILE="$SSL_CERT_FILE" "$@"
        set -- PATH="$PATH" HOME="$dir" "$@"
        timeout 300 env -i "$@"
    }
else
    verifier() {
        timeout 300 env -i PATH="$PATH" DOCKER_CONFIG="$dir" docker run --rm --read-only \
            --user "$(id -u):$(id -g)" --cap-drop=ALL --security-opt=no-new-privileges \
            -e HOME="$dir" -v "$dir:$dir" "$image" "$@"
    }
fi
version=$(verifier version --json) || fail 'cannot run cosign'
printf '%s\n' "$version" | jq -e '.gitVersion == "v3.1.6"' >/dev/null || fail 'need cosign 3.1.6'
for file in "${manifest##*/}" "${bundle##*/}"; do
    curl -qfsSL --noproxy '*' --proto '=https' --max-time 300 -o "$dir/$file" \
        "https://github.com/lance0/prefixd/releases/download/$tag/$file" || fail "$file download failed"
done
commit=$(jq -esr --arg tag "$tag" 'select(length == 1) | .[0] |
    select(.schema == "prefixd.release-manifest/v1" and .release.repository == "lance0/prefixd") |
    .release | select(.tag == $tag and .version == $tag[1:]) | .commit | select(test("^[0-9a-f]{40}\\z"))' \
    "$manifest") || fail 'wrong release'
verifier initialize || fail 'cannot load the Sigstore trust root; direct HTTPS access is needed'
verify() {
    verifier verify-blob --bundle "$bundle" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        --certificate-github-workflow-repository lance0/prefixd \
        --certificate-github-workflow-name Release \
        --certificate-github-workflow-sha "$commit" \
        --certificate-github-workflow-trigger "$1" \
        --certificate-github-workflow-ref "$2" \
        --certificate-identity "https://github.com/lance0/prefixd/.github/workflows/release.yml@$2" \
        "$manifest"
}
verify workflow_run refs/heads/main || verify push "refs/tags/$tag" || fail 'release signature'
curl -qfsSL --noproxy '*' --proto '=https' --max-time 300 -o "$dir/$archive" \
    "https://github.com/lance0/prefixd/releases/download/$tag/$archive" || fail "$archive download failed"
sha=$(sha256sum < "$dir/$archive")
jq -e --arg file "$archive" --arg sha "sha256:${sha%% *}" '.artifacts[$file] == $sha' \
    "$manifest" >/dev/null || fail "$archive checksum"
tar -xOzf "$dir/$archive" prefixdctl > "$dir/prefixdctl"
[ -s "$dir/prefixdctl" ] || fail 'empty prefixdctl'
chmod 755 "$dir/prefixdctl"; ln -T "$dir/prefixdctl" ./prefixdctl
