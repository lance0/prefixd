#!/usr/bin/env bash
# Nonpublishing dry run of the release manifest path for CI dispatch.
#
# Usage: scripts/release-manifest-dry-run.sh COMMIT
#
# Builds a throwaway manifest under a synthetic prerelease version, signs it
# keylessly with this workflow's GitHub OIDC identity, and verifies the same
# identity and workflow commit the real install contract pins. Each negative
# control must fail for its own policy reason, in the words of the pinned
# cosign; any other failure fails the dry run. It creates no tag or release.
# Sigstore records the test signature in its transparency log.
set -euo pipefail

commit="${1:?usage: scripts/release-manifest-dry-run.sh COMMIT}"
scripts="$(cd "$(dirname "$0")" && pwd)"
root="$(git rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

version=0.0.0-dryrun.1
tag="v$version"
mkdir "$work/assets"
for name in prefixd-linux-amd64.tar.gz prefixd-linux-arm64.tar.gz prefixd-sbom.cdx.json; do
    printf 'dry-run fixture: %s\n' "$name" >"$work/assets/$name"
done
jq --arg v "$version" '.releases = {($v): {upgrades: []}}' \
    "$root/release/upgrades.json" >"$work/policy.json"
printf '%s %s\n%s %s\n' \
    "ghcr.io/lance0/prefixd" "sha256:$(printf '1%.0s' {1..64})" \
    "ghcr.io/lance0/prefixd-dashboard" "sha256:$(printf '2%.0s' {1..64})" \
    >"$work/digests.txt"

"$scripts/release-manifest.py" generate \
    --version "$version" --tag "$tag" --commit "$commit" \
    --digests "$work/digests.txt" --policy "$work/policy.json" \
    --source-root "$root" --assets "$work/assets" \
    --out "$work/prefixd-release-manifest.json"
"$scripts/release-manifest.py" validate \
    --manifest "$work/prefixd-release-manifest.json" \
    --expected-version "$version" --expected-tag "$tag" \
    --expected-commit "$commit"
# Asks the real registry and GitHub about a version that neither has.
"$scripts/release-manifest.py" publish-images --check \
    --manifest "$work/prefixd-release-manifest.json"
"$scripts/release-manifest.py" sign \
    --manifest "$work/prefixd-release-manifest.json" \
    --bundle "$work/prefixd-release-manifest.sigstore.json"
manifest="$work/prefixd-release-manifest.json"
bundle="$work/prefixd-release-manifest.sigstore.json"
identity=https://github.com/lance0/prefixd/.github/workflows/release.yml@refs/heads/main
verify() {
    cosign verify-blob --bundle "$bundle" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        --certificate-identity "$1" --certificate-github-workflow-sha "$commit" \
        --certificate-github-workflow-repository lance0/prefixd \
        --certificate-github-workflow-name Release \
        --certificate-github-workflow-ref refs/heads/main \
        --certificate-github-workflow-trigger workflow_dispatch "$2"
}
refused() { # REASON COMMAND...
    local reason="$1" output
    shift
    if output="$("$@" 2>&1)"; then
        echo "accepted, expected refusal '$reason': $*" >&2
        exit 1
    fi
    if [[ "$output" != *"$reason"* ]]; then
        printf "failed without the refusal '%s':\n%s\n" "$reason" "$output" >&2
        exit 1
    fi
}
verify "$identity" "$manifest"
refused 'expected GithubWorkflowTrigger to be "workflow_run", got "workflow_dispatch"' \
    "$scripts/release-manifest.py" verify-signature \
    --manifest "$manifest" --bundle "$bundle" --tag "$tag" --commit "$commit"
for other in "${identity/release.yml/ci.yml}" "${identity/lance0/other}"; do
    refused "expected SAN value \"$other\"" verify "$other" "$manifest"
done
echo >>"$manifest"
refused "failed to verify signature" verify "$identity" "$manifest"
echo "dry run: verified the dispatch signature and refused all negative controls; no release published"
