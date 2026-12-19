# Release manifest

Signed releases publish these files next to the binaries and image digests:

- `prefixd-release-manifest.json`
- `prefixd-release-manifest.sigstore.json`

The manifest is the release identity. It binds the version, tag and source
commit to both image index digests, the supported platforms, the tarball and
SBOM digests, the rustbgpd minimum and every upgrade path qualified for that
release. The release workflow signs the manifest before it points a version tag
at the images, and before it creates the Git tag unless that tag was pushed by
hand. The Sigstore signature is the authenticity check; `SHA256SUMS` is an
offline convenience, not the trust root.

Releases through v0.29.1 predate the manifest. They are not treated as signed,
and there is no unsigned fallback for them. Use the procedure that shipped with
that release, or the [archived-release check](https://github.com/lance0/prefixd/blob/main/docs/project/release-checklist.md#archived-releases).

## Trust root

The manifest uses Sigstore keyless signing from the reviewed
[release workflow](https://github.com/lance0/prefixd/blob/main/.github/workflows/release.yml).
There is no long-lived signing key to distribute or rotate.

Verification pins all of these:

- the OIDC issuer `https://token.actions.githubusercontent.com`;
- the GitHub workflow repository `lance0/prefixd` and workflow name `Release`;
- the exact workflow identity, event and ref together. The identity is
  `https://github.com/lance0/prefixd/.github/workflows/release.yml@<ref>`, with
  event `workflow_run` on `refs/heads/main` or event `push` on the requested
  `refs/tags/vX.Y.Z`. Manual-dispatch signatures cannot authorize releases;
- the workflow commit claim, which must equal the release source commit and the
  commit the tag resolves to.

A signature from another repository, another workflow, another workflow commit
or an arbitrary Sigstore publisher is refused. Short-lived Fulcio certificates
expire; verification trusts the certificate's logged identity and timestamp, so
the release does not depend on the certificate still being current.

Changing the repository, workflow path or workflow name changes the trust root.
Do that only with a release-tooling change that updates this page and
`scripts/release-manifest.py`; do not reinterpret an old manifest under a new
identity. The cosign version is pinned in the release workflows, but the
verification identity does not depend on that pin.

## Schema

The current schema is `prefixd.release-manifest/v1`. Unknown schemas, unknown
fields and omitted required fields are refused. This example illustrates the
shape; its digests and version pair do not identify a release:

```json
{
  "schema": "prefixd.release-manifest/v1",
  "release": {
    "repository": "lance0/prefixd",
    "version": "0.30.0",
    "tag": "v0.30.0",
    "commit": "0123456789abcdef0123456789abcdef01234567",
    "channel": "stable"
  },
  "signing": {
    "kind": "sigstore-keyless",
    "issuer": "https://token.actions.githubusercontent.com",
    "repository": "lance0/prefixd",
    "workflow": ".github/workflows/release.yml"
  },
  "images": {
    "controller": {
      "repository": "ghcr.io/lance0/prefixd",
      "index_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    },
    "dashboard": {
      "repository": "ghcr.io/lance0/prefixd-dashboard",
      "index_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
    }
  },
  "platforms": ["linux/amd64", "linux/arm64"],
  "artifacts": {
    "prefixd-linux-amd64.tar.gz": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
    "prefixd-linux-arm64.tar.gz": "sha256:4444444444444444444444444444444444444444444444444444444444444444",
    "prefixd-sbom.cdx.json": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
  },
  "speaker": {
    "rustbgpd": {
      "minimum_version": "0.83.0",
      "qualified_versions": ["0.83.0", "0.86.0", "0.87.0"]
    }
  },
  "upgrades": [
    {
      "from": "0.29.1",
      "guide": "https://github.com/lance0/prefixd/blob/v0.30.0/docs/how-to/upgrading.md#v0291--0300",
      "migration": {
        "kind": "none",
        "schema_before": 27,
        "schema_after": 27
      }
    }
  ]
}
```

`upgrades` is authoritative. A source version that is not listed has no
qualified path, even if the version number is older. Each path carries its own
operator guide pinned to the release tag and its migration facts:

- `migration.kind` is `none` when the schema is unchanged, or `one_way` when
  startup applies a migration that cannot be rolled back without restoring the
  database.
- `schema_before` and `schema_after` are the database schema versions at each
  end of the transition.
- Each entry qualifies a direct upgrade. For a multi-step upgrade, verify
  each intermediate release and its transition separately.

An install tool must refuse a missing path, a mismatched migration kind, a
missing guide, an unsatisfied rustbgpd minimum or a platform the manifest does
not list.

## Verify a release

Use the verifier from a trusted checkout, not a script downloaded alongside
the candidate release. The commands need Python 3.11 or newer, `gh`, cosign 3.1.6 and
Docker Buildx. Supply the expected release tag independently of the manifest:

```bash
set -eu
tag=${1:?provide the expected release tag}
version=${tag#v}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gh release download "$tag" --repo lance0/prefixd --dir "$work"
commit=$(gh api "repos/lance0/prefixd/commits/refs/tags/$tag" --jq .sha)
scripts/release-manifest.py verify-release \
  --manifest "$work/prefixd-release-manifest.json" \
  --bundle "$work/prefixd-release-manifest.sigstore.json" \
  --tag "$tag" --version "$version" --commit "$commit" \
  --assets "$work" --check-registry
```

That verifies the signature, the tag-to-commit binding, every tarball and SBOM
digest, `image-digests.txt`, the exact `X.Y.Z` image tag digests and the
`linux/amd64 linux/arm64` index platforms.

For an upgrade, add `--from-version "$installed"` to `verify-release`, where
`installed` is the running prefixd version without the `v`. This refuses an
unlisted source, a downgrade or a replay of the installed release. A valid
signature alone says nothing about whether the release is newer than yours.

To check just the signature, expected tag and expected revision, without
checking artifacts or registry state. An older release's manifest is refused
even though its signature is valid:

```bash
scripts/release-manifest.py verify-signature \
  --manifest "$work/prefixd-release-manifest.json" \
  --bundle "$work/prefixd-release-manifest.sigstore.json" \
  --tag "$tag" --commit "$commit"
```

The [install contract](https://github.com/lance0/prefixd/blob/main/.github/workflows/release-install-contract.yml)
runs the full check on a native amd64 runner and a native arm64 runner as the
last release job. It never falls back to `SHA256SUMS` alone.

## Selecting an installation source

Install the controller and dashboard from the manifest:

```bash
for role in controller dashboard; do
  image=$(jq -er --arg role "$role" '.images[$role] | .repository + "@" + .index_digest' \
    "$work/prefixd-release-manifest.json")
  docker pull "$image"
done
```

Use `repository@index_digest` in the installation configuration as well. A
registry can move any tag, including `X.Y.Z`, after verification.
