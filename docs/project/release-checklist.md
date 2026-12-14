# Release checklist

Follow this page for every prefixd release. A release publishes:

- the `prefixd` and `prefixd-dashboard` images on `ghcr.io/lance0`, tagged
  `X.Y.Z` and `X.Y`, each one index for linux/amd64 and linux/arm64;
- a Linux amd64 tarball and a Linux arm64 tarball, each holding `prefixd` and
  `prefixdctl`;
- a CycloneDX SBOM;
- `SHA256SUMS` and the image index digests;
- `prefixd-release-manifest.json` and its Sigstore bundle, signed by that
  release workflow.

Releases through v0.29.1 are amd64 only and predate the signed manifest. They
are not treated as signed, and the install contract has no unsigned fallback
for them.

The release starts automatically once the release PR merges and `ci.yml` passes
on the `main` commit that sets a new Cargo.toml version. The
[release workflow](../../.github/workflows/release.yml) requires the latest CI
and Interop push runs on that exact commit to pass before it tags `vX.Y.Z` and
publishes the GitHub Release as `github-actions[bot]`. Merging the
release PR is the approval; there is no tag push or draft to publish by hand.

Never force-push `main`, move, delete or re-create a pushed tag, or overwrite a
release. If a tag can't release, fix forward with the next patch version.

## Steps

1. **Prepare.** From a clean, up-to-date `main` checkout on a new branch:

   ```bash
   just release-prepare X.Y.Z
   ```

   [`scripts/release-prepare.sh`](../../scripts/release-prepare.sh) sets the
   Cargo.toml version, runs `cargo update --workspace` for the controller and
   fuzz manifests, and checks that both Cargo.lock files changed only the
   `prefixd` entry. It rolls `## [Unreleased]` into
   `## [X.Y.Z] - <today, UTC>` under a fresh empty `## [Unreleased]`, moves the
   compare links at the end of the CHANGELOG and previews the release body. It
   refuses a dirty tree, a version that isn't greater than the current one, and
   an empty `[Unreleased]` section. It commits and pushes nothing. Then finish
   the manual items it prints; see [Version bump points](#version-bump-points).

2. **Release PR.** Open a PR titled `chore(release): prepare vX.Y.Z`. Its body
   records the [preconditions](#preconditions): `just gate`, the rustbgpd
   fixture pins and the upgrade proof, plus the release-notes preview. Review
   it like any other PR.

   Changes to `release.yml`, `release-install-contract.yml` or the
   `scripts/release-*` files land in their own PR first, never in the release
   PR. After that PR merges and its `main` CI and Interop pass,
   [dry-run](#dry-run) the release workflow on `main`.

   The release PR also adds `X.Y.Z` to
   [`release/upgrades.json`](../../release/upgrades.json) with every qualified
   source version. For each source, name the
   [upgrade guide](../how-to/upgrading.md) heading, the migration kind (`none`
   or `one_way`) and the source schema version. List only direct upgrades.
   The manifest job refuses an unlisted target, a missing guide heading,
   a superseded guide section, a migration kind that disagrees with the source
   schema, or a rustbgpd minimum that disagrees with the source. An omitted
   source is not qualified.

3. **Merge.** Merging is the release decision. When `ci.yml`'s push run on the
   merge commit succeeds, the release workflow starts from that run. Matching
   file contents on another commit don't count. If `main` advances before
   the release workflow starts, it refuses to sign an earlier commit and stops
   before tagging. Follow the tag recovery procedure for the verified commit.
   Watch it with
   `gh run list --workflow release.yml --limit 3` and
   `gh run watch <run-id> --exit-status`. `binaries` and `images` run side by
   side, each on a native runner per architecture. Every other job needs the
   ones before it:
   - `verify` resolves the tag from the Cargo version at the merge commit. It
     stops quietly if that commit didn't change the version, the tag already
     exists or the CHANGELOG has no dated section. Otherwise it runs
     `scripts/release-check.sh`: the tag equals the Cargo version, the commit
     is on `main` and its latest `ci.yml` and `interop.yml` push runs succeeded.
     Missing, pending, failed, canceled and skipped runs refuse publication;
     a successful run from another commit does not count. It also refuses a
     version that already has a release, then extracts the notes.
   - `binaries` builds on Debian 12 (glibc 2.36) and produces each
     architecture's tarball and checksums, and the SBOM.
   - `images` builds each image for each architecture, smoke-tests it, then
     pushes it by digest with no image tag.
   - `tag` checks that both image indexes would contain exactly linux/amd64
     and linux/arm64 before creating the annotated `vX.Y.Z` tag on the merge
     commit. Both architectures' binaries and images must have passed.
   - `index` joins each image's two digests into one index, points `X.Y.Z` and
     `X.Y` at it and records the index digest. `latest` stays with ci.yml's
     `main` images.
   - `manifest` builds `prefixd-release-manifest.json` from
     `release/upgrades.json`, the digest records and the binary artifacts. It
     checks the tag resolves to the verified commit, that the images resolve to
     those digests with exactly linux/amd64 and linux/arm64, signs the manifest
     keylessly as this repository's release workflow at that commit, and
     verifies the signature before uploading it.
   - `release` publishes the GitHub Release. Its title is the tag, and its body
     is the CHANGELOG section, the digests, the manifest pointer and
     `SHA256SUMS`, then a compare link to the previous final release. A final
     release is marked latest unless a newer final release exists; an
     `X.Y.Z-rc.N` version is marked as a prerelease.
   - `install-contract` checks the published release; see step 4.

   A failure before `tag` creates no Git tag, image tag or release; it can
   leave untagged image digests in the registry, which nothing refers to. A
   failure at or after `tag` leaves
   the version spent. See [Stop or recover](#stop-or-recover) for both.

4. **Verify.** The release has a signed
   [release manifest](../reference/release-manifest.md) binding the tag and
   source commit to both image digests and platforms. Follow the
   [operator verification procedure](../reference/release-manifest.md#verify-a-release).

   The [install contract](../../.github/workflows/release-install-contract.yml)
   runs as the last job of the release run. On a native runner for each
   architecture it runs `scripts/release-install-contract.sh`, which checks:
   - the manifest has a valid signature from this repository's release
     workflow at the tag commit, and each tarball and the SBOM match the
     digest in the signed manifest;
   - `SHA256SUMS` covers both tarballs, the SBOM, manifest and signature bundle;
   - that architecture's tarball binaries run and report `X.Y.Z`;
   - the SBOM is CycloneDX;
   - both images resolve by their exact `X.Y.Z` tag to the recorded index
     digests, hold exactly linux/amd64 and linux/arm64, and pass the image
     smoke test on that runner.

   If it didn't run, or after any rerun, start it by hand:

   ```bash
   gh workflow run release-install-contract.yml -f tag=vX.Y.Z
   ```

   For an older patch or an amd64-only release, see
   [Archived releases](#archived-releases).

## Archived releases

The install contract checks the exact `X.Y.Z` tag, never the moving `X.Y`
alias. Releases through v0.29.1 have no signed manifest, so the current
install contract refuses them. For such a release, verify the assets it
shipped with and compare the full `X.Y.Z` tag with its recorded digest. For
example, on an amd64 host with `gh`, Docker Buildx and `jq`, run this from the
repository root for releases that include `image-digests.txt`:

```bash
(
  set -euo pipefail
  version=0.29.0
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  gh release download "v$version" --dir "$work"
  (cd "$work" && sha256sum --check --strict SHA256SUMS)
  for image in prefixd prefixd-dashboard; do
    repo="ghcr.io/lance0/$image"
    digest=$(docker buildx imagetools inspect "$repo:$version" --format '{{json .Manifest}}' | jq -er .digest)
    grep -Fx "$repo $digest" "$work/image-digests.txt"
    docker pull "$repo@$digest"
    scripts/release-smoke-image.sh "$image" "$repo@$digest" "$version"
  done
)
```

Older releases without a digest file have no such check. Use the checksums
and installation instructions that shipped with that release.

## Stop or recover

- **Before merge**, nothing has happened; close or fix the PR.
- **Interop is still running when CI starts the release:** verification fails
  before tagging. Once the latest CI and Interop push runs pass on that exact
  commit, rerun the failed release jobs with `gh run rerun <run-id> --failed`.
  A failed Interop run, including its FastNetMon lane, blocks publication.
- **To stop a release in flight**, cancel the release run before its `tag` job
  (`gh run cancel <run-id>`). Until then there is no Git tag and no image tag
  has moved. Don't cancel after `tag`: the tag exists and the version is spent.
- **A transient failure** (registry, runner, network): rerun the failed jobs
  with `gh run rerun <run-id> --failed`. The rerun keeps the verified tag and
  commit. Rerunning `index` joins the digests that `images` already pushed. A
  failed `images` leg rebuilds only its own architecture. Don't use
  "Re-run all jobs": `verify` sees the existing tag and stops.
- **A bad release or a failure that a rerun can't fix:** don't re-tag, delete
  the tag or edit published assets. Fix forward: land the fix and release the
  next patch version through a new release PR. Say what went wrong in its
  CHANGELOG section.
- **If CI fails on the release commit,** rerun the failed CI jobs if the
  failure is transient; a passing rerun starts the release. If the release
  commit itself is broken, land the fix and then release a new version. Only
  the commit that sets a version can tag itself. To release an existing later
  commit instead, the owner can push the tag by hand:

  ```bash
  git tag -a vX.Y.Z -m "vX.Y.Z" <sha>
  git push origin vX.Y.Z
  ```

  A pushed tag runs the same workflow and checks: that commit must carry the
  version, be on `main` and have passed the latest CI and Interop push runs.

## Dry run

Dispatch the release workflow on `main` for a dry run:

```bash
gh workflow run release.yml --ref main
```

The dry run builds and smoke-tests the current version on both architectures.
It checks the release assets and assembles the body without tagging or
publishing a release. The manifest job signs synthetic assets with a
manual-dispatch certificate and records the test signature in Sigstore's
transparency log. It verifies the signature, then checks that a changed
workflow, repository or payload fails verification and that the production
verifier refuses the dispatch certificate.
No production release uses a manual-dispatch signature. Only a real release
exercises verification against published image indexes and downloaded assets.
The main commit needs passing CI and Interop push runs.

## Preconditions

Check these on the release candidate before opening the release PR:

- [ ] `just gate` passes. It runs formatting, the alert rule tests, both Clippy
      and test feature sets, MSRV, the release build, the dashboard checks,
      advisories, cargo-deny and the speaker fixtures. Record the command and
      its result in the release PR.
- [ ] All rustbgpd fixture pins pass. `just gate` runs them through
      `just speakers`. To rerun them alone:

      ```bash
      PREFIXD_RUSTBGPD_TEST_VERSION=0.83.0 scripts/test-rustbgpd.sh
      PREFIXD_RUSTBGPD_TEST_VERSION=0.86.0 scripts/test-rustbgpd.sh
      PREFIXD_RUSTBGPD_TEST_VERSION=0.87.0 scripts/test-rustbgpd.sh
      ```

      Use the pins in ci.yml's `rustbgpd` matrix if they have moved.
- [ ] The arm64 legs of `ci.yml` pass on `main`: the all-features Rust suite and
      one Compose quickstart on the `rustbgpd` profile. Pull requests don't run
      them, and `just gate` covers only the host's architecture. A failure there
      blocks the release.
- [ ] Interop, including the FastNetMon lane, passes on the release candidate.
      Record its run URL and commit. After merge, the release gate also requires
      a successful Interop push run on the exact release commit.
- [ ] The [Compose quickstart](../tutorials/quickstart.md) succeeds on a fresh,
      isolated stack for each speaker profile, `rustbgpd` and `gobgp`, using the
      candidate controller and dashboard images. Verify first-Admin creation,
      scoped-token bootstrap and readiness. Record the profile, image identities
      and results; `just gate` does not run these stacks.
- [ ] Browser smoke passes against the candidate controller and dashboard.
      In **Administration → API tokens**, create and revoke a scoped token as
      an Admin. Open **Mitigate now**, submit the manual FlowSpec
      form, and confirm the mitigation records the signed-in operator as actor.
      Withdraw it through the confirmation flow and inspect the audit record.
      Record these browser results separately from the dashboard unit tests
      and build in `just gate`.
- [ ] The upgrade proof passes. Upgrade from the previous release tag to the
      candidate with a real previous-release database. Build that database
      from the tag; it should hold active manual and detector mitigations and a
      withdrawn one. Follow the [upgrade guide](../how-to/upgrading.md) as
      written. Record the outcome in the release PR:
      - migrations apply;
      - any required adoption step runs once;
      - authenticated health is healthy;
      - the first reconciliation succeeds; leased-rule startup re-adds count in
        `prefixd_lease_readds_total`, and
        `prefixd_reconciliation_repairs_total` stays 0;
      - the same mitigation IDs stay active, with pending withdrawal operations
        retaining their original rule, actor, reason and operation ID;
      - retained speaker rules keep their payload, owner and lease generation,
        and foreign rules are neither changed nor renewed;
      - for leased rules, the first confirmed lease extension finishes before
        the previous lease deadline, measured from the actual remaining lease
        at controller stop, with observation gaps stated.

      The guide must have a section for this version pair.
- [ ] Known limitations are reviewed and stated in the release notes.
- [ ] [`release/upgrades.json`](../../release/upgrades.json) has an entry for
      `X.Y.Z` and names every source version the upgrade proof covers, with
      the correct guide anchor, migration kind and source schema version.
      An omitted source is not qualified and does not block the
      release; an unlisted target or a stale guide/migration fact does.

## CHANGELOG section

`just release-prepare` rolls the section;
[`scripts/release-notes.py`](../../scripts/release-notes.py) extracts it as
the release body. The workflow fails closed, or doesn't tag, when the section
is missing, undated or empty.

- [ ] The heading reads `## [X.Y.Z] - YYYY-MM-DD`, with no leading `v`. The
      date is the UTC day `release-prepare` ran; correct it if the PR merges
      on a later day.
- [ ] An optional short summary paragraph may open the section, before the
      first `###` group. It leads the release body.
- [ ] Keep the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) groups
      already in use: `### Upgrade notes` first when an upgrade needs operator
      action, then `Known limitations`, `Security`, `Added`, `Changed` and
      `Fixed`. Omit empty groups.
      Upgrade notes link the matching [upgrade guide](../how-to/upgrading.md)
      section.
- [ ] Review `git log vPREV..HEAD --oneline`. List every user- or
      operator-visible change under the new version and none under an older
      one. Changes to configuration, API JSON, WebSocket messages, CLI output,
      metrics and log fields need an entry.
- [ ] Preview the release body: `scripts/release-notes.py X.Y.Z`. It joins
      hard-wrapped lines, because GitHub renders each newline as a line break.

## Version bump points

`just release-prepare` covers the first two; the rest stay manual.

- [ ] `Cargo.toml` `[package] version` is `X.Y.Z`.
- [ ] `git diff -- Cargo.lock fuzz/Cargo.lock` changes only the `prefixd`
      package version in each lockfile. The locked scheduled fuzz smoke must
      still resolve after the bump.
- [ ] The README **Status** line names the new release and is accurate.
- [ ] The [upgrade guide](../how-to/upgrading.md) has a section for the
      previous release → `X.Y.Z`.
- [ ] The `release/upgrades.json` target for `X.Y.Z` references that section's
      anchor and records whether each qualified transition migrates the
      database.
- [ ] The OpenAPI document at `/openapi.json` reports `info.version` `X.Y.Z`.
      It must take that version from Cargo (`CARGO_PKG_VERSION`), not a
      literal in `src/api/openapi.rs`.
- [ ] `prefixdctl --version` and the health endpoints' `version` field already
      come from Cargo; spot-check one.
- [ ] Search for the previous version in current examples, such as pinned
      images in the upgrade and deployment guides, and move only current ones.
      Leave historical records unchanged.
