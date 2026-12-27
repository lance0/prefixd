# Release checklist

Follow this page for every prefixd release. A release publishes:

- the `prefixd` and `prefixd-dashboard` images on `ghcr.io/lance0`, tagged
  `X.Y.Z` and `X.Y`, each one index for linux/amd64 and linux/arm64;
- a Linux amd64 tarball and a Linux arm64 tarball, each holding `prefixd`,
  `prefixdctl`, `LICENSE` and the systemd units under `systemd/` from v0.30.1 on;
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
and Interop push runs on that exact commit to pass. It builds, stages and signs
the release before it tags `vX.Y.Z`, moves the image tags and publishes the
GitHub Release as `github-actions[bot]`. Merging the release PR is the
approval; there is no tag push or draft to publish by hand.

Never force-push `main`, move, delete or re-create a pushed tag, or overwrite a
release. If a tag can't release, fix forward with the next patch version.

## Steps

1. **Prepare.** From a clean, up-to-date `main` checkout on a new branch:

   ```bash
   just release-prepare X.Y.Z
   ```

   [`scripts/release-prepare.sh`](../../scripts/release-prepare.sh) sets the
   Cargo.toml version, points both Compose application image defaults at
   `X.Y.Z`, runs `cargo update --workspace` for the controller and fuzz
   manifests, and checks that both Cargo.lock files changed only the
   `prefixd` entry. It merges the [changelog fragments](../../changelog.d/README.md)
   into `## [Unreleased]` and deletes them, then rolls that section into
   `## [X.Y.Z] - <today, UTC>` under a fresh empty `## [Unreleased]`, moves the
   compare links at the end of the CHANGELOG and previews the release body. It
   refuses a dirty tree, a version that isn't greater than the current one,
   Compose defaults that do not name the current version, and an empty
   `[Unreleased]` section. It commits and pushes nothing. Then finish
   the manual items it prints; see [Version bump points](#version-bump-points).

2. **Release PR.** Open a PR titled `chore(release): prepare vX.Y.Z`. Its body
   records the [preconditions](#preconditions): `just gate`, the
   recorded-release tests, the rustbgpd fixture pins and the upgrade proof, plus
   the release-notes preview. Review it like any other PR.

   Changes to `release.yml`, `release-install-contract.yml` or the
   `scripts/release-*` files land in their own PR first, never in the release
   PR. After that PR merges and its `main` CI and Interop pass,
   [dry-run](#dry-run) the release workflow on `main`.

   For each direct path in [`release/upgrades.json`](../../release/upgrades.json),
   check the [guide](../how-to/upgrading.md) heading `### vX.Y.Z → next` (use the
   target version for `next`), `migration.kind` (`none` or `one_way`), the source
   schema and `compose` (`images_only` or `files`). Cover every Upgrade notes
   anchor since that source in `points` or explain its omission in `not_shown`.

   CI checks the policy's schema, image repositories and rustbgpd minimum on
   every code change. It verifies every declared `unpublished` entry on every
   run, including when the upgrades list is empty or the Cargo.toml version is
   unchanged; a lookup failure refuses the check. An unchanged-version PR with
   no `unpublished` entries makes no network calls. When a PR changes the
   Cargo.toml version, it also qualifies the new version. It refuses a missing
   entry, a missing or
   superseded guide heading, a migration that disagrees with the source tag or
   is not a regular `NNN_name.sql` file with mode 100644, and a list that leaves
   out the previous release, which is the newest older final tag. An empty list
   states that the release qualifies no upgrade at all. If that older tag never
   published anything, see
   [A version that never published](#a-version-that-never-published).

   Commit first, then run the same check locally with:

   ```bash
   scripts/release-manifest.py qualify --version X.Y.Z
   ```

3. **Merge.** Merging is the release decision. When `ci.yml`'s push run on the
   merge commit succeeds, the release workflow starts from that run. Matching
   file contents on another commit don't count. If `main` advances before
   the release workflow starts, it refuses to sign an earlier commit and stops
   before building; see
   [Main advanced before the release started](#main-advanced-before-the-release-started).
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
     version that already has a release, qualifies the version against
     `release/upgrades.json`, then extracts the notes.
   - `binaries` builds on Debian 12 (glibc 2.36) and produces each
     architecture's tarball with the systemd units and its checksums, and the
     SBOM.
   - `images` builds each image for each architecture, smoke-tests it, then
     pushes it by digest with no image tag. The build stamps the release tag,
     so these images are a separate compile from ci.yml's `main` images of the
     same commit.
   - `index` joins each image's two digests into one index of exactly
     linux/amd64 and linux/arm64 under a `staging-<commit>` tag, because Buildx
     can't push an index without a tag, and records the index digest. The
     staging tag stays in the registry. It is not a release. It needs only the
     images, so it can finish while `binaries` is still running or has failed.
   - `manifest` builds `prefixd-release-manifest.json` from
     `release/upgrades.json`, the digest records and the binary artifacts. It
     checks both staged digests for the exact platforms and the version and
     revision labels, signs the manifest keylessly as this repository's release
     workflow at that commit, and verifies the signature before uploading it.
     For a pushed tag, it first checks that the tag still names that commit.
     Before signing, it also runs the `image-tags` checks without moving a tag.
   - `tag` creates the annotated `vX.Y.Z` tag on the merge commit and checks
     that it names the signed commit.
   - `image-tags` checks both repositories before it moves any tag. `X.Y.Z` must
     be absent or already name the signed digest, and a published GitHub Release
     must have this run's manifest. A failed lookup stops the job; it never
     counts as absent. The job then points `X.Y.Z` at the signed digests, and
     `X.Y` too unless it already names a newer patch. A prerelease moves only
     `X.Y.Z`. `latest` stays with ci.yml's `main` images.
   - `release` publishes the GitHub Release. Its title is the tag, and its body
     is the CHANGELOG section, the digests, the manifest pointer and
     `SHA256SUMS`, then a compare link to the previous final release. A final
     release is marked latest unless a newer published final release exists.
     A newer final release must be non-draft, have its prerelease flag clear,
     and have a `vX.Y.Z` tag with no prerelease suffix; tags without the leading
     `v` and tags with a prerelease suffix do not block latest even if the
     release's prerelease flag is clear. An `X.Y.Z-rc.N` version is marked as a
     prerelease.
   - `install-contract` checks the published release; see step 4.

   `image-tags` and `release` take one lock shared by every version, and decide
   about `X.Y` and latest while they hold it.

   On this automatic path, a failure before `tag` leaves no Git tag, version
   image tag or release. It can leave untagged image digests and
   `staging-<commit>` tags in the registry. Once `tag` creates the Git tag, the
   version is spent. See [Stop or recover](#stop-or-recover).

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
   - from v0.30.1 on, the tarball's `systemd/` units equal `dist/systemd` at the
     tag, and a tarball without them is refused; releases through v0.30.0 are
     exempt;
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
- **To stop an automatic release in flight**, cancel the release run before its
  `tag` job (`gh run cancel <run-id>`). Until then there is no Git tag and no
  version image tag has moved. Don't cancel after `tag`: the Git tag exists and
  the version is spent.
- **If CI fails on the release commit,** rerun the failed CI jobs if the
  failure is transient; a passing rerun starts the release, unless `main` has
  advanced. If the release commit itself is broken, land the fix and then
  release a new version.
- **A bad release:** don't re-tag, delete the tag or edit published assets. Fix
  forward: land the fix and release the next patch version through a new release
  PR. Say what went wrong in its CHANGELOG section.

### Main advanced before the release started

`verify` fails with `main advanced; cannot sign`. Nothing was built, pushed or
tagged. Don't rerun that release run: a rerun keeps the newer workflow commit
and is refused again. The later `main` commit doesn't change the version, so it
doesn't release either. Tag the original release commit by hand.

Set `sha` to the original release PR's merge commit, not the tip of `main`:

```bash
version=X.Y.Z
sha=<release PR merge commit>
git fetch origin --tags
git switch --detach "$sha"
scripts/release-check.sh "v$version" "$sha" &&
  scripts/release-manifest.py qualify --version "$version" &&
  git tag -a "v$version" -m "v$version" "$sha" &&
  git push origin "v$version"
```

`release-check.sh` confirms that the commit carries the version, is on `main`
and that its own latest CI and Interop push runs passed. `qualify` runs first
because a pushed tag can't be taken back. The pushed tag then follows
[Releases from a pushed tag](#releases-from-a-pushed-tag).

### The tag job failed

Creating the tag can fail before or after the tag exists. Ask for the commit it
names:

```bash
git ls-remote origin "refs/tags/vX.Y.Z^{}"
```

- **No output:** the tag doesn't exist. Follow
  [Automatic release failed before tagging](#automatic-release-failed-before-tagging).
- **The release commit:** the tag was created. Follow
  [Automatic release failed after tagging](#automatic-release-failed-after-tagging).
- **Another commit:** stop. Don't rerun, move or delete the tag. Release the
  next patch version.

### Automatic release failed before tagging

This covers a failure in `verify`, `binaries`, `images`, `index` or `manifest`,
including signing, and in `tag` before it created the tag, on a run that CI
started. There is no Git tag, no version image tag and no GitHub Release, so the
version is not spent. Resolve it promptly: `docker-compose.yml` on `main`
already defaults to the `X.Y.Z` images, which don't exist until the release
publishes them.

- **Transient** (registry, runner, Sigstore, network): rerun the failed jobs
  with `gh run rerun <run-id> --failed`. A failed `images` leg rebuilds only its
  own architecture, `index` joins the digests already pushed, and `manifest`
  signs again. "Re-run all jobs" is also safe here; it rebuilds everything.
- **The workflow, scripts or policy need a fix:** a rerun uses the same commit
  and fails again. Land the fix. It doesn't change the version, so it doesn't
  release itself. After its CI and Interop push runs pass, run the commands
  [above](#main-advanced-before-the-release-started) with `sha` set to the fix
  commit. Interop runs only for the paths in its push filter, which leave out
  documentation and `release/upgrades.json`. Without an Interop push run,
  `release-check.sh` refuses the commit; release the next patch version through
  a new release PR instead.

### Automatic release failed after tagging

This covers a failure in `tag` after it created the Git tag, `image-tags`,
`release` or `install-contract`. The version is spent. The manifest is signed,
so every step can finish from it. `image-tags` can leave only one of the two
repositories updated, and `release` can leave a draft.

- **Transient:** rerun the failed jobs with `gh run rerun <run-id> --failed`.
  Nothing is rebuilt or signed again. `tag` accepts the tag it already created
  if it names the signed commit, `image-tags` points the tags at the same signed
  digests, and `release` accepts a published release only with identical assets.
  If `release` reports a draft, delete the draft first. Don't use "Re-run all
  jobs": `verify` sees the existing tag and stops without finishing the release.
- **`image-tags` or `release` says the version already has other images, another
  manifest or other assets:** another run of the same commit got there first,
  for example after CI was rerun. Nothing was overwritten. Finish that other run
  and leave this one failed.
- **A newer version published in the meantime:** a rerun is still safe. It
  publishes only `X.Y.Z`; `X.Y` and the latest release stay with the newer one.
  Don't rerun a version that a later release lists as unpublished.
- **A rerun can't fix it:** leave the tag, and release the next patch version
  through a new release PR.

### Releases from a pushed tag

A tag pushed by hand runs the same jobs and checks, and its version image tags
also move only after signing. The differences:

- The version is spent when the tag is pushed. Canceling or failing before
  signing leaves the Git tag, but no version image tag or GitHub Release.
- Rerun only failed jobs, with `gh run rerun <run-id> --failed`, at any point.
  Never use "Re-run all jobs": `verify` doesn't stop at the existing tag on this
  path, so until the GitHub Release exists it rebuilds the release. If the first
  attempt already moved an image tag, the rebuilt digests are refused and that
  version can no longer finish.
- `image-tags` can leave only one repository updated and `release` can leave a
  draft here too. Rerun as [above](#automatic-release-failed-after-tagging).
- If a rerun can't fix it, leave the tag and release the next patch version.

### A version that never published

A spent tag counts as the previous release, so the next release must qualify an
upgrade from it. If the tag published nothing, nobody can run that version. Add
it to `release/upgrades.json` in the next release PR, with the reason, and list
the last release that shipped as the upgrade source:

```json
"unpublished": {
  "0.30.0": "The arm64 image failed its smoke test; the tag published nothing."
}
```

Every policy check and qualification verifies every declared `unpublished`
entry, even when the upgrade list is empty or the Cargo.toml version is
unchanged; the unchanged-version PR check makes no network calls when the list
is empty. It skips a version only after confirming that GitHub has no published
release for it and that neither image repository has its `X.Y.Z` tag. A failed
lookup refuses the check and never counts as unpublished. A version that
published even one image can have users, so it can't be listed: qualify the
upgrade from it, or use an empty list. The reviewer confirms the reason. After
the entry merges, don't rerun that version's release.

## Dry run

Dispatch the release workflow on `main` for a dry run:

```bash
gh workflow run release.yml --ref main
```

The dry run builds and smoke-tests the current version on both architectures.
It checks the release assets and assembles the body without tagging or
publishing a release. It runs the `image-tags` checks for a version that doesn't
exist, so it shows that GHCR and GitHub report absence as expected. The manifest
job signs synthetic assets with a manual-dispatch certificate and records the
test signature in Sigstore's transparency log. It verifies the signature, then
checks that a changed workflow, repository or payload fails verification and
that the production verifier refuses the dispatch certificate. Each refusal must
give its own policy reason; a tool or network error fails the dry run.
No production release uses a manual-dispatch signature. Only a real release
exercises verification against published image indexes and downloaded assets.
The main commit needs passing CI and Interop push runs.

## Preconditions

Check these on the release candidate before opening the release PR:

- [ ] `just gate` passes. It runs formatting, the alert rule tests, both Clippy
      and test feature sets, MSRV, the release build, the dashboard checks,
      advisories, cargo-deny and the speaker fixtures. Record the command and
      its result in the release PR.
- [ ] `just test-recorded-release` passes with cosign 3.1.6 on `PATH`. These six
      `prefixdctl update verify` tests are ignored by default, so `just gate`
      does not run them; CI runs them in the all-features `unit` job.
- [ ] `just next-version` passed on the last pull request before the release PR.
      CI runs it on every code change, so version-dependent tests fail there and
      not in the release PR.
- [ ] All rustbgpd fixture pins pass. `just gate` runs them through
      `just speakers`. To rerun them alone:

      ```bash
      PREFIXD_RUSTBGPD_TEST_VERSION=0.88.0 scripts/test-rustbgpd.sh
      PREFIXD_RUSTBGPD_TEST_VERSION=0.90.3 scripts/test-rustbgpd.sh
      PREFIXD_RUSTBGPD_TEST_VERSION=0.90.4 scripts/test-rustbgpd.sh
      ```

      Use the pins in ci.yml's `rustbgpd` matrix if they have moved.
- [ ] The arm64 legs of `ci.yml` pass on `main`: both parts of the all-features
      Rust suite and one Compose quickstart on the `rustbgpd` profile. Pull
      requests don't run them, and `just gate` covers only the host's
      architecture. A failure there blocks the release.
- [ ] Online `prefixdctl update verify` passes against a published release,
      including a live `cosign initialize`. PR CI checks verification only
      against a recorded trusted root. With cosign 3.1.6 on `PATH` and direct
      HTTPS access to GitHub and Sigstore, run:

      ```bash
      cargo test --locked --all-features --test integration_update_verify published_release -- --ignored
      ```

- [ ] Interop, including the FastNetMon lane, passes on the release candidate.
      Record its run URL and commit. After merge, the release gate also requires
      a successful Interop push run on the exact release commit.
- [ ] The [Compose quickstart](../tutorials/quickstart.md) succeeds on a fresh,
      isolated stack for each speaker profile, `rustbgpd` and `gobgp`, using the
      candidate controller and dashboard images. Verify first-Admin creation,
      scoped-token bootstrap and readiness. Record the profile, image identities
      and results; `just gate` does not run these stacks.
- [ ] Browser smoke passes against the candidate controller and dashboard.
      In **Settings → Access → API tokens**, create and revoke a scoped token as
      an Admin. Open **Add rule**, submit the form, and confirm the mitigation
      records the signed-in operator as actor. Withdraw it through the
      confirmation flow and inspect the audit record.
      Record these browser results separately from the dashboard unit tests
      and build in `just gate`.
- [ ] For every `images_only` source, run `scripts/test-update-apply.py` with the
      candidate controller and dashboard on PostgreSQL 16 and 18 before release.
      Build the debug host tools together with `cargo build --locked --features
      test-utils --bin prefixdctl --example update_sampler`.
      Record the sampled speaker inventory through first reconciliation, migration
      failure, repeated exits, stalled startup, post-ready failure and interruption
      results. Confirm the release binaries were built without `test-utils`.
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
- [ ] For a one-way migration, run the [restore drill](../how-to/upgrading.md#one-way-restore-drill)
      from the previous release to the candidate. Use a clean Linux checkout,
      the previous Git tag, local Docker, Python 3.11+ and the Rust build tools.
      For the first migration after 0.30.0:

      ```bash
      git fetch origin tag v0.30.0
      python3 scripts/test-restore-live.py v0.30.0
      ```

      Require a stopped pre-upgrade backup, successful candidate migration
      and restart, a used detector event ID, a token revocation and an active
      pause on the upgraded database. The older controller must refuse that
      schema and start cleanly on a separate restore. Require a mitigation
      active at backup and withdrawn after upgrade to return Active under the
      same ID. Verify that the revoked token works again, the pause is gone
      and replaying both the used and paused event IDs creates rules. **A
      skipped pause does not qualify a release that introduces pause.**
      Keep the logs privately, including failures. Record the date, command,
      commits, schemas, backup digest and results in the release record.
      This database drill does not replace the speaker upgrade proof above.
- [ ] Known limitations are reviewed and stated in the release notes.
- [ ] [`release/upgrades.json`](../../release/upgrades.json) has an entry for
      `X.Y.Z` and names every source version the upgrade proof covers, with
      the correct guide anchor, migration kind and source schema version.
      An omitted older source is not qualified and does not block the release.
      An unlisted target, a nonempty list without the previous release or a
      stale guide/migration fact does. Skip a previous tag only as
      [A version that never published](#a-version-that-never-published) says.

## CHANGELOG section

Notes collect as [fragments](../../changelog.d/README.md) in `changelog.d/`.
`just release-prepare` merges them into the section and rolls it; CI refuses a
release PR that leaves one behind. Edit the merged section in the release PR:
write the summary and group the upgrade notes.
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

`just release-prepare` covers the first three; the rest stay manual.

- [ ] `Cargo.toml` `[package] version` is `X.Y.Z`.
- [ ] `git diff -- Cargo.lock fuzz/Cargo.lock` changes only the `prefixd`
      package version in each lockfile. The locked scheduled fuzz smoke must
      still resolve after the bump.
- [ ] `docker-compose.yml` defaults both application images to `X.Y.Z`.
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
