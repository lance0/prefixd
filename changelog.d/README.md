# Changelog fragments

Pending release notes, one file per operator-visible change. A pull request adds
its note here instead of editing `[Unreleased]` in
[`CHANGELOG.md`](../CHANGELOG.md), so parallel branches don't conflict and a
branch older than a release can't slip its entry into the released section.
`just release-prepare` merges every fragment into `[Unreleased]`, after the
entries already there, deletes the files and rolls the section.

## Format

```markdown
### Fixed

- A hard-wrapped bullet in the style of `CHANGELOG.md`, with continuation
  lines indented by two spaces and a [link](../docs/reference/api.md) where it
  helps.
```

- Name the file `<category>-<short-slug>.md` in lowercase, for example
  `fixed-replay-gap.md`. File names set the order within a category.
- The first line is one category heading: `### Upgrade notes`,
  `### Known limitations`, `### Security`, `### Added`, `### Changed` or
  `### Fixed`. A change that needs two categories uses two files.
- Every other line is a `- ` bullet, a continuation line indented by two spaces,
  or blank.
- Write relative links from this directory, as `../docs/...`. Assembly drops the
  leading `../`; text in inline code stays as written.

## Rules

- Leave `[Unreleased]` alone in a pull request. Entries already there stay until
  the next release rolls them.
- A change that operators can't notice needs no fragment. No check asks for one.
- `scripts/assemble-changelog.py --check` runs in CI. It refuses a malformed
  fragment, a file that isn't one, a leftover merge marker, a bullet that is
  already in `[Unreleased]` or another fragment, and notes too long for a GitHub
  release.
- With `--base REF` it also refuses a changed section of a version that `REF`
  already has, and any fragment left over when the Cargo.toml version differs
  from `REF`. After merging main into a branch, run it with `--base origin/main`.
- To change the notes of a released version on purpose, name the version in a
  commit message of the pull request, as a trailer on the last lines:

  ```text
  Changelog-edit: 0.31.0
  ```
