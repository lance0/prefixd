# Contributing to prefixd

Thanks for your interest in contributing!

## Getting Started

### Prerequisites

- Rust 1.94+ (`rustup update stable`)
- Docker and Docker Compose
- PostgreSQL 16+ (tested on 16 and 18; or use Docker)
- protobuf compiler (`protoc`)
- `curl`, `jq`, `openssl` and Python 3.11+ for verification and integration helpers
- [just](https://just.systems/), `cargo-audit` and `cargo-deny`
- Bun 1.5.0 and native Node.js 26.12.0 for the dashboard
- [uv](https://docs.astral.sh/uv/) for `just python`, which runs the pinned ruff
- ShellCheck for `just shell`

CI checks the locked dependency graph on Linux with Rust 1.94.0, including
development dependencies, alongside the current stable tests and lints. To
repeat the minimum-compiler checks with that toolchain installed:

```bash
cargo +1.94.0 check --locked --bins --features bgp-rustbgpd
cargo +1.94.0 check --locked --all-targets --all-features
cargo +1.94.0 check --locked --no-default-features --bins
```

The production Docker builder pins Rust 1.99.1 and its image digest in
`Dockerfile`. That build toolchain is separate from the minimum supported compiler.

### Setup

```bash
# Clone
git clone https://github.com/lance0/prefixd.git
cd prefixd

# Build
cargo build --locked

# Run tests; Docker must be available for disposable PostgreSQL fixtures
cargo test --locked --features test-utils
```

For a running controller and dashboard, follow the
[rustbgpd quickstart](docs/tutorials/quickstart.md), including its separate
prebuilt-image and source-build commands. The Compose speaker RPC endpoints are
private to the selected profile; a host `cargo run` cannot use those example
addresses unchanged.

### Running Integration Tests

The speaker scripts create and clean up their own pinned Docker fixtures. They
do not use the Compose stack or an existing router lab. Run them from the
repository root with Docker available:

```bash
# Controller tests, including disposable PostgreSQL fixtures
cargo test --locked --features test-utils

# Released rustbgpd controller and receiving-peer fixtures
scripts/test-rustbgpd.sh

# GoBGP fixtures
scripts/test-gobgp.sh
```

---

## Development Workflow

### Local verification

Run `just gate` before opening a PR with substantive code changes. It runs
Rust and Python formatting, Python and shell lint, the Prometheus alert rules and their
promtool tests, the pinned rustbgpd proto
checksum, both locked Rust test and Clippy feature combinations,
minimum-compiler checks, the release build,
frozen dashboard install/types/tests/build, advisory checks and the owned GoBGP and
rustbgpd 0.88.0, 0.90.3 and 0.90.4 fixtures, one after the other. It needs Docker and the tools
listed above; it does not install missing tools or Rust toolchains.
Prose-only changes need affected-link checks and `git diff --check`.

Use `just --list` for focused checks such as `just fmt`, `just python`, `just shell`,
`just clippy`, `just test-fast`, `just msrv` or
`just frontend`. Recipes expose ordinary commands, and CI shares them while
retaining separate jobs and speaker versions.

CI splits each Rust feature set into two parallel jobs: library and binary tests
(`just test-all-unit`, `just test-gobgp-unit`), and integration targets with
doctests (`just test-all-integration`, `just test-gobgp-integration`).
`just test-parts` checks that the two run every target cargo knows exactly once.
The Docker job builds and tests the images at the same time; on `main` no image
tag moves until every suite it depends on has passed.

A pull request also tests the next version bump. `just next-version` clones the
last commit, sets the next minor version with `scripts/release-prepare.sh` and
runs the checks that read it; it needs cosign 3.1.6 on `PATH`. CI runs the
Compose suites from such a clone too, where the default application images don't
exist. Take a version under test from `CARGO_PKG_VERSION` or Cargo.toml, and
pass the built image to every Compose stack a test starts.

The Rust advisory recipe audits both the controller and separate fuzz lockfiles
with CI's explicit `rsa` exception; warnings remain visible.

Pull requests changing only the known root documentation files, Markdown under
`docs/` or `changelog.d/`, images under `docs/images/`, `lab/README.md`, or the
two vendored-lint `UPSTREAM.md` provenance files use a documentation CI fast
path. The scope
check examines the complete PR diff, runs its classifier self-test and
checks patch whitespace; the existing Rust, frontend, speaker, audit and Docker
jobs report skipped. Mixed, unknown or empty changes use full CI. A failed
scope check also fails `Test`. Main always runs the complete workflow, including
the checks required by release automation.

This is an intentional verification tradeoff: integration tests read examples
from the upgrade and troubleshooting guides, but documentation PRs do not run
those tests. Check affected examples and local links before submitting; their
full integration verification runs after merge. The local `just gate` is
unchanged.

The gate preserves caller `CARGO_BUILD_JOBS` and `CARGO_TARGET_DIR`. On a shared
host, allocate CPUs and set existing worker controls such as
`VITEST_MAX_WORKERS` before starting it; `PREFIXD_TEST_CPUSET` separately
restricts the owned speaker and promtool containers. Coordinate other builds
yourself.

This manual gate is broader than the optional hooks below. Image builds and
publication, release/SBOM operations, long labs, performance/fuzz work and
owned authenticated browser qualification remain separate checks.

`just browser-smoke` reuses the release binaries and production dashboard built
by `just gate`. It needs installed Chrome in addition to the normal prerequisites.
The runner starts disposable PostgreSQL and pinned rustbgpd fixtures with temporary
credentials, then runs the existing browser login, active mitigation, pending
withdrawal confirmation and persisted/rendered audit checks. Fresh speaker reads
verify local intent is present before withdrawal and absent afterwards; this does
not qualify router enforcement. CI runs the same check after the frontend build.
Owned processes and containers are removed even on failure. Protected receipts
are written to `target/qualification/browser-smoke`; the runner refuses to
overwrite an existing directory. Pass `--output-dir /tmp/new-browser-receipt` to
`python3 scripts/test-browser.py` for another run. Credentials and configuration
stay in the temporary fixture directory and are excluded from CI artifacts.
Before the browser starts, the runner fetches `/openapi.json` from that owned
controller and runs `bun frontend/scripts/check-api-types.mjs <openapi.json>`.

### Scheduled smoke checks

`just bench-smoke` executes each existing Criterion benchmark body once. It
uses the in-memory repository and records no performance baseline or measurement.
`just fuzz-smoke` runs the two existing GoBGP parser fuzz targets for 30 seconds
each, using `nightly-2026-07-07` and `cargo-fuzz` 0.13.2. Install those tools
explicitly before running it; both recipes preserve `CARGO_BUILD_JOBS`, and
neither needs Docker, PostgreSQL or a running speaker.

The [Quality smoke workflow](.github/workflows/quality-smoke.yml) runs nightly,
on demand and on PRs changing these checks or their inputs. It retains command
logs, compiler versions, generated fuzz corpora and crash artifacts after a
failure. The fuzz recipe checks its lockfile before running; CI also checks
both lockfiles afterwards, even on failure, because cargo-fuzz has no `--locked`
option. These are execution and crash checks, not performance measurements or
proof that an input is valid.

### Branch Naming

- `feature/description` - New features
- `fix/description` - Bug fixes
- `docs/description` - Documentation
- `refactor/description` - Code refactoring

### Commit Messages

Use `type(scope): imperative summary` for commits and PR titles, following
[Conventional Commits](https://www.conventionalcommits.org/). Choose the affected
module as the scope and write the summary as an instruction:

```
feat(bgp): add IPv6 FlowSpec support
fix(bgp): handle GoBGP reconnection correctly
docs(deploy): update deployment guide for GoBGP v4
refactor(guardrails): extract guardrails into separate module
test(scheduler): add integration tests for reconciliation
```

### Pull Requests

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. For substantive code, run `just gate` and change-specific checks. For prose-only
   changes, check affected links and run `git diff --check`.
5. Submit PR against `main`

PRs should:
- Pass CI (tests, clippy, fmt)
- Include tests for new functionality
- Update documentation if needed
- Have a clear description

---

## Code Style

### Formatting

```bash
# Format code
cargo fmt --all

# Check formatting
just fmt
```

### Linting

The library, daemon and CLI crate roots forbid unsafe code and deny
`clippy::allow_attributes_without_reason`. Give every handwritten `allow` or
`expect` a specific `reason = "..."` and place it on the narrowest relevant item.
Keep any necessary generated-code exceptions inside their protobuf wrapper;
retain them only for an actual compiler diagnostic.

```bash
# Run clippy
just clippy
```

### Dependency policy

Install `cargo-deny` and run
`cargo deny --workspace --all-features --locked check advisories bans licenses sources`
for the backend dependency gate. `deny.toml` checks development/build dependencies,
licenses and sources, rejects wildcard requirements, and keeps duplicate versions
visible as warnings. Reassess the exact certificate-data license exceptions on
version changes. It ignores three advisories, with reasons in the file. Two are
for unmaintained crates: `astral-tokio-tar` (RUSTSEC-2026-0440) and `chrono`
(RUSTSEC-2026-0543), which only `openidconnect` and `oauth2` still use; new
prefixd code uses `jiff`. The third is for `rsa` (RUSTSEC-2023-0071), which
`openidconnect` compiles to check ID token signatures with public keys. A bans
rule rejects any other crate that uses that `rsa` version. The separate full-lock
Rust advisory audit reports unmaintained crates as warnings and has one
exception, the same `rsa` advisory for `openidconnect`. Passing cargo-deny is not
an exception-free full-lock audit.
The Rust advisory checks cover both `Cargo.lock` and `fuzz/Cargo.lock`; they
and the frontend `bun audit` check remain required in CI.

### Optional Git hooks

With `just` and either `prek` or Python `pre-commit` installed, enable both
configured stages:

```bash
prek install --hook-type pre-commit --hook-type pre-push
# Or:
pre-commit install --hook-type pre-commit --hook-type pre-push
```

Commit hooks check formatting without rewriting files, run ruff for Python inputs
and run locked all-feature Clippy for Rust inputs. Push hooks run locked all-feature library and binary
unit tests. Manifests, lockfiles, protobufs and Cargo/toolchain configuration
also trigger lint/tests; prose-only changes skip Rust builds. These quick hooks
do not run Docker, MSRV or frontend checks and do not replace `just gate`.

---

## Project Structure

```
src/
├── alerting/      # Webhook alerting (Slack, Discord, Teams, PagerDuty, etc.)
├── api/           # HTTP handlers and routes
├── bgp/           # Speaker traits, rustbgpd and GoBGP adapters
├── config/        # YAML configuration parsing
├── db/            # PostgreSQL repository
├── domain/        # Core types (AttackEvent, Mitigation, etc.)
├── guardrails/    # Safety validation
├── observability/ # Metrics, logging
├── policy/        # Policy engine, playbooks
├── scheduler/     # Reconciliation loop
├── auth/          # Authentication (sessions, operators)
├── ws/            # WebSocket handler
├── error.rs       # Error types
├── state.rs       # Shared application state
├── lib.rs         # Public module exports
└── main.rs        # CLI and startup

tests/
├── integration_*.rs  # Integration tests (testcontainers)
└── ...

frontend/         # Next.js dashboard
docs/             # Documentation
configs/          # Example configuration files
proto/            # Speaker protobuf definitions
```

---

## Testing

### Unit Tests

```bash
# Run unit tests
cargo test

# Run with output
cargo test -- --nocapture

# Run specific test
cargo test test_name
```

### Integration Tests

```bash
# Requires Docker
cargo test --locked --features test-utils

# Owned speaker fixtures (Docker; independent of Compose)
scripts/test-rustbgpd.sh
scripts/test-gobgp.sh
```

For a longer PostgreSQL and in-memory attack comparison, run
`PREFIXD_ATTACK_SEEDS=500 cargo test --locked --features test-utils --lib compare_attack_stores`.

### Dashboard tests

Run `bun run test` in `frontend/`. Pure validation, formatting and API tests
that do not use the DOM select `// @vitest-environment node`; interaction tests
keep jsdom and the real React components, providers and Radix controls. Avoid
paying for a browser environment in tests that do not need one.

The fake controller's `settle()` flushes resolved responses and React effects
with async `act`. It does not wait for a real timer or advance polling clocks;
tests of expiry and retries must control those clocks explicitly.

Withdrawal interaction tests control the clock so their exact mutation-refresh
counts cannot include an unrelated five-second SWR poll during a slow render.
Their waits advance UI timers inside `act`; a separate API-hook test verifies
the real hook polls at five seconds. Keep those polling assertions separate
from withdrawal request, duplicate-submission and retry assertions.

For slow-runner investigation, set `VITEST_MAX_WORKERS=1` and restrict CPU
availability as well. On Linux, `taskset -c 0 bun run test` pins execution to
CPU 0 when that CPU is allowed; an owned container's `--cpus` quota can simulate
a smaller CPU share. A worker limit alone does not throttle execution. Compare
the same runtime, lockfile, quota and selected tests, and retain failing results
before changing either the tests or their time budgets.

The speaker-health, withdrawal-confirmation, manual-mitigation and notification
preferences form suites use a local 10-second test budget. Their cold React and
Radix renders plus accessibility queries can exceed Vitest's 5-second default
under a 0.125-CPU quota, including after removing unnecessary fixture timers.
These suites retain full components, request assertions, focus checks and
failure/retry coverage. Other suites keep Vitest's default budget; do not raise
the global timeout to compensate for a slow integration file.

### Test Coverage

```bash
# Install tarpaulin
cargo install cargo-tarpaulin

# Generate coverage
cargo tarpaulin --out Html
```

### Mutation Testing

`.cargo/mutants.toml` runs mutants against the library and the integration
tests that need no container, through cargo-nextest. Mutate one file at a
time and shard long files so each run stays bounded:

```bash
cargo install cargo-mutants cargo-nextest --locked
cargo mutants -f src/bgp/guarded.rs --shard 0/2 --timeout 90
```

Docker-backed suites are outside this loop. A timeout or unviable mutant
does not count as covered.

---

## Documentation

### Code Comments

- Document public APIs with `///` doc comments
- Explain "why" not "what" in inline comments
- Use `// TODO:` for future work

### Markdown

- Keep docs in `docs/` directory
- Update README.md for user-facing changes
- Add a [changelog fragment](changelog.d/README.md) for every change operators
  can notice; don't edit `[Unreleased]` in CHANGELOG.md

Link each Upgrade notes bullet to `../docs/how-to/upgrading.md#section` and
use its first upgrade guide anchor in `points` or give a reason in `not_shown`
for each path in `release/upgrades.json`. When opening a path, add the guide
heading `### vX.Y.Z → next` (replace `next` with the target version), set
`migration.kind` and set `compose` to `images_only` or `files`.

### Architecture Decision Records

We document significant design decisions in [docs/adr/](docs/adr/). When making a change that affects the system's architecture (new dependency, new pattern, structural change), add an ADR following the existing format. See [ADR README](docs/adr/README.md) for the index and existing format.

---

## Release Process

Follow the [release checklist](docs/project/release-checklist.md). In short:

1. Run `just release-prepare X.Y.Z` on a branch. It bumps the version, points
   the Compose image defaults at the release, refreshes Cargo.lock, merges the
   changelog fragments and rolls the CHANGELOG; finish the manual items it prints.
2. Open `chore(release): prepare vX.Y.Z`. It must pass `just gate`,
   `just test-recorded-release`, every rustbgpd fixture pin in CI and the
   upgrade proof, as recorded in its body.
3. Merge it. `ci.yml` starts the release workflow, which requires the latest CI
   and Interop push runs to pass on that merge commit. It signs the release
   manifest before tagging `vX.Y.Z`, moving the image tags and publishing the
   GitHub Release.
4. Verify the image digests and the install contract.

Never re-tag, move a tag or overwrite a release; fix forward with a patch
version. A manual dispatch of the release workflow is a dry run that publishes
nothing.

---

## Getting Help

- Open an issue for bugs or feature requests
- Check existing issues before creating new ones
- Be respectful and constructive

---

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

### Dashboard checks

Use Bun 1.5.0 and Node.js 26.12.0 with the committed `frontend/bun.lock`.
Run tests with native Node.js 26.12.0; production containers build and run with Bun:

```bash
cd frontend
bun install --frozen-lockfile
bun run lint
bun run typecheck
bun run test
bun run build
bun audit
```

The dashboard always uses the configured API. Keep response fixtures in tests;
`NEXT_PUBLIC_MOCK_MODE` is retired. `bun run lint` runs Oxlint with
[Cloudflare's shared rules](https://github.com/cloudflare/oxlint-config); it
must report no errors or warnings. Fix findings rather than suppressing them. A
rule that does not fit is changed in `frontend/oxlint.config.mts`, with the
reason. Tests replace the controller with
`frontend/__tests__/support/fake-controller.tsx` behind the real fetch path
instead of mocking modules. CI also runs the real authenticated withdrawal smoke
described above. Production builds enforce TypeScript checks;
`bun run typecheck` runs them independently.

`bun run typecheck:fast` runs `next typegen` and Bun's built-in `bun check`,
which needs Bun 1.4.5 or newer. It reports the same diagnostics as `tsc` and
finishes faster, so use it for quick local feedback. It is optional. CI and the
gate run `bun run typecheck` with `tsc`, so run that before you push.
