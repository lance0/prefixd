# Local verification. Tool installation, publication and browser fixtures are separate.
export RUSTUP_AUTO_INSTALL := "0"
msrv_toolchain := "1.94.0"
fuzz_toolchain := "nightly-2026-07-07"
ruff_version := "0.16.0"
prometheus_image := "prom/prometheus:v3.15.0"

# Show the focused checks.
default:
    just --list

# Check one key across withdrawals, retries and controller handoffs.
check-rule-ownership:
    bash formal/rule-ownership/check.sh

# Check how long an attack keeps its rule; JOBS controls run at once.
check-open-attacks:
    bash formal/open-attacks/check.sh

# The same model with larger bounds. Takes about 30 minutes and 2 GB in TMPDIR.
check-open-attacks-deep:
    bash formal/open-attacks/check.sh deep

# Check owner-wide lease deadlines, including the ADR 036 limits.
check-leases:
    bash formal/leases/check.sh

check-leases-deep:
    bash formal/leases/check.sh deep

check-formal: check-rule-ownership check-open-attacks check-leases

# Run substantive code pre-PR checks sequentially; Docker is required.
gate:
    just fmt
    just python
    just shell
    just alerts
    just proto
    just fuzz-lock
    just clippy
    just test
    just msrv
    just build
    just frontend
    just audit
    just deny
    just speakers

# Check formatting without rewriting source.
fmt:
    cargo fmt --all -- --check

# Test the changelog, Compose bootstrap and release checks, then lint and format-check Python against
# ruff.toml; uvx fetches the pinned ruff.
python:
    python3 scripts/test-assemble-changelog.py
    python3 scripts/test-compose-bootstrap.py
    python3 scripts/test-fastnetmon-heartbeat.py
    python3 scripts/test-release-check.py
    python3 scripts/test-release-manifest.py
    python3 scripts/test-restore-result.py
    uvx ruff@{{ruff_version}} check .
    uvx ruff@{{ruff_version}} format --check .

# Check all shipped shell helpers, including release and Compose scripts.
shell:
    shellcheck scripts/*.sh

# Validate the Prometheus alert rules and run their unit tests with pinned promtool.
alerts:
    docker run --rm ${PREFIXD_TEST_CPUSET:+--cpuset-cpus "$PREFIXD_TEST_CPUSET"} -v "$PWD/grafana:/rules:ro" --entrypoint promtool {{prometheus_image}} check rules /rules/prometheus-alerts.yml
    docker run --rm ${PREFIXD_TEST_CPUSET:+--cpuset-cpus "$PREFIXD_TEST_CPUSET"} -v "$PWD/grafana:/rules:ro" --entrypoint promtool {{prometheus_image}} test rules /rules/prometheus-alerts.test.yml

# Offline: the pinned rustbgpd proto must match its release checksum asset.
[working-directory: "proto"]
proto:
    sha256sum --check --strict rustbgpd.proto.sha256

# Fail when the separate fuzz lockfile no longer matches the controller's dependencies.
fuzz-lock:
    cargo metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml > /dev/null

clippy-gobgp:
    cargo clippy --locked --no-default-features --all-targets -- -D warnings

clippy-all:
    cargo clippy --locked --all-targets --all-features -- -D warnings

clippy:
    just clippy-gobgp
    just clippy-all

test-gobgp:
    cargo test --locked --no-default-features --features test-utils

test-all:
    cargo test --locked --all-features

# CI runs each feature set in two parallel parts, split where the measured run
# time is about even. `just test-parts` checks that together they run every target.

test-gobgp-unit:
    cargo test --locked --no-default-features --features test-utils --lib --bins

test-gobgp-integration:
    cargo test --locked --no-default-features --features test-utils --test '*'
    cargo test --locked --no-default-features --features test-utils --doc

test-all-unit:
    cargo test --locked --all-features --lib --bins

test-all-integration:
    cargo test --locked --all-features --test '*'
    cargo test --locked --all-features --doc

# Needs cosign 3.1.6 on PATH, so `just gate` leaves these ignored tests out. Fails
# if a rename leaves a filter matching nothing.
# Run the ignored `update verify` tests against a recorded release.
test-recorded-release:
    #!/usr/bin/env bash
    set -euo pipefail
    passed=$(cargo test --locked --all-features --bin prefixdctl --test integration_update_verify -- --ignored \
        recorded_ unreachable_sigstore_trust_is_incomplete_not_invalid \
        initialized_root_is_the_only_trust_source \
        authenticated_health_and_rendered_env_stay_private \
        rendered_secret_stays_private_on_both_profiles 2>&1 | tee >(cat >&2) |
        awk '/^test result: ok\./ { n += $4 } END { print n + 0 }')
    echo "passed=$passed"
    [ "$passed" -eq 6 ]

# Run the checks that read the package version in a clone at the next minor version.
next-version:
    scripts/test-next-version.sh

# Check that the CI test parts cover every target cargo knows exactly once.
test-parts:
    scripts/check-test-parts.py

# Exclude the PostgreSQL row fixture here; full test recipes still run it.
# Focused library and CLI tests for the optional push hook; no Docker fixtures.
test-fast:
    cargo test --locked --all-features --lib --bins -- --skip db::repository::checked_timestamp_rows

test:
    just test-gobgp
    just test-all

# Execute every Criterion body once, without collecting performance measurements.
bench-smoke:
    cargo test --locked --bench benchmarks -- --test

# Requires the pinned nightly and cargo-fuzz 0.13.2; no speaker or database is used.
fuzz-smoke:
    cargo +{{fuzz_toolchain}} fetch --locked --manifest-path fuzz/Cargo.toml
    cargo +{{fuzz_toolchain}} fuzz run --dev --target-dir "${CARGO_TARGET_DIR:-target}/fuzz-smoke" fuzz_prefix_parse -- -max_total_time=30 -timeout=5 -rss_limit_mb=2048 -max_len=4096
    cargo +{{fuzz_toolchain}} fuzz run --dev --target-dir "${CARGO_TARGET_DIR:-target}/fuzz-smoke" fuzz_nlri_decode -- -max_total_time=30 -timeout=5 -rss_limit_mb=2048 -max_len=4096

# Requires this exact installed toolchain; never installs one implicitly.
msrv:
    cargo +{{msrv_toolchain}} check --locked --bins --features bgp-rustbgpd
    cargo +{{msrv_toolchain}} check --locked --all-targets --all-features
    cargo +{{msrv_toolchain}} check --locked --no-default-features --bins

build:
    cargo build --locked --release

# Native Node runs tests and CLI tools; production containers build/run with Bun.
[working-directory: "frontend"]
frontend:
    bun install --frozen-lockfile
    bun run lint
    bun run typecheck
    bun run test
    bun run build

# Reuse candidate release binaries and the production dashboard from the gate.
# Requires system Chrome and Docker; owns all fixtures and retains private receipts.
browser-smoke:
    python3 scripts/test-browser.py --self-test
    python3 scripts/test-browser.py

# Audit both lockfiles with CI's explicit exception. openidconnect uses rsa only
# to check signatures with public keys, and requires a version below the fix.
# Other vulnerabilities fail; warnings stay visible.
audit-rust:
    cargo audit --ignore RUSTSEC-2023-0071
    cargo audit --file fuzz/Cargo.lock --ignore RUSTSEC-2023-0071

# Check the dependency policy alongside the advisory-only audit.
deny:
    cargo deny --workspace --all-features --locked check advisories bans licenses sources

[working-directory: "frontend"]
audit-frontend:
    bun install --frozen-lockfile
    bun audit

audit:
    just audit-rust
    just audit-frontend

# These scripts own and clean up pinned fixtures, independently of Compose/labs.
test-gobgp-speaker:
    scripts/test-gobgp.sh

test-rustbgpd-speaker:
    scripts/test-rustbgpd.sh

speakers:
    just test-gobgp-speaker
    PREFIXD_RUSTBGPD_TEST_VERSION=0.88.0 just test-rustbgpd-speaker
    PREFIXD_RUSTBGPD_TEST_VERSION=0.90.3 just test-rustbgpd-speaker
    PREFIXD_RUSTBGPD_TEST_VERSION=0.90.4 just test-rustbgpd-speaker

# Needs Docker and containerlab; set CLAB="sudo containerlab" outside clab_admins. Not in gate.
# Run the prefixd -> speaker -> FRR FlowSpec interop lab and write dated receipts.
interop-frr *speakers="rustbgpd gobgp":
    docker build --build-arg CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}" -t prefixd:interop .
    python3 -m unittest discover -s lab/interop -p 'test_*.py'
    for speaker in {{speakers}}; do lab/interop/run-frr.sh "$speaker"; done

# Qualify prefixd blackhole host routes at FRR through rustbgpd (ADR 027) and write a dated receipt.
interop-frr-blackhole:
    docker build --build-arg CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}" -t prefixd:interop .
    python3 -m unittest discover -s lab/interop -p 'test_*.py'
    lab/interop/run-frr.sh rustbgpd blackhole

# Qualify the FRR upstream-blackhole router recipe (ADR 029 PR 1) with routes
# injected directly at rustbgpd; no prefixd:interop image or controller needed.
interop-frr-rtbh:
    python3 -m unittest discover -s lab/interop -p 'test_*.py'
    lab/interop/run-frr.sh rustbgpd rtbh

# Qualify amplification FlowSpec rules (ADR 028) at FRR and write dated receipts.
interop-frr-amplification *speakers="rustbgpd gobgp":
    docker build --build-arg CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}" -t prefixd:interop .
    python3 -m unittest discover -s lab/interop -p 'test_*.py'
    for speaker in {{speakers}}; do lab/interop/run-frr.sh "$speaker" amplification; done

# Qualify FastNetMon Community -> notify script -> prefixd -> rustbgpd -> FRR and write a dated receipt.
interop-fastnetmon:
    docker build --build-arg CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}" -t prefixd:interop .
    python3 -m unittest discover -s lab/interop -p 'test_*.py'
    lab/interop/run-fastnetmon.sh

# Merging the release PR tags and publishes the release once main CI passes.
# Prepare a release PR: version and Compose image bump, Cargo.lock and CHANGELOG roll; commits nothing.
release-prepare version:
    scripts/release-prepare.sh {{version}}
