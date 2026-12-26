#!/usr/bin/env python3
"""Live proof for `prefixdctl upgrade-helper hold`, `watch` and `prepare`.

Isolated Docker containers: rustbgpd 0.90.2 and PostgreSQL 16 and 18, with real
small tmpfs volumes for the pre-copy and during-copy full-disk cases.  Only
this script's named containers and temporary folders are created; all are
removed on exit.  Run as: python3 scripts/test-upgrade-helper.py <prefixdctl>
"""

import os
import sys
import tempfile
import time
from pathlib import Path

from upgrade_lab import (
    GIB,
    MIGRATION_ROWS,
    PG_IMAGES,
    POP,
    RUSTBGPD,
    TARGET_ID,
    UNLEASED_POP,
    UNLEASED_TARGET,
    Context,
    CopyFault,
    ExtraSession,
    FenceHolder,
    Postgres,
    Rustbgpd,
    boot_id,
    boot_ms,
    controller_owner,
    docker,
    fence_key,
    pick_image,
    require,
    wait_for,
)


def assert_fence_free(pg, owner, timeout=10):
    key = fence_key(owner)
    wait_for(
        "fence free",
        lambda: pg.psql(f"SELECT pg_try_advisory_lock({key});") == "t",
        timeout=timeout,
    )


def assert_no_secret(helper, pg):
    text = helper.stdout_text() + "\n" + helper.stderr_text()
    require(pg.password not in text, "database password appeared in helper output")


def assert_copy_complete(pg):
    target = pg.ctx.target_name
    require(pg.database_exists(target) == "1", "backup database missing")
    source = pg.psql("SELECT count(*) FROM mitigations;")
    copied = pg.psql("SELECT count(*) FROM mitigations;", db=target)
    require(source == copied, f"mitigation rows differ: {source} vs {copied}")
    expected = ",".join(f"{version}:{name}" for version, name in MIGRATION_ROWS)
    actual = pg.psql(
        "SELECT string_agg(version::text || ':' || name, ',' ORDER BY version) "
        "FROM schema_migrations;",
        db=target,
    )
    require(actual == expected, "backup schema_migrations differs from migrations")


def run_tests(ctx):
    target = ctx.target_name
    failures = []
    passed = []

    def run(name, fn):
        started = time.monotonic()
        try:
            fn()
        except Exception as error:
            failures.append((name, error))
            print(f"FAIL {name}: {error}", flush=True)
        else:
            passed.append(name)
            print(f"PASS {name} ({time.monotonic() - started:.2f}s)", flush=True)
        finally:
            ctx.cleanup_test()

    owner = controller_owner(POP, TARGET_ID)

    def test_prepare_speaker_only():
        gen = ctx.rust.reset_lease(owner, 60)
        ctx.write_config(lease_seconds=20)
        env = os.environ.copy()
        env["PREFIXD_CONFIG_DIR"] = str(ctx.config_dir)
        env["DATABASE_URL"] = "postgres://prefixd:unwanted@127.0.0.1:1/prefixd"
        helper = ctx.helper(env, "prepare")
        helper.request(owner, 20, gen)
        helper.expect("prepared", exact=True)
        require(helper.expect_exit(10) == 0, f"prepare failed: {helper.stderr_text()}")
        require(
            not any(line in ("waiting", "fenced") for line in helper.out),
            f"prepare printed hold state: {helper.out}",
        )
        before = ctx.rust.lease(owner)
        require(before and before["remaining_ms"] > 30_000, "prepare changed lease unexpectedly")

    def test_dry_run_config_refused():
        gen = ctx.rust.reset_lease(owner, 60)
        ctx.write_config(lease_seconds=20, mode="dry-run")
        env = os.environ.copy()
        env["PREFIXD_CONFIG_DIR"] = str(ctx.config_dir)
        helper = ctx.helper(env)
        helper.request(owner, 20, gen, latest=boot_ms() + 230_000)
        code = helper.expect_exit(10)
        require(code == 1, f"dry-run config exit {code}")
        require(
            "upgrade configuration mismatch" in helper.stderr_text(),
            f"missing configuration refusal: {helper.stderr_text()}",
        )
        require("waiting" not in helper.out, "dry-run reached waiting")

    def test_latest_over_budget_refused():
        gen = ctx.rust.reset_lease(owner, 60)
        ctx.write_config(lease_seconds=20)
        env = os.environ.copy()
        env["PREFIXD_CONFIG_DIR"] = str(ctx.config_dir)
        env["DATABASE_URL"] = "postgres://prefixd:unwanted@127.0.0.1:1/prefixd"
        helper = ctx.helper(env)
        helper.request(owner, 20, gen, latest=boot_ms() + (240 + 20 + 20) * 1000)
        code = helper.expect_exit(10)
        require(code == 1, f"over-budget exit {code}")
        require(
            "upgrade hold window expired" in helper.stderr_text(),
            f"missing window refusal: {helper.stderr_text()}",
        )
        require("waiting" not in helper.out, "expired window reached waiting")

    def test_first_line_timeout():
        ctx.write_config(lease_seconds=20)
        env = os.environ.copy()
        env["PREFIXD_CONFIG_DIR"] = str(ctx.config_dir)
        env["DATABASE_URL"] = "postgres://prefixd:unwanted@127.0.0.1:1/prefixd"
        started = time.monotonic()
        helper = ctx.helper(env)
        code = helper.expect_exit(9)
        elapsed = time.monotonic() - started
        require(code == 1, f"first-line timeout exit {code}")
        require(4.2 <= elapsed <= 8.0, f"first-line timeout took {elapsed:.2f}s")
        require(not helper.out, f"first-line timeout printed stdout: {helper.out}")
        require(helper.stderr_text().strip(), "first-line timeout printed no error")

    run("prepare_speaker_only", test_prepare_speaker_only)
    run("dry_run_config_refused", test_dry_run_config_refused)
    run("latest_over_budget_refused", test_latest_over_budget_refused)
    run("hold_first_line_timeout", test_first_line_timeout)

    def major_tests(pg):
        def test_happy_release_ready():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, latest = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            required = helper.expect_space()
            require(required >= 2 * GIB, f"required space too small: {required}")
            require(pg.database_exists(target) == "0", "copy exists before copied")
            require(
                pg.psql(f"SELECT pg_try_advisory_lock({fence_key(owner)});") == "f",
                "helper does not hold fence at space prompt",
            )
            end_ms, entry = ctx.rust.deadline_ms(owner)
            require(end_ms <= latest, f"lease end {end_ms} over latest {latest}")
            require(
                end_ms >= latest - 15_000, f"lease not extended to latest: {end_ms} vs {latest}"
            )
            helper.accept_copy(required)
            assert_copy_complete(pg)
            helper.release()
            require(helper.proc.poll() is None, "leased helper exited on release")
            assert_fence_free(pg, owner)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, f"ready failed: {helper.stderr_text()}")
            require(
                ctx.rust.lease(owner)["generation"] == entry["generation"],
                "lease generation changed",
            )
            assert_no_secret(helper, pg)

        def test_unleased_release_exits():
            unleased_owner = controller_owner(UNLEASED_POP, UNLEASED_TARGET)
            require(
                ctx.rust.lease(unleased_owner) is None, "unleased fixture owner has a speaker lease"
            )
            pg.reset(leased=0, pop=UNLEASED_POP, target_id=UNLEASED_TARGET)
            helper, _ = ctx.start(pg, unleased_owner, 20, None, lease_none=True, pop=UNLEASED_POP)
            helper.fenced()
            required = helper.expect_space()
            helper.accept_copy(required)
            assert_copy_complete(pg)
            helper.release()
            code = helper.expect_exit(10)
            require(code == 0, f"unleased release exit {code}: {helper.stderr_text()}")
            assert_fence_free(pg, unleased_owner)
            assert_no_secret(helper, pg)

        def test_eof_closes_fence():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            required = helper.expect_space()
            helper.accept_copy(required)
            helper.close_stdin()
            code = helper.expect_exit(10)
            require(code == 0, f"EOF exit {code}: {helper.stderr_text()}")
            assert_fence_free(pg, owner)
            require(pg.database_exists(target) == "1", "copy missing after EOF")

        def test_running_controller_waits_then_takeover():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            holder = FenceHolder(ctx, pg, fence_key(owner))
            before_end, _ = ctx.rust.deadline_ms(owner)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            # While the controller fence is held nothing may change.
            require(helper.out == ["waiting"], f"helper advanced while fenced: {helper.out}")
            require(pg.database_exists(target) == "0", "copy while controller runs")
            after_end, _ = ctx.rust.deadline_ms(owner)
            require(
                abs(after_end - before_end) < 2000,
                f"lease changed while waiting: {before_end} -> {after_end}",
            )
            holder.release()
            helper.expect("fenced", exact=True)
            required = helper.expect_space()
            helper.accept_copy(required)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            assert_fence_free(pg, owner)

        def test_process_kill_frees_fence():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            helper.expect_space()
            helper.kill()
            assert_fence_free(pg, owner)
            require(pg.database_exists(target) == "0", "killed helper left a copy")

        def test_latest_bound():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, latest = ctx.start(pg, owner, 20, gen, latest_offset_ms=120_000)
            helper.fenced()
            required = helper.expect_space()
            end_ms, entry = ctx.rust.deadline_ms(owner)
            require(end_ms <= latest, f"renewal past latest: {end_ms} > {latest}")
            require(end_ms >= latest - 15_000, f"renewal fell short: {end_ms} vs {latest}")
            helper.accept_copy(required)
            helper.release()
            end_now, _ = ctx.rust.deadline_ms(owner)
            require(end_now <= latest, f"watching renewal past latest: {end_now} > {latest}")
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            require(
                ctx.rust.lease(owner)["generation"] == entry["generation"],
                "lease generation changed",
            )

        def test_longer_lease_stays():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 180)
            seed_end, _ = ctx.rust.deadline_ms(owner)
            helper, _latest = ctx.start(pg, owner, 20, gen, latest_offset_ms=120_000)
            helper.fenced()
            required = helper.expect_space()
            end_ms, entry = ctx.rust.deadline_ms(owner)
            require(
                end_ms > seed_end - 5000, f"helper shortened a longer lease: {seed_end} -> {end_ms}"
            )
            require(
                entry["remaining_ms"] > 150_000,
                f"longer lease was cut: remaining {entry['remaining_ms']} ms",
            )
            helper.accept_copy(required)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())

        def test_late_old_renewal_repaired():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, latest = ctx.start(pg, owner, 60, gen, latest_offset_ms=280_000)
            helper.fenced()
            required = helper.expect_space()
            seed_end, _ = ctx.rust.deadline_ms(owner)
            require(seed_end <= latest, "initial lease past latest")
            require(seed_end > latest - 15_000, "initial lease not extended")
            helper.accept_copy(required)
            helper.release()
            # A late old-process renewal shortens the live lease to 60 s.
            ctx.rust.renew(owner, gen, 60)
            cut_at = time.monotonic()
            _cut_end, cut_entry = ctx.rust.deadline_ms(owner)
            require(
                cut_entry["remaining_ms"] <= 65_000, f"old renewal did not cut lease: {cut_entry}"
            )
            wait_for(
                "lease repaired after late old renewal",
                lambda: ctx.rust.deadline_ms(owner)[1]["remaining_ms"] > 120_000,
                timeout=6.0,
                interval=0.05,
            )
            elapsed = time.monotonic() - cut_at
            require(elapsed <= 4.5, f"lease repair took {elapsed:.2f}s")
            repaired_end, repaired = ctx.rust.deadline_ms(owner)
            require(repaired_end <= latest, f"repair past latest: {repaired_end} > {latest}")
            require(repaired["generation"] == cut_entry["generation"], "repair changed generation")
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())

        def test_owner_mismatch_input():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            before_end, _ = ctx.rust.deadline_ms(owner)
            fake = "prefixd.other.0123456789abcdef"
            helper, _ = ctx.start(
                pg, owner, 20, gen, owner_for_request=fake, generation_for_request=gen
            )
            helper.fenced()
            code = helper.expect_exit(10)
            require(code == 1, f"owner mismatch exit {code}")
            require(
                "owner mismatch or changed leased intent" in helper.stderr_text(),
                f"missing owner refusal: {helper.stderr_text()}",
            )
            require("space" not in helper.stdout_text(), "space printed after owner mismatch")
            require(pg.database_exists(target) == "0", "copy exists after owner mismatch")
            assert_fence_free(pg, owner)
            after_end, _ = ctx.rust.deadline_ms(owner)
            require(abs(after_end - before_end) < 2000, "owner mismatch renewed lease")

        def test_leased_intent_and_row_owner():
            cases = [
                ("null lease with leased row", None, None),
                ("leased lease without rows", 0, None),
                ("row owned by another owner", 1, "prefixd.drill.foreign0000000000"),
            ]
            for label, leased, row_owner in cases:
                gen = ctx.rust.reset_lease(owner, 60) if leased is not None else None
                pg.reset(leased=0 if leased == 0 else 1, row_owner=row_owner)
                if leased is None:
                    helper, _ = ctx.start(pg, owner, 20, None, lease_none=True)
                else:
                    if leased == 0:
                        gen = ctx.rust.reset_lease(owner, 60)
                    helper, _ = ctx.start(pg, owner, 20, gen)
                helper.fenced()
                code = helper.expect_exit(10)
                require(code == 1, f"{label}: exit {code}")
                require(
                    "owner mismatch or changed leased intent" in helper.stderr_text(),
                    f"{label}: wrong stderr {helper.stderr_text()}",
                )
                require(pg.database_exists(target) == "0", f"{label}: copy exists")
                assert_fence_free(pg, owner)
                ctx.cleanup_test()

        def test_another_generation():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            before_end, entry = ctx.rust.deadline_ms(owner)
            wrong = {"incarnation": gen["incarnation"], "sequence": gen["sequence"] + 1}
            helper, _ = ctx.start(pg, owner, 20, gen, generation_for_request=wrong)
            helper.fenced()
            code = helper.expect_exit(10)
            require(code == 1, f"wrong generation exit {code}")
            require(
                "lease unavailable" in helper.stderr_text(),
                f"missing lease refusal: {helper.stderr_text()}",
            )
            require("space" not in helper.stdout_text(), "space printed for wrong generation")
            require(pg.database_exists(target) == "0", "copy exists after wrong generation")
            assert_fence_free(pg, owner)
            after_end, after = ctx.rust.deadline_ms(owner)
            require(abs(after_end - before_end) < 2000, "wrong generation changed lease")
            require(after["generation"] == entry["generation"], "generation changed")

        def test_silent_speaker():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            holder = FenceHolder(ctx, pg, fence_key(owner))
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.expect("waiting", exact=True)
            ctx.rust.pause()
            try:
                holder.release()
                helper.expect("fenced", exact=True)
                code = helper.expect_exit(12)
            finally:
                ctx.rust.unpause()
            require(code == 1, f"silent speaker exit {code}")
            require(
                "lease unavailable" in helper.stderr_text(),
                f"missing silent-speaker refusal: {helper.stderr_text()}",
            )
            require(pg.database_exists(target) == "0", "copy exists with silent speaker")
            assert_fence_free(pg, owner)

        def insert_withdrawal():
            pg.psql(
                "INSERT INTO withdrawal_requests(operation_id,mitigation_id,pop,nlri_hash,"
                "rule_json,mitigation_updated_at,terminal_status,actor_type,actor,reason,"
                "requested_at,speaker_delete_required) SELECT gen_random_uuid(), mitigation_id,"
                "'drill','','{}',updated_at,'withdrawn','operator','test','pending',now(),true "
                "FROM mitigations WHERE scope_hash='leased-0';"
            )

        def test_recheck():
            for change in ("withdrawal", "growth"):
                pg.reset(leased=1)
                gen = ctx.rust.reset_lease(owner, 60)
                helper, _ = ctx.start(pg, owner, 20, gen)
                required = helper.expect_space()
                if change == "withdrawal":
                    insert_withdrawal()
                    reason = "pending withdrawal"
                else:
                    pg.psql("CREATE TABLE new_rows AS SELECT generate_series(1, 100000) AS i;")
                    reason = "insufficient space"
                helper.send(f"space {required}")
                require(helper.expect_exit(10) == 1, f"stale guard accepted {change}")
                require(reason in helper.stderr_text(), helper.stderr_text())
                require("not copied" in helper.out, helper.out)
                require("copy ready" not in helper.out, helper.out)
                require(pg.database_exists(target) == "0", f"copy after {change}")
                assert_fence_free(pg, owner)
                ctx.cleanup_test()

        def test_pending_withdrawal():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            insert_withdrawal()
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            code = helper.expect_exit(10)
            require(code == 1, f"pending withdrawal exit {code}")
            require(
                "pending withdrawal" in helper.stderr_text(),
                f"missing withdrawal refusal: {helper.stderr_text()}",
            )
            require("space" not in helper.stdout_text(), "space after pending withdrawal")
            require(pg.database_exists(target) == "0", "copy after pending withdrawal")
            assert_fence_free(pg, owner)

        def test_enforced_diversion_and_dry_run_control():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            pg.psql(
                "INSERT INTO scrubber_diversions(id,pop,victim,customer_id,profile_id,"
                "profile_revision,admission_revision,status,created_at,snapshot_json) VALUES "
                "(gen_random_uuid(),'drill','203.0.113.50','c','p','r',1,'active',now(),"
                "'{\"dry_run\":false}');"
            )
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            code = helper.expect_exit(10)
            require(code == 1, f"diversion exit {code}")
            require(
                "enforced diversion" in helper.stderr_text(),
                f"missing diversion refusal: {helper.stderr_text()}",
            )
            require(pg.database_exists(target) == "0", "copy after diversion")
            assert_fence_free(pg, owner)
            ctx.cleanup_test()
            pg.psql("UPDATE scrubber_diversions SET snapshot_json='{\"dry_run\":true}';")
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            required = helper.expect_space()
            helper.accept_copy(required)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            require(pg.database_exists(target) == "1", "dry-run diversion blocked copy")

        def test_before_create_fault():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            ctx.write_config(lease_seconds=20)
            env = ctx.env(pg)
            env["PREFIXD_UPDATE_COPY_FAULT"] = "before-create"
            helper = ctx.helper(env)
            helper.request(owner, 20, gen, latest=boot_ms() + 230_000)
            helper.fenced()
            required = helper.expect_space()
            helper.send(f"space {required}")
            helper.expect("copy ready", exact=True)
            helper.send("copy")
            helper.expect("not copied", exact=True)
            code = helper.expect_exit(10)
            require(code == 1, f"before-create exit {code}: {helper.stderr_text()}")
            require(pg.database_exists(target) == "0", "copy after before-create fault")
            assert_fence_free(pg, owner)

        def test_insufficient_space_and_boundary():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            required = helper.expect_space()
            helper.send("space 0")
            code = helper.expect_exit(10)
            require(code == 1, f"insufficient space exit {code}")
            require(
                "insufficient space" in helper.stderr_text(),
                f"missing insufficient-space error: {helper.stderr_text()}",
            )
            require("copied" not in helper.out, "copied printed without space")
            require(pg.database_exists(target) == "0", "copy made without space")
            assert_fence_free(pg, owner)
            ctx.cleanup_test()
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            required = helper.expect_space()
            helper.accept_copy(required)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            assert_copy_complete(pg)

        def test_unclear_copy(fault, expected):
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            with CopyFault(pg, fault) as port:
                helper, _ = ctx.start(pg, owner, 20, gen, port=port)
                required = helper.expect_space()
                helper.send(f"space {required}")
                helper.expect("copy ready", exact=True)
                helper.send("copy")
                require(helper.expect_exit(25) == 1, "lost fence reported success")
                require(helper.out[-1] == expected, f"{fault}: {helper.out} {helper.stderr_text()}")
                stderr = helper.stderr_text()
                require("recovering" not in stderr and "bytes free" not in stderr, stderr)
                require("released" not in helper.out, "lost session handed off")
                if fault == "unknown":
                    require("do not start" in stderr and "rerun" in stderr, stderr)
                elif fault == "timeout":
                    require("timed out" in stderr, stderr)
                else:
                    require("connection lost" in stderr, stderr)
                assert_no_secret(helper, pg)
            assert_fence_free(pg, owner)
            if fault == "before":
                require(pg.database_exists(target) == "0", "late copy after not copied")
            else:
                assert_copy_complete(pg)

        def test_extra_session_during_copy_and_control():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            required = helper.expect_space()
            session = ExtraSession(ctx, pg)
            try:
                # Opening the competing session can grow the catalog. Test
                # CREATE's busy refusal, not the independent size recheck.
                helper.send(f"space {required + 1024 * 1024}")
                helper.expect("copy ready", exact=True)
                helper.send("copy")
                code = helper.expect_exit(20)
            finally:
                session.close()
            require(code == 1, f"extra session exit {code}")
            require(
                "database busy" in helper.stderr_text()
                and "not copied" in helper.out
                and "recovering" not in helper.stderr_text()
                and "bytes free" not in helper.stderr_text(),
                f"missing busy refusal: {helper.stderr_text()}",
            )
            require("copied" not in helper.out, "copied with another session")
            require(pg.database_exists(target) == "0", "copy with another session")
            assert_fence_free(pg, owner)
            ctx.cleanup_test()
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            required = helper.expect_space()
            helper.accept_copy(required)
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            assert_copy_complete(pg)

        def test_full_tmpfs_before_and_negative_control():
            small = Postgres(ctx, pg.major, pick_image(PG_IMAGES[pg.major]), 128)
            try:
                small.reset(leased=1)
                gen = ctx.rust.reset_lease(owner, 60)
                helper, _ = ctx.start(small, owner, 20, gen)
                helper.fenced()
                required = helper.expect_space()
                actual_free = small.df_free("/pgdata")
                require(
                    actual_free < required,
                    f"tmpfs unexpectedly large: free {actual_free} required {required}",
                )
                helper.send(f"space {actual_free}")
                code = helper.expect_exit(10)
                require(code == 1, f"real tmpfs pre-copy exit {code}")
                require(
                    "insufficient space" in helper.stderr_text(),
                    f"missing pre-copy refusal: {helper.stderr_text()}",
                )
                require(small.database_exists(target) == "0", "copy made on full tmpfs")
                assert_fence_free(small, owner)
                ctx.cleanup_test()
                gen = ctx.rust.reset_lease(owner, 60)
                helper, _ = ctx.start(small, owner, 20, gen)
                helper.fenced()
                required = helper.expect_space()
                helper.accept_copy(required)
                helper.send("ready")
                require(helper.expect_exit(10) == 0, helper.stderr_text())
                assert_copy_complete(small)
            finally:
                small.cleanup()

        def test_full_tmpfs_during_copy():
            small = Postgres(ctx, pg.major, pick_image(PG_IMAGES[pg.major]), 128)
            try:
                small.reset(leased=1)
                small.psql(
                    "CREATE TABLE hold_fill(data text);"
                    "ALTER TABLE hold_fill ALTER COLUMN data SET STORAGE EXTERNAL;"
                )
                for _ in range(100):
                    free = small.df_free("/pgdata")
                    db = int(small.psql("SELECT pg_database_size('prefixd');"))
                    if free <= 6 * 1024 * 1024 or free + 3 * 1024 * 1024 <= db:
                        break
                    small.psql(
                        "INSERT INTO hold_fill SELECT repeat('x', 20000) "
                        "FROM generate_series(1, 50);"
                    )
                free = small.df_free("/pgdata")
                db = int(small.psql("SELECT pg_database_size('prefixd');"))
                require(free <= db, f"could not fill tmpfs enough: db={db} free={free}")
                gen = ctx.rust.reset_lease(owner, 60)
                helper, _ = ctx.start(small, owner, 20, gen)
                helper.fenced()
                required = helper.expect_space()
                sent = required + 20 * GIB
                helper.send(f"space {sent}")
                helper.expect("copy ready", exact=True)
                helper.send("copy")
                code = helper.expect_exit(25)
                require(code == 1, f"full-during exit {code}")
                stderr = helper.stderr_text()
                require("disk full" in stderr, stderr)
                require("not copied" in helper.out, helper.out)
                require(
                    sum(line.startswith("space ") for line in helper.out) == 1,
                    helper.out,
                )
                require("copied" not in helper.out, "copied despite full tmpfs")
                assert_fence_free(small, owner)
                require(small.database_exists(target) == "0", "partial copy database remained")
            finally:
                small.cleanup()

        def test_extra_rights_and_owner_refused_last():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            pg.psql("CREATE ROLE uh_extra_owner;", db="postgres")
            pg.psql("ALTER DATABASE prefixd OWNER TO uh_extra_owner;", db="postgres")
            try:
                helper, _ = ctx.start(pg, owner, 20, gen)
                helper.fenced()
                code = helper.expect_exit(10)
                require(code == 1, f"other db owner exit {code}")
                require(
                    "database not eligible for upgrade" in helper.stderr_text(),
                    f"missing eligibility refusal: {helper.stderr_text()}",
                )
            finally:
                pg.psql("ALTER DATABASE prefixd OWNER TO prefixd;", db="postgres")
                pg.psql("DROP ROLE uh_extra_owner;", db="postgres")
            assert_fence_free(pg, owner)
            ctx.cleanup_test()
            gen = ctx.rust.reset_lease(owner, 60)
            pg.psql("REVOKE CONNECT ON DATABASE prefixd FROM PUBLIC;", db="postgres")
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            code = helper.expect_exit(10)
            require(code == 1, f"extra db right exit {code}")
            require(
                "database not eligible for upgrade" in helper.stderr_text(),
                f"missing right refusal: {helper.stderr_text()}",
            )
            require(pg.database_exists(target) == "0", "copy with extra rights")
            assert_fence_free(pg, owner)

        def test_eof_after_request():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.close_stdin()
            code = helper.expect_exit(10)
            require(code == 1, f"EOF after request exit {code}: {helper.stderr_text()}")
            require(helper.stderr_text().strip(), "EOF after request printed no error")
            require("copied" not in helper.out, "EOF after request copied")
            require(pg.database_exists(target) == "0", "copy after early EOF")
            assert_fence_free(pg, owner)

        def test_ready_before_copy_and_eof():
            for action in ("ready", "eof"):
                pg.reset(leased=1)
                gen = ctx.rust.reset_lease(owner, 60)
                helper, _ = ctx.start(pg, owner, 20, gen)
                helper.fenced()
                helper.expect_space()
                if action == "ready":
                    helper.send("ready")
                else:
                    helper.close_stdin()
                code = helper.expect_exit(10)
                require(code == 1, f"{action} before copy exit {code}: {helper.stderr_text()}")
                require(helper.stderr_text().strip(), f"{action} before copy printed no error")
                require(
                    not any(line in ("copied", "released") for line in helper.out),
                    f"{action} before copy succeeded: {helper.out}",
                )
                require(pg.database_exists(target) == "0", f"copy after {action} before copy")
                assert_fence_free(pg, owner)
                require(
                    ctx.rust.lease(owner)["generation"] == gen,
                    f"{action} before copy changed generation",
                )
                ctx.cleanup_test()

        def test_pipelined_before_copy():
            # Pipelined space/release/ready must fail before copied, in both orders.
            for mode in ("immediate", "at_prompt"):
                pg.reset(leased=1)
                gen = ctx.rust.reset_lease(owner, 60)
                helper, _ = ctx.start(pg, owner, 20, gen)
                if mode == "at_prompt":
                    helper.fenced()
                    space = helper.expect_space()
                    helper.send(f"space {space}", "release", "ready")
                else:
                    helper.send("space 1000000000000", "release", "ready")
                code = helper.expect_exit(10)
                require(
                    code == 1,
                    f"pipelined {mode} exit {code}: out={helper.out} err={helper.stderr_text()}",
                )
                require(helper.stderr_text().strip(), f"pipelined {mode} printed no error")
                require("copied" not in helper.out, f"pipelined {mode} copied: {helper.out}")
                require("released" not in helper.out, f"pipelined {mode} released: {helper.out}")
                assert_fence_free(pg, owner)
                ctx.cleanup_test()

        def test_release_then_ready_and_eof():
            for tail in ("ready", "eof"):
                pg.reset(leased=1)
                gen = ctx.rust.reset_lease(owner, 60)
                helper, _ = ctx.start(pg, owner, 20, gen)
                helper.fenced()
                required = helper.expect_space()
                helper.accept_copy(required)
                assert_copy_complete(pg)
                if tail == "ready":
                    helper.send("release", "ready")
                else:
                    helper.send("release")
                    helper.close_stdin()
                helper.expect("released", exact=True)
                code = helper.expect_exit(10)
                require(code == 0, f"release+{tail} exit {code}: {helper.stderr_text()}")
                require(helper.out.count("released") == 1, f"release+{tail} out: {helper.out}")
                assert_fence_free(pg, owner)
                assert_copy_complete(pg)
                assert_no_secret(helper, pg)
                ctx.cleanup_test()

        def test_fence_lost_before_release():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            required = helper.expect_space()
            helper.accept_copy(required)
            assert_copy_complete(pg)
            pg.terminate_helper()
            assert_fence_free(pg, owner, timeout=5)
            helper.send("release")
            code = helper.expect_exit(10)
            require(code == 1, f"lost fence release exit {code}: {helper.stderr_text()}")
            stderr = helper.stderr_text().lower()
            require(
                "recover" in stderr or "lost" in stderr or "connection" in stderr,
                f"lost fence release stderr: {helper.stderr_text()}",
            )
            require("released" not in helper.out, f"lost fence released: {helper.out}")
            assert_fence_free(pg, owner)
            assert_copy_complete(pg)

        def test_stray_after_released():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            required = helper.expect_space()
            helper.accept_copy(required)
            helper.release()
            helper.send("bogus", "extra", "more", "lines", "ready")
            helper.close_stdin()
            code = helper.expect_exit(5)
            require(code == 1, f"stray after released exit {code}: {helper.stderr_text()}")
            require(helper.stderr_text().strip(), "stray after released printed no error")
            require("released" in helper.out, f"stray out: {helper.out}")
            assert_fence_free(pg, owner)

        def test_fence_lost_during_space_wait():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 60, gen, latest_offset_ms=280_000)
            helper.fenced()
            helper.expect_space()
            pg.terminate_helper()
            assert_fence_free(pg, owner, timeout=5)
            ctx.rust.renew(owner, gen, 40)
            _cut_end, cut = ctx.rust.deadline_ms(owner)
            code = helper.expect_exit(12)
            require(code == 1, f"fence lost during space wait exit {code}: {helper.stderr_text()}")
            stderr = helper.stderr_text().lower()
            require(
                "recover" in stderr or "lost" in stderr or "connection" in stderr,
                f"fence lost during space wait stderr: {helper.stderr_text()}",
            )
            require("copied" not in helper.out, f"copied without session: {helper.out}")
            require(pg.database_exists(target) == "0", "copy after lost fence during space wait")
            _end, after = ctx.rust.deadline_ms(owner)
            require(
                after["remaining_ms"] <= 50_000,
                f"lease repaired without the fence: {cut} -> {after}",
            )
            require(after["generation"] == cut["generation"], "lease generation changed")
            assert_fence_free(pg, owner)

        def test_blocked_release_leased():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 20)
            started = time.monotonic()
            helper, latest = ctx.start(pg, owner, 20, gen, latest_offset_ms=26_000)
            helper.fenced()
            required = helper.expect_space()
            require(
                pg.psql(f"SELECT pg_try_advisory_lock({fence_key(owner)});") == "f",
                "helper released fence at space prompt",
            )
            end_ms, _ = ctx.rust.deadline_ms(owner)
            require(end_ms <= latest, f"initial lease past latest: {end_ms} > {latest}")
            helper.accept_copy(required)
            require(helper.proc.poll() is None, "helper exited at copied")
            code = helper.expect_exit(40)
            elapsed = time.monotonic() - started
            require(code == 1, f"blocked leased release exit {code}: {helper.stderr_text()}")
            require("released" not in helper.out, f"blocked release handed off: {helper.out}")
            require(
                22.0 <= elapsed <= 34.0,
                f"blocked leased release exited at {elapsed:.2f}s, latest window 26s",
            )
            require(helper.stderr_text().strip(), "blocked leased release printed no error")
            assert_fence_free(pg, owner)
            assert_copy_complete(pg)

        def test_blocked_release_unleased():
            unleased_owner = controller_owner(UNLEASED_POP, UNLEASED_TARGET)
            pg.reset(leased=0, pop=UNLEASED_POP, target_id=UNLEASED_TARGET)
            helper, _ = ctx.start(pg, unleased_owner, 20, None, lease_none=True, pop=UNLEASED_POP)
            helper.fenced()
            required = helper.expect_space()
            helper.accept_copy(required)
            copied_at = time.monotonic()
            require(
                pg.psql(f"SELECT pg_try_advisory_lock({fence_key(unleased_owner)});") == "f",
                "helper released fence at copied",
            )
            code = helper.expect_exit(20)
            elapsed = time.monotonic() - copied_at
            require(code == 1, f"blocked unleased release exit {code}: {helper.stderr_text()}")
            require("released" not in helper.out, f"blocked unleased handed off: {helper.out}")
            require(
                8.0 <= elapsed <= 13.5,
                f"blocked unleased release exited {elapsed:.2f}s after copied",
            )
            require(helper.stderr_text().strip(), "blocked unleased release printed no error")
            assert_fence_free(pg, unleased_owner)
            assert_copy_complete(pg)

        def test_repair_before_release():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 20)
            helper, latest = ctx.start(pg, owner, 20, gen)
            helper.expect("held", exact=True)
            helper.accept_copy(helper.expect_space())
            ctx.rust.renew(owner, gen, 20)
            wait_for(
                "repair while the helper owns the fence",
                lambda: ctx.rust.deadline_ms(owner)[1]["remaining_ms"] > 120_000,
                timeout=6,
            )
            end, entry = ctx.rust.deadline_ms(owner)
            require(end <= latest and entry["generation"] == gen, "wrong repair")
            require(
                pg.psql(f"SELECT pg_try_advisory_lock({fence_key(owner)});") == "f",
                "repair released the fence",
            )
            helper.send("release", "ready")
            helper.expect("released", exact=True)
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            assert_fence_free(pg, owner)

        def test_lease_300_repaired():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 300)
            helper, latest = ctx.start(pg, owner, 300, gen, latest_offset_ms=400_000)
            helper.fenced()
            required = helper.expect_space()
            seed_end, _ = ctx.rust.deadline_ms(owner)
            require(seed_end <= latest, f"initial 300s lease past latest: {seed_end} > {latest}")
            require(seed_end >= latest - 15_000, f"initial 300s lease not extended: {seed_end}")
            helper.accept_copy(required)
            helper.release()
            ctx.rust.renew(owner, gen, 300)
            cut_at = time.monotonic()
            _cut_end, cut = ctx.rust.deadline_ms(owner)
            require(cut["remaining_ms"] <= 305_000, f"old renewal did not cut 300s lease: {cut}")
            wait_for(
                "300s lease repaired",
                lambda: ctx.rust.deadline_ms(owner)[1]["remaining_ms"] > 350_000,
                timeout=6.0,
                interval=0.05,
            )
            elapsed = time.monotonic() - cut_at
            require(elapsed <= 4.5, f"300s lease repair took {elapsed:.2f}s")
            repaired_end, repaired = ctx.rust.deadline_ms(owner)
            require(repaired_end <= latest, f"300s repair past latest: {repaired_end} > {latest}")
            require(repaired["generation"] == cut["generation"], "300s repair changed generation")
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            assert_fence_free(pg, owner)

        def test_long_lease_3360_and_refusals():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 3360)
            helper, latest = ctx.start(pg, owner, 3360, gen, latest_offset_ms=3500_000)
            helper.fenced()
            required = helper.expect_space()
            end_ms, entry = ctx.rust.deadline_ms(owner)
            require(end_ms <= latest, f"3360 lease past latest: {end_ms} > {latest}")
            require(end_ms >= latest - 15_000, f"3360 lease not extended: {end_ms} vs {latest}")
            require(entry["remaining_ms"] > 3300_000, f"3360 lease clamped: {entry}")
            helper.accept_copy(required)
            helper.release()
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            assert_fence_free(pg, owner)
            ctx.cleanup_test()
            for seconds in (3361, 3600):
                pg.reset(leased=1)
                gen = ctx.rust.reset_lease(owner, 60)
                before_end, _ = ctx.rust.deadline_ms(owner)
                ctx.write_config(lease_seconds=seconds)
                env = ctx.env(pg)
                helper = ctx.helper(env)
                helper.request(owner, seconds, gen, latest=boot_ms() + (240 + seconds) * 1000)
                code = helper.expect_exit(10)
                require(code == 1, f"lease {seconds} exit {code}: {helper.stderr_text()}")
                require(
                    "3360" in helper.stderr_text(),
                    f"lease {seconds} missing 3360 refusal: {helper.stderr_text()}",
                )
                require("waiting" not in helper.out, f"lease {seconds} reached waiting")
                require(pg.database_exists(target) == "0", f"lease {seconds} copied")
                after_end, _ = ctx.rust.deadline_ms(owner)
                require(abs(after_end - before_end) < 2000, f"lease {seconds} renewed lease")
                assert_fence_free(pg, owner)
                ctx.cleanup_test()

        def test_hold_boot_mismatch_and_expired():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            before_end, _ = ctx.rust.deadline_ms(owner)
            for label, offset, bid in (
                ("mismatch", 230_000, "00000000-0000-4000-8000-000000000000"),
                ("expired", -1000, boot_id()),
            ):
                helper, _ = ctx.start(
                    pg,
                    owner,
                    20,
                    gen,
                    latest_offset_ms=offset,
                    boot_id_for_request=bid,
                )
                code = helper.expect_exit(10)
                require(code == 1, f"boot {label} hold exit {code}: {helper.stderr_text()}")
                require(helper.stderr_text().strip(), f"boot {label} hold printed no error")
                require("waiting" not in helper.out, f"boot {label} reached waiting")
                require(pg.database_exists(target) == "0", f"copy after boot {label}")
                assert_fence_free(pg, owner)
                ctx.cleanup_test()
            ctx.write_config(lease_seconds=20)
            helper = ctx.helper(ctx.env(pg))
            helper.request(owner, 20, gen)
            code = helper.expect_exit(10)
            require(code == 1, f"missing boot fields hold exit {code}: {helper.stderr_text()}")
            require("waiting" not in helper.out, "missing boot fields reached waiting")
            require(pg.database_exists(target) == "0", "copy without boot fields")
            assert_fence_free(pg, owner)
            ctx.cleanup_test()
            after_end, _ = ctx.rust.deadline_ms(owner)
            require(abs(after_end - before_end) < 2000, "boot refusal changed lease")

        def test_watch_recovery_fence_busy():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            pg.create_copy()
            oid = pg.database_oid(target)
            holder = FenceHolder(ctx, pg, fence_key(owner))
            try:
                helper, latest = ctx.start(
                    pg, owner, 60, gen, latest_offset_ms=280_000, command="watch"
                )
                helper.expect("watching", exact=True)
                require(helper.proc.poll() is None, "watch exited after watching")

                def renewed():
                    end, entry = ctx.rust.deadline_ms(owner)
                    if latest - 15_000 <= end <= latest:
                        return end, entry
                    return None

                _, entry = wait_for("watch renewed lease", renewed, timeout=8, interval=0.05)
                require(entry["generation"] == gen, "watch changed lease generation")
                require(
                    pg.psql(f"SELECT pg_try_advisory_lock({fence_key(owner)});") == "f",
                    "watch took a busy controller fence",
                )
                require(
                    not any(line in ("waiting", "fenced", "copied") for line in helper.out),
                    f"watch printed hold/copy state: {helper.out}",
                )
                helper.send("ready")
                require(helper.expect_exit(10) == 0, helper.stderr_text())
                require(pg.database_oid(target) == oid, "watch replaced the copied database")
                require(
                    pg.psql(f"SELECT pg_try_advisory_lock({fence_key(owner)});") == "f",
                    "watch released another owner's fence",
                )
                assert_no_secret(helper, pg)
                helper2, _ = ctx.start(pg, owner, 60, gen, latest_boot_ms=latest, command="watch")
                helper2.expect("watching", exact=True)
                require(ctx.rust.deadline_ms(owner)[0] <= latest, "restart extended the hold")
                helper2.close_stdin()
                require(helper2.expect_exit(10) == 0, helper2.stderr_text())
                require(pg.database_oid(target) == oid, "watch EOF replaced copied database")
                require(
                    pg.psql(f"SELECT pg_try_advisory_lock({fence_key(owner)});") == "f",
                    "watch EOF released another owner's fence",
                )
            finally:
                holder.release()
            assert_fence_free(pg, owner)

        def test_watch_wrong_owner_and_generation():
            fake = "prefixd.other.0123456789abcdef"
            for label, extra, expected in (
                ("owner", {"owner_for_request": fake, "generation_for_request": None}, "owner"),
                (
                    "generation",
                    {"owner_for_request": None, "generation_for_request": "wrong"},
                    "generation",
                ),
            ):
                pg.reset(leased=1)
                gen = ctx.rust.reset_lease(owner, 60)
                pg.create_copy()
                before_end, before = ctx.rust.deadline_ms(owner)
                kwargs = dict(extra)
                if kwargs["generation_for_request"] is None:
                    kwargs["generation_for_request"] = gen
                elif kwargs["generation_for_request"] == "wrong":
                    kwargs["generation_for_request"] = {
                        "incarnation": gen["incarnation"],
                        "sequence": gen["sequence"] + 1,
                    }
                helper, _ = ctx.start(
                    pg,
                    owner,
                    60,
                    gen,
                    latest_offset_ms=120_000,
                    command="watch",
                    **kwargs,
                )
                code = helper.expect_exit(10)
                require(code == 1, f"watch wrong {label} exit {code}: {helper.stderr_text()}")
                require("watching" not in helper.out, f"watch wrong {label} watched")
                stderr = helper.stderr_text()
                if expected == "owner":
                    require(
                        "owner mismatch" in stderr or "lease unavailable" in stderr,
                        f"watch wrong owner stderr: {stderr}",
                    )
                else:
                    require("lease unavailable" in stderr, f"watch wrong gen stderr: {stderr}")
                after_end, after = ctx.rust.deadline_ms(owner)
                require(abs(after_end - before_end) < 2000, f"watch wrong {label} renewed")
                require(after["generation"] == before["generation"], f"watch {label} changed gen")
                require(pg.database_exists(target) == "1", f"watch wrong {label} lost copy")
                assert_fence_free(pg, owner)
                ctx.cleanup_test()

        def test_watch_db_binding_checks():
            for label in ("withdrawal", "row_owner"):
                pg.reset(
                    leased=1,
                    row_owner=("prefixd.drill.foreign0000000000" if label == "row_owner" else None),
                )
                gen = ctx.rust.reset_lease(owner, 60)
                if label == "withdrawal":
                    insert_withdrawal()
                pg.create_copy()
                before_end, _ = ctx.rust.deadline_ms(owner)
                helper, _ = ctx.start(pg, owner, 60, gen, latest_offset_ms=120_000, command="watch")
                code = helper.expect_exit(10)
                reason = "pending withdrawal" if label == "withdrawal" else "owner mismatch"
                require(code == 1, f"watch {label} exit {code}: {helper.stderr_text()}")
                require(
                    reason in helper.stderr_text(), f"watch {label} stderr: {helper.stderr_text()}"
                )
                require("watching" not in helper.out, f"watch {label} watched")
                require(pg.database_exists(target) == "1", f"watch {label} lost copy")
                after_end, _ = ctx.rust.deadline_ms(owner)
                require(abs(after_end - before_end) < 2000, f"watch {label} renewed")
                assert_fence_free(pg, owner)
                ctx.cleanup_test()

        def test_watch_boot_mismatch_and_expired():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            pg.create_copy()
            before_end, _ = ctx.rust.deadline_ms(owner)
            for label, offset, bid in (
                ("mismatch", 230_000, "00000000-0000-4000-8000-000000000000"),
                ("expired", -1000, boot_id()),
            ):
                helper, _ = ctx.start(
                    pg,
                    owner,
                    60,
                    gen,
                    latest_offset_ms=offset,
                    boot_id_for_request=bid,
                    command="watch",
                )
                code = helper.expect_exit(10)
                require(code == 1, f"watch boot {label} exit {code}: {helper.stderr_text()}")
                require("watching" not in helper.out, f"watch boot {label} watched")
                require(helper.stderr_text().strip(), f"watch boot {label} printed no error")
                require(pg.database_exists(target) == "1", f"watch boot {label} lost copy")
                ctx.cleanup_test()
            after_end, _ = ctx.rust.deadline_ms(owner)
            require(abs(after_end - before_end) < 2000, "watch boot refusal renewed lease")
            assert_fence_free(pg, owner)

        def test_watch_longer_preserved():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 180)
            pg.create_copy()
            oid = pg.database_oid(target)
            seed_end, _ = ctx.rust.deadline_ms(owner)
            helper, latest = ctx.start(
                pg, owner, 60, gen, latest_offset_ms=120_000, command="watch"
            )
            require(
                seed_end > latest, f"fixture lease not longer than latest: {seed_end} vs {latest}"
            )
            helper.expect("watching", exact=True)
            end_ms, entry = ctx.rust.deadline_ms(owner)
            require(
                end_ms > seed_end - 5000,
                f"watch shortened a longer lease: {seed_end} -> {end_ms}",
            )
            require(entry["remaining_ms"] > 150_000, f"watch cut longer lease: {entry}")
            require(entry["generation"] == gen, "watch changed generation on longer lease")
            require(
                not any(line in ("waiting", "fenced", "copied") for line in helper.out),
                f"watch printed hold/copy state: {helper.out}",
            )
            helper.send("ready")
            require(helper.expect_exit(10) == 0, helper.stderr_text())
            require(pg.database_oid(target) == oid, "watch replaced target database")
            assert_fence_free(pg, owner)

        def test_speaker_restart_while_watching():
            pg.reset(leased=1)
            gen = ctx.rust.reset_lease(owner, 60)
            helper, _ = ctx.start(pg, owner, 20, gen)
            helper.fenced()
            required = helper.expect_space()
            helper.accept_copy(required)
            helper.release()
            docker("restart", ctx.rust.name, timeout=30)
            try:
                code = helper.expect_exit(15)
            finally:
                ctx.rust._wait_ready()
            require(code == 1, f"speaker restart exit {code}: {helper.stderr_text()}")
            require(
                "lease unavailable" in helper.stderr_text(),
                f"speaker restart stderr: {helper.stderr_text()}",
            )
            require("ready" not in helper.out, "speaker restart reported ready")
            assert_fence_free(pg, owner)
            assert_copy_complete(pg)

        tests = [
            ("hold_happy_release_ready", test_happy_release_ready),
            ("hold_unleased_release_exits", test_unleased_release_exits),
            ("hold_eof_closes_fence", test_eof_closes_fence),
            ("hold_waiting_controller_then_takeover", test_running_controller_waits_then_takeover),
            ("hold_process_kill_frees_fence", test_process_kill_frees_fence),
            ("hold_latest_bound", test_latest_bound),
            ("hold_longer_lease_stays", test_longer_lease_stays),
            ("hold_late_old_renewal_repaired", test_late_old_renewal_repaired),
            ("hold_owner_mismatch_input", test_owner_mismatch_input),
            ("hold_leased_intent_and_row_owner", test_leased_intent_and_row_owner),
            ("hold_another_generation", test_another_generation),
            ("hold_silent_speaker", test_silent_speaker),
            ("hold_pending_withdrawal", test_pending_withdrawal),
            ("hold_recheck", test_recheck),
            ("hold_before_create_fault", test_before_create_fault),
            ("lost_before_create", lambda: test_unclear_copy("before", "not copied")),
            ("lost_after_commit", lambda: test_unclear_copy("after", "copied without fence")),
            ("timeout_after_commit", lambda: test_unclear_copy("timeout", "copied without fence")),
            ("backend_still_present", lambda: test_unclear_copy("unknown", "unknown")),
            (
                "hold_enforced_diversion_and_dry_run_control",
                test_enforced_diversion_and_dry_run_control,
            ),
            ("hold_insufficient_space_and_boundary", test_insufficient_space_and_boundary),
            (
                "hold_extra_session_during_copy_and_control",
                test_extra_session_during_copy_and_control,
            ),
            ("full_tmpfs_before_and_negative_control", test_full_tmpfs_before_and_negative_control),
            ("full_tmpfs_during_copy", test_full_tmpfs_during_copy),
            ("probe1_eof_after_request", test_eof_after_request),
            ("probe8_ready_before_copy_and_eof", test_ready_before_copy_and_eof),
            ("probe9_pipelined_before_copy", test_pipelined_before_copy),
            ("probe2_release_then_ready_and_eof", test_release_then_ready_and_eof),
            ("probe3_fence_lost_before_release", test_fence_lost_before_release),
            ("probe5_stray_after_released", test_stray_after_released),
            ("probe10_fence_lost_during_space_wait", test_fence_lost_during_space_wait),
            ("hold_boot_mismatch_and_expired", test_hold_boot_mismatch_and_expired),
            ("hold_long_lease_3360_and_refusals", test_long_lease_3360_and_refusals),
            ("watch_recovery_fence_busy", test_watch_recovery_fence_busy),
            ("watch_wrong_owner_and_generation", test_watch_wrong_owner_and_generation),
            ("watch_db_binding_checks", test_watch_db_binding_checks),
            ("watch_boot_mismatch_and_expired", test_watch_boot_mismatch_and_expired),
            ("watch_longer_preserved", test_watch_longer_preserved),
            ("probe4_blocked_release_leased", test_blocked_release_leased),
            ("probe4_blocked_release_unleased", test_blocked_release_unleased),
            ("probe7_repair_before_release", test_repair_before_release),
            ("probe7_lease_300_repaired", test_lease_300_repaired),
            ("probe6_speaker_restart_while_watching", test_speaker_restart_while_watching),
            ("database_extra_rights_and_owner_refused", test_extra_rights_and_owner_refused_last),
        ]
        if pg.major != "16":
            slow = {
                "probe4_blocked_release_leased",
                "probe4_blocked_release_unleased",
                "probe7_lease_300_repaired",
                "probe6_speaker_restart_while_watching",
            }
            tests = [(name, fn) for name, fn in tests if name not in slow]
        return tests

    for major in ("16", "18"):
        pg = Postgres(ctx, major, pick_image(PG_IMAGES[major]), None)
        try:
            for name, fn in major_tests(pg):
                run(f"pg{major}_{name}", fn)
        finally:
            pg.cleanup()

    return passed, failures


def main():
    if len(sys.argv) != 2:
        print("usage: test-upgrade-helper.py <path-to-prefixdctl>", file=sys.stderr)
        return 2
    pctl = Path(sys.argv[1]).resolve()
    if not pctl.is_file():
        print(f"prefixdctl not found: {pctl}", file=sys.stderr)
        return 2
    require(
        controller_owner("fra1", "00000000-0000-4000-8000-000000000001")
        == "prefixd.fra1.6bec5166e567c666",
        "owner derivation mismatch",
    )
    with tempfile.TemporaryDirectory(prefix="prefixd-uh-") as folder:
        ctx = Context(pctl, Path(folder))
        try:
            ctx.rust = Rustbgpd(ctx, pick_image([RUSTBGPD]))
            passed, failures = run_tests(ctx)
        finally:
            ctx.cleanup()
        print(f"\n{len(passed)} passed, {len(failures)} failed", flush=True)
        for name, error in failures:
            print(f"FAILED {name}: {error}", flush=True)
        return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
