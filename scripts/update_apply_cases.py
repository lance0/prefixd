#!/usr/bin/env python3
"""Regression cases for update apply and back, registered with the live lab."""

import datetime
import functools
import json
import re
import shutil
import sys
import time
import uuid


def _docker_fault(ctx, mode):
    real = shutil.which("docker")
    if not real:
        raise AssertionError("docker executable not found")
    folder = ctx.work_root / f"{mode}-{uuid.uuid4().hex[:8]}"
    folder.mkdir(mode=0o700, parents=True)
    flag = folder / "active"
    wrapper = folder / "docker"
    wrapper.write_text(f"""#!{sys.executable}
import os, subprocess, sys, time
real, mode, flag = {real!r}, {mode!r}, {str(flag)!r}
args = sys.argv[1:]
if mode == "cleanup" and "rm" in args and "-f" in args and not os.path.exists(flag):
    for target in args[args.index("rm") + 1:]:
        if target.startswith("-"):
            continue
        result = subprocess.run([real, "inspect", "--format", "{{{{.Name}}}}", target],
                                capture_output=True, text=True, timeout=10)
        if result.returncode == 0 and "prefixd-upgrade-helper-" in result.stdout:
            open(flag, "x").close()
            time.sleep(35)
            break
elif os.path.exists(flag):
    if mode == "slow" and (("compose" in args and "config" in args) or
        ("image" in args and "inspect" in args) or ("run" in args and "compose" not in args)):
        time.sleep(4.2)
    if mode == "dashboard" and {{"compose", "up", "dashboard", "--no-deps"}}.issubset(args):
        sys.exit("simulated dashboard replace failure")
os.execv(real, [real, *args])
""")
    wrapper.chmod(0o700)
    return folder, flag


def _assert_unreadable_journal(h, stack, out, code, label):
    h.require(code == 14, f"{label} exited {code}, expected 14\n{out}")
    h.require(
        "Upgrade not started" not in out,
        f"{label} reported an unreadable journal as not started\n{out}",
    )
    h.require(
        re.search(r"keep both databases|both databases", out, re.I),
        f"{label} did not say that both databases stay\n{out}",
    )
    h.require("upgrading.md" in out, f"{label} did not link the upgrade guide\n{out}")
    h.assert_no_secrets(stack, out, f"{label} output")


def _large_db_rollback(h, ctx, major):
    with h.Stack(ctx, major, "large-db-rollback") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        base_bytes = int(stack.sql("SELECT pg_database_size('prefixd')"))
        stack.note(f"baseline database size: {base_bytes} bytes")
        stack.sql(
            """
            INSERT INTO events (
                event_id, external_event_id, source, event_timestamp, ingested_at,
                victim_ip, vector, protocol, bps, pps, top_dst_ports_json, confidence,
                outcome, outcome_reason
            )
            SELECT
                gen_random_uuid(),
                'ext-' || g,
                'fastnetmon',
                now() - (g || ' seconds')::interval,
                now() - (g || ' seconds')::interval,
                '198.51.100.' || ((g % 250) + 1),
                'udp_flood',
                17,
                1000000 + g,
                10000 + g,
                '[53,123]',
                0.9,
                'mitigated',
                repeat('r', 220) || g
            FROM generate_series(1, 250000) AS g;
            """,
            timeout=180,
        )
        stack.sql(
            """
            INSERT INTO audit_log (
                audit_id, timestamp, schema_version, actor_type, actor_id,
                action, target_type, target_id, details_json
            )
            SELECT
                gen_random_uuid(),
                now() - (g || ' seconds')::interval,
                1,
                'system',
                'seed',
                'seed_entry',
                'mitigation',
                'target-' || g,
                jsonb_build_object('pad', repeat('y', 250), 'seq', g)::text
            FROM generate_series(1, 120000) AS g;
            """,
            timeout=180,
        )
        stack.sql("CHECKPOINT; ANALYZE;", timeout=120)
        large_bytes = int(stack.sql("SELECT pg_database_size('prefixd')"))
        stack.note(
            f"seeded database size: {large_bytes} bytes "
            f"({large_bytes / max(base_bytes, 1):.1f}x baseline)"
        )
        run = h.ApplyRun(stack, [], barrier="pinned")
        ctx.lab.wait_reached("pinned", timeout=300)
        h.inject_migration_failure(stack)
        released = time.monotonic()
        ctx.lab.release("pinned")
        code = run.wait(timeout=420)
        elapsed = time.monotonic() - released
        out = run.stdout + run.stderr
        stack.note(f"large database rollback exited {code} after {elapsed:.1f}s")
        h.require(code == 1, f"large database rollback exited {code}\n{out}")
        h.require(
            "swap failed" not in out.lower()
            and "old configuration check timed out" not in out.lower(),
            f"large database rollback reported a timeout or swap failure\n{out}",
        )
        _assert_restored(h, stack, before, seed, out)


def _assert_restored(h, stack, before, seed, out):
    h.wait_old_running(stack)
    h.require(h.pins_kind(stack, before) == "old", "rollback left new pins")
    oids = stack.db_oids()
    failed = [name for name in oids if name.startswith("prefixd_failed_")]
    h.require(
        len(failed) == 1 and oids[failed[0]] == before["oids"]["prefixd"],
        f"failed database missing: {oids}",
    )
    h.require(
        "Speaker:" in out and f"prefixd {h.SOURCE} is running again with your data" in out,
        out,
    )
    h.assert_no_secrets(stack, out, "rollback")
    h.assert_active_rules_survive(stack, before, seed)


def _slow_docker_rollback(h, ctx, major):
    for case in ("slow-docker-rollback", "slow-docker-returning"):
        with h.Stack(ctx, major, case) as stack:
            seed = stack.seed()
            before = h.base_before(stack, seed)
            bin_dir, flag = _docker_fault(ctx, "slow")
            try:
                run = h.ApplyRun(stack, [], barrier="pinned,rollback", path_prefix=bin_dir)
                ctx.lab.wait_reached("pinned", timeout=180)
                h.inject_migration_failure(stack)
                ctx.lab.release("pinned")
                ctx.lab.wait_reached("rollback", timeout=180)
                flag.touch()
                resume = case == "slow-docker-returning"
                if resume:
                    run.kill9()
                    h.require(stack.state()["phase"] == "returning", "return not recorded")
                    stack.monitor = h.ContainerMonitor(stack)
                    stack.monitor.start()
                    run = h.ApplyRun(stack, [], path_prefix=bin_dir)
                else:
                    ctx.lab.release("rollback")
                code = run.wait(timeout=420)
                out = run.stdout + run.stderr
                h.require(code == 1 and "old configuration check timed out" not in out.lower(), out)
                if resume:
                    stack.monitor.stop()
                    h.require(
                        f"{h.TARGET} failed" not in out
                        and not any(
                            e[1] == ctx.lab.new_controller_id and e[2]
                            for e in stack.monitor.snapshot()
                        ),
                        "returning resume restarted the failed new version",
                    )
                else:
                    h.require(
                        re.search(r"Speaker: \d+ leased rules", out)
                        and re.search(r"Observed lease end|No live lease observed", out),
                        out,
                    )
                _assert_restored(h, stack, before, seed, out)
            finally:
                shutil.rmtree(bin_dir, ignore_errors=True)


def _journal_unwritable_goback(h, ctx, major):
    with h.Stack(ctx, major, "journal-unwritable-goback") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        run = h.ApplyRun(stack, [], barrier="pinned")
        ctx.lab.wait_reached("pinned", timeout=180)
        h.inject_migration_failure(stack)
        pdir = stack.project / ".prefixd"
        pdir.chmod(0o500)
        try:
            ctx.lab.release("pinned")
            code = run.wait(timeout=240)
        finally:
            pdir.chmod(0o700)
        out = run.stdout + run.stderr
        h.require(code == 14, f"journal-unwritable go back exited {code}\n{out}")
        h.require(
            "Speaker:" in out or "Speaker rules and lease end: unknown" in out,
            "missing speaker evidence after a failed journal write",
        )
        h.require(
            "Upgrade not started" not in out,
            f"journal-unwritable go back reported not started\n{out}",
        )
        h.require(
            "Controller running" not in out,
            f"journal-unwritable go back reported a restarting controller as running\n{out}",
        )
        h.require(
            re.search(r"PREFIXD IS NOT RUNNING|prefixd is stopped|not running", out),
            f"journal-unwritable go back did not say prefixd is stopped\n{out}",
        )
        h.require(
            re.search(r"free space|permissions?", out, re.I),
            f"journal-unwritable go back did not name space or permissions\n{out}",
        )
        h.require(
            f"Next: prefixdctl --token-file '{stack.cli_token_path()}' update back" in out,
            f"journal-unwritable go back did not name back as next\n{out}",
        )
        h.require(
            "update apply" not in out,
            f"journal-unwritable go back named apply as next\n{out}",
        )
        controller = stack.container_snapshot("prefixd-rustbgpd")
        h.require(
            controller is not None
            and not controller["running"]
            and controller["status"] != "restarting",
            f"journal-unwritable go back left the new controller active\n{controller}",
        )
        h.require(
            h.pins_kind(stack, before) == "new",
            "journal-unwritable go back changed the new pins unexpectedly",
        )
        oids = stack.db_oids()
        h.require(h.COPY in oids, "journal-unwritable go back lost the copy")
        h.require(
            not any(name.startswith("prefixd_failed_") for name in oids),
            "journal-unwritable go back swapped without a saved journal",
        )
        h.require(
            stack.sql("SELECT max(version) FROM schema_migrations", db=h.COPY)
            == str(h.SOURCE_SCHEMA),
            f"journal-unwritable go back copy is not at schema {h.SOURCE_SCHEMA}",
        )
        h.assert_no_secrets(stack, out, "journal-unwritable go back output")

        back = h.ApplyRun(stack, [], command="back")
        bcode = back.wait(timeout=360)
        bout = back.stdout + back.stderr
        h.require(bcode == 1, f"back after journal permissions fix exited {bcode}\n{bout}")
        h.wait_old_running(stack, timeout=150)
        h.require(
            stack.schema() == h.SOURCE_SCHEMA,
            f"back after journal fix did not restore schema {h.SOURCE_SCHEMA}",
        )
        h.require(h.pins_kind(stack, before) == "old", "back after journal fix pins are not old")
        h.assert_no_secrets(stack, bout, "back after journal fix output")
        h.assert_active_rules_survive(stack, before, seed)


def _cron_dashboard_rollback(h, ctx, major):
    for case in ("cron-dashboard-rollback", "cron-dashboard-failure"):
        with h.Stack(ctx, major, case) as stack:
            seed = stack.seed()
            before = h.base_before(stack, seed)
            bin_dir, flag = _docker_fault(ctx, "dashboard")
            try:
                run = h.ApplyRun(stack, [], barrier="pinned,rollback", path_prefix=bin_dir)
                ctx.lab.wait_reached("pinned", timeout=180)
                h.inject_migration_failure(stack)
                ctx.lab.release("pinned")
                ctx.lab.wait_reached("rollback", timeout=180)
                services = ("prefixd-rustbgpd", "dashboard")
                stack.compose("pull", *services, timeout=180)
                stack.compose("up", "-d", "--no-build", *services, timeout=180)
                h.wait_for(
                    "cron dashboard on new image",
                    lambda: (
                        stack.container_snapshot("dashboard")["image_id"]
                        == ctx.lab.new_dashboard_id
                    ),
                    timeout=60,
                )
                if case == "cron-dashboard-failure":
                    flag.touch()
                ctx.lab.release("rollback")
                code = run.wait(timeout=300)
                out = run.stdout + run.stderr
                h.require(code == 1, f"cron rollback exited {code}\n{out}")
                _assert_restored(h, stack, before, seed, out)
                if flag.exists():
                    h.require(
                        "dashboard could not be restored" in out
                        and "up -d --no-deps dashboard" in out,
                        out,
                    )
                    continue
                dashboard = stack.container_snapshot("dashboard")
                h.require(
                    dashboard["running"] and dashboard["image_id"] == ctx.lab.old_dashboard_id,
                    f"cron rollback did not restore the old dashboard image {dashboard}",
                )
                stack.wait_healthy()
                h.finish_retry(stack, before, seed)
            finally:
                shutil.rmtree(bin_dir, ignore_errors=True)


def _lease_without_rules(h, ctx, major):
    with h.Stack(ctx, major, "lease-without-rules") as stack:
        out = stack.ctl(
            "mitigations",
            "create",
            "203.0.113.30",
            "--protocol",
            "udp",
            "--dst-ports",
            "53",
            "--ttl-seconds",
            "600",
            "--reason",
            "temporary leased rule",
        )
        mid = h.find_uuid(out)
        h.require(mid, f"no mitigation id from create: {out[:300]}")
        stack.sampler.wait_routes({"203.0.113.30/32"}, timeout=30)
        stack.ctl("mitigations", "withdraw", mid, "--reason", "clear all rules")
        h.wait_for(
            "withdrawn",
            lambda: (
                stack.sql(
                    "SELECT count(*) FROM mitigations "
                    "WHERE status IN ('active','pending','escalated')"
                )
                == "0"
                and stack.sql("SELECT count(*) FROM withdrawal_requests WHERE completed_at IS NULL")
                == "0"
            ),
            timeout=30,
        )

        def live_lease_without_intent():
            try:
                status, body = h.http_get(
                    stack.api_base + "/v1/health/detail",
                    token=stack.token("cli.token"),
                    timeout=5,
                )
            except Exception:
                return None
            if status != 200:
                return None
            try:
                detail = json.loads(body)
            except Exception:
                return None
            lease = (detail.get("speaker") or {}).get("lease") or {}
            if (
                lease.get("has_leased_intent") is False
                and (lease.get("remaining_seconds") or 0) > 0
            ):
                return lease
            return None

        lease = h.wait_for(
            "live speaker lease without leased intent",
            live_lease_without_intent,
            timeout=120,
        )
        stack.note(f"live lease without leased rules: {json.dumps(lease, sort_keys=True)}")
        before = {"env": stack.env_path().read_text()}
        real = shutil.which("docker")
        h.require(real, "docker executable not found")
        bin_dir = stack.logs / "hold-delay"
        bin_dir.mkdir(mode=0o700)
        marker = bin_dir / "delayed"
        # Pass through the real hold protocol, but keep the Docker client
        # alive past READ. The host may discard it as soon as it sees released.
        wrapper = bin_dir / "docker"
        wrapper.write_text(f"""#!{sys.executable}
import os, subprocess, sys, time
from pathlib import Path
args = [{real!r}, *sys.argv[1:]]
if args[-2:] != ["upgrade-helper", "hold"]:
    os.execv(args[0], args)
with subprocess.Popen(args, stdout=subprocess.PIPE) as child:
    for line in child.stdout:
        if line.strip() == b"released":
            Path({str(marker)!r}).touch()
        sys.stdout.buffer.write(line)
        sys.stdout.buffer.flush()
    if child.wait(timeout=15):
        sys.exit(child.returncode)
    time.sleep(15)
""")
        wrapper.chmod(0o700)
        run = h.ApplyRun(stack, [], path_prefix=bin_dir)
        code = run.wait(timeout=360)
        out = run.stdout + run.stderr
        h.require(marker.exists(), f"missed release delay\n{out}")
        h.require(code == 0 and "timed out" not in out.lower(), out)
        h.require(
            "unexpected lease" not in out.lower() and "upgrade helper exited" not in out.lower(),
            out,
        )
        h.require("ten minutes" in out and "four minutes" not in out, out)
        h.require(f"prefixd {h.TARGET} is running" in out, out)
        h.wait_new_running(stack, timeout=120)
        h.require(stack.schema() == h.TARGET_SCHEMA, "lease-without-rules did not migrate")
        h.require(h.pins_kind(stack, before) == "new", "lease-without-rules pins are not new")
        h.require(
            stack.container_snapshot("dashboard")["image_id"] == ctx.lab.new_dashboard_id,
            "lease-without-rules dashboard is not new",
        )
        h.wait_for(
            "no speaker routes after lease-only upgrade",
            lambda: (
                stack.sampler.latest() is not None
                and stack.sampler.latest().rc == 0
                and not stack.sampler.latest().routes
            ),
            timeout=30,
        )
        h.require(
            not stack.state_path().exists(), "lease-without-rules left the upgrade journal behind"
        )
        h.assert_no_secrets(stack, out, "lease-without-rules output")


def _unknown_leased_rules(h, ctx, major):
    with h.Stack(ctx, major, "unknown-leased-rules") as stack:
        seed = stack.seed()
        out = stack.ctl(
            "mitigations",
            "create",
            "203.0.113.60",
            "--protocol",
            "udp",
            "--dst-ports",
            "53",
            "--ttl-seconds",
            "1800",
            "--reason",
            "rule unknown to the database",
        )
        extra_id = h.find_uuid(out)
        h.require(extra_id, f"no mitigation id from create: {out[:300]}")
        stack.sampler.wait_routes({"203.0.113.60/32"}, timeout=30)
        stack.wait_healthy()
        stack.sql(
            f"DELETE FROM flowspec_announcements WHERE mitigation_id='{extra_id}'; "
            f"DELETE FROM mitigations WHERE mitigation_id='{extra_id}';"
        )
        sample = stack.sampler.latest()
        h.require(
            sample is not None and sample.rc == 0 and "203.0.113.60/32" in sample.routes,
            "speaker does not still hold the unknown leased rule",
        )
        before = h.base_before(stack, seed)
        run = h.ApplyRun(stack, [])
        code = run.wait(timeout=180)
        out = run.stdout + run.stderr
        h.require(code == 7, f"unknown leased rules apply exited {code}\n{out}")
        h.require(
            re.search(r"leased rules?", out, re.I)
            and re.search(r"database|speaker|does not know|unknown", out, re.I),
            f"unknown leased rules refusal is unclear\n{out}",
        )
        h.require(
            "Backup tested:" not in out,
            f"unknown leased rules were refused only after rehearsal\n{out}",
        )
        h.require(
            f"Type {h.TARGET} to start" not in out,
            f"unknown leased rules were refused only after confirmation\n{out}",
        )
        h.require(
            "#rollback" not in out,
            f"pre-stop unknown leased rules error links to rollback\n{out}",
        )
        h.require(
            stack.env_path().read_text() == before["env"],
            "unknown leased rules refusal changed .env",
        )
        h.require(
            not stack.state_path().exists(),
            "unknown leased rules refusal wrote an upgrade journal",
        )
        oids = stack.db_oids()
        h.require(h.COPY not in oids, "unknown leased rules refusal created a copy")
        h.require(
            not any(name.startswith("prefixd_failed_") for name in oids),
            "unknown leased rules refusal created a failed database",
        )
        controller = stack.container_snapshot("prefixd-rustbgpd")
        h.require(
            controller is not None
            and controller["running"]
            and controller["image_id"] == before["controller"]["image_id"],
            "unknown leased rules refusal changed the running controller",
        )
        h.require(
            stack.schema() == h.SOURCE_SCHEMA,
            "unknown leased rules refusal changed the schema",
        )
        h.require(
            "Upgrade helper: The speaker has leased rules not in the database" in out,
            "the fixed helper diagnostic did not reach the operator",
        )
        h.assert_no_secrets(stack, out, "unknown leased rules output")
        h.assert_active_rules_survive(stack, before, seed)


def _old_started_at_copied(h, ctx, major):
    with h.Stack(ctx, major, "old-started-at-copied") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        old_cid = before["controller"]["id"]
        run = h.ApplyRun(stack, [], barrier="copied")
        ctx.lab.wait_reached("copied", timeout=180)
        copy_oid = stack.db_oids().get(h.COPY)
        h.require(copy_oid is not None, "copy database is missing at copied")
        started = h.docker("start", old_cid, timeout=30, check=False)
        h.require(
            started.returncode == 0,
            f"starting the old controller failed ({started.returncode}): {started.stderr}",
        )
        h.wait_for(
            "old controller container running at copied",
            lambda: stack.container_snapshot("prefixd-rustbgpd")["running"],
            timeout=30,
        )
        ctx.lab.release("copied")
        code = run.wait(timeout=240)
        out = run.stdout + run.stderr
        h.require(code == 1, f"old-started-at-copied exited {code}\n{out}")
        h.require(
            re.search(r"controller", out, re.I)
            and re.search(r"running|started|restarted", out, re.I),
            f"old-started-at-copied did not name the running controller\n{out}",
        )
        h.require(
            f"prefixd {h.TARGET} is running" not in out,
            f"old-started-at-copied completed the forward upgrade\n{out}",
        )
        h.wait_old_running(stack, timeout=150)
        h.require(
            stack.schema() == h.SOURCE_SCHEMA,
            f"old-started-at-copied did not keep schema {h.SOURCE_SCHEMA}",
        )
        h.require(h.pins_kind(stack, before) == "old", "old-started-at-copied pins are not old")
        oids = stack.db_oids()
        h.require(h.COPY not in oids, "old-started-at-copied did not archive the copy")
        archived = [
            name for name in oids if re.fullmatch(h.COPY + r"_\d{8}_\d{6}_[0-9a-f]{8}", name)
        ]
        h.require(
            len(archived) == 1 and oids[archived[0]] == copy_oid,
            "old-started-at-copied did not preserve the archived copy identity",
        )
        h.require(
            not any(name.startswith("prefixd_failed_") for name in oids),
            "old-started-at-copied created a failed database",
        )
        h.require(
            not stack.state_path().exists(),
            "old-started-at-copied left the upgrade journal behind",
        )
        h.assert_no_secrets(stack, out, "old-started-at-copied output")
        h.assert_active_rules_survive(stack, before, seed)


def _late_handoff(h, ctx, major):
    with h.Stack(ctx, major, "late-handoff") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        run = h.ApplyRun(stack, [], barrier="final")
        ctx.lab.wait_reached("final", timeout=180)
        oid = stack.db_oids()[h.COPY]
        # Hold the final sync past the host budget, even if the helper
        # still holds its fence when the host resumes.
        time.sleep(8.2)
        ctx.lab.release("final")
        code = run.wait(timeout=180)
        h.require(code == 1 and "handoff took too long" in run.stdout, run.stdout)
        h.wait_old_running(stack)
        h.require(h.pins_kind(stack, before) == "old", "late handoff published new pins")
        h.require(not stack.state_path().exists(), "late handoff left the journal")
        h.require(
            any(k.startswith(h.COPY + "_") and v == oid for k, v in stack.db_oids().items()),
            "late handoff lost the original copy",
        )
        h.assert_active_rules_survive(stack, before, seed)


def _pg_restart_starting(h, ctx, major):
    with h.Stack(ctx, major, "pg-restart-starting") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        run = h.ApplyRun(stack, [], barrier="starting,unavailable")
        ctx.lab.wait_reached("starting", timeout=180)
        stack.compose("stop", "postgres", timeout=60)
        ctx.lab.release("starting")
        try:
            ctx.lab.wait_reached("unavailable", timeout=15)
        finally:
            stack.compose("start", "postgres", timeout=60)
        h.wait_for(
            "PostgreSQL accepts queries after restart",
            lambda: stack.sql("SELECT 1", check=False) == "1",
            timeout=15,
        )
        ctx.lab.release("unavailable")
        code = run.wait(timeout=360)
        out = run.stdout + run.stderr
        h.require(code == 0, f"pg-restart-starting exited {code}\n{out}")
        h.require(
            "PostgreSQL state could not be read" not in out
            and "The controller exited twice" not in out,
            f"pg-restart-starting failed on the transient read\n{out}",
        )
        h.require(
            f"prefixd {h.TARGET} is running" in out,
            f"pg-restart-starting output misses success\n{out}",
        )
        h.wait_new_running(stack, timeout=120)
        h.require(
            stack.schema() == h.TARGET_SCHEMA,
            "pg-restart-starting did not migrate",
        )
        h.require(h.pins_kind(stack, before) == "new", "pg-restart-starting pins are not new")
        h.require(
            stack.container_snapshot("dashboard")["image_id"] == ctx.lab.new_dashboard_id,
            "pg-restart-starting dashboard is not new",
        )
        h.require(
            not stack.state_path().exists(),
            "pg-restart-starting left the upgrade journal behind",
        )
        h.assert_no_secrets(stack, out, "pg-restart-starting output")
        h.assert_active_rules_survive(stack, before, seed)


def _expired_rule_at_ready(h, ctx, major):
    with h.Stack(ctx, major, "expired-rule-at-ready") as stack:
        victim = "203.0.113.55"
        prefix = victim + "/32"
        out = stack.ctl(
            "mitigations",
            "create",
            victim,
            "--protocol",
            "udp",
            "--dst-ports",
            "53",
            "--ttl-seconds",
            "100",
            "--reason",
            "only rule expires during stop",
        )
        mid = h.find_uuid(out)
        h.require(mid, f"no mitigation id from create: {out[:300]}")
        stack.sampler.wait_routes({prefix}, timeout=30)
        stack.wait_healthy()
        before = {"env": stack.env_path().read_text()}
        run = h.ApplyRun(stack, [], barrier="pinned")
        ctx.lab.wait_reached("pinned", timeout=240)
        sample = stack.sampler.latest()
        pinned_remaining = (
            sample.routes.get(prefix, {}).get("remaining_ms")
            if sample is not None and sample.rc == 0
            else None
        )
        stack.note(f"expired rule lease remaining at pinned: {pinned_remaining} ms")
        expires_text = stack.sql(
            "SELECT to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US') "
            f"FROM mitigations WHERE mitigation_id='{mid}'"
        )
        expires = datetime.datetime.fromisoformat(expires_text).replace(tzinfo=datetime.UTC)
        wait_seconds = (expires - datetime.datetime.now(datetime.UTC)).total_seconds() + 3
        if wait_seconds > 0:
            time.sleep(min(wait_seconds, 130))
        held = stack.sampler.latest()
        h.require(
            held is not None and held.rc == 0 and prefix in held.routes,
            "expired leased rule vanished before the new controller started",
        )
        ctx.lab.release("pinned")
        code = run.wait(timeout=300)
        stdout = run.stdout
        out = stdout + run.stderr
        h.require(code == 0, f"expired-rule-at-ready exited {code}\n{out}")
        h.wait_new_running(stack, timeout=120)
        stack.require_ready(timeout=60)
        try:
            status, body = h.http_get(
                stack.api_base + "/v1/health/detail",
                token=stack.token("cli.token"),
                timeout=5,
            )
        except Exception:
            status, body = 0, ""
        ready_lease = None
        if status == 200:
            try:
                detail = json.loads(body)
                ready_lease = (detail.get("speaker") or {}).get("lease")
            except Exception:
                ready_lease = None
        evidence = [
            line
            for line in stdout.splitlines()
            if "Planned latest lease end" in line
            or "Observed lease end" in line
            or "leased rules" in line
        ]
        stack.note(
            "expired rule lease evidence at ready: "
            f"{json.dumps(ready_lease, sort_keys=True)} | {' | '.join(evidence)}"
        )
        h.wait_for(
            "expired rule removed after ready",
            lambda: (
                stack.sampler.latest() is not None
                and stack.sampler.latest().rc == 0
                and prefix not in stack.sampler.latest().routes
                and stack.sql(
                    "SELECT count(*) FROM mitigations "
                    f"WHERE mitigation_id='{mid}' AND status IN ('active','escalated')"
                )
                == "0"
            ),
            timeout=60,
        )
        latest = stack.sampler.latest()
        h.require(
            latest is not None and latest.rc == 0 and prefix not in latest.routes,
            "expired leased rule still present after cleanup",
        )
        h.require(
            stack.container_snapshot("dashboard")["image_id"] == ctx.lab.new_dashboard_id,
            "expired-rule-at-ready dashboard is not new",
        )
        h.require(
            h.pins_kind(stack, before) == "new",
            "expired-rule-at-ready pins are not new",
        )
        h.require(
            f"prefixd {h.TARGET} is running" in out,
            f"expired-rule-at-ready output misses success\n{out}",
        )
        h.require(
            not stack.state_path().exists(),
            "expired-rule-at-ready left the upgrade journal behind",
        )
        h.assert_no_secrets(stack, out, "expired-rule-at-ready output")


def _source_0310(h, ctx, major):
    with h.Stack(ctx, major, "source-0310", source="0.31.0") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        run = h.ApplyRun(stack, [])
        code = run.wait(timeout=180)
        out = run.stdout + run.stderr
        h.require(code == 7, f"source-0310 apply exited {code}\n{out}")
        h.require(
            re.search(r"0\.32\.0", out),
            f"source-0310 refusal does not direct the 0.32.0 step\n{out}",
        )
        h.require(
            "upgrading.md#" in out and "#rollback" not in out,
            f"source-0310 refusal linked the wrong guide section\n{out}",
        )
        h.require(
            not re.search(r"Next:.*update apply 0\.32\.0", out),
            f"source-0310 refused but printed a non-working next apply\n{out}",
        )
        h.require(
            "Backup tested:" not in out and f"Type {h.TARGET} to start" not in out,
            f"source-0310 was refused after rehearsal or confirmation\n{out}",
        )
        h.require(
            stack.env_path().read_text() == before["env"],
            "source-0310 refusal changed .env",
        )
        controller = stack.container_snapshot("prefixd-rustbgpd")
        h.require(
            controller is not None
            and controller["running"]
            and controller["image_id"] == before["controller"]["image_id"],
            "source-0310 refusal changed the running 0.31.0 controller",
        )
        status, _body = h.http_get(stack.api_base + "/v1/ready", timeout=3)
        h.require(status == 200, f"source-0310 old controller not ready: HTTP {status}")
        h.require(
            stack.schema() == stack.source_schema,
            "source-0310 refusal changed the schema",
        )
        oids = stack.db_oids()
        h.require(h.COPY not in oids, "source-0310 refusal created a copy")
        h.require(
            not any(name.startswith("prefixd_failed_") for name in oids),
            "source-0310 refusal created a failed database",
        )
        h.require(
            not stack.state_path().exists(),
            "source-0310 refusal wrote an upgrade journal",
        )
        sample = stack.sampler.latest()
        h.require(
            sample is not None
            and sample.rc == 0
            and {victim + "/32" for victim in seed["victims"]}.issubset(sample.routes),
            "source-0310 refusal lost active speaker rules",
        )
        h.assert_no_secrets(stack, out, "source-0310 output")
        h.assert_active_rules_survive(stack, before, seed)


def _helper_cleanup_failure(h, ctx, major):
    with h.Stack(ctx, major, "helper-cleanup-failure") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        bin_dir, marker = _docker_fault(ctx, "cleanup")
        try:
            run = h.ApplyRun(stack, [], path_prefix=bin_dir)
            code = run.wait(timeout=480)
            out = run.stdout + run.stderr
            h.require(
                marker.exists(),
                "the helper removal timeout did not run",
            )
            h.require(
                code == 0,
                f"helper cleanup failure changed the upgrade result to {code}\n{out}",
            )
            h.require(
                "Upgrade not started" not in out,
                f"helper cleanup failure reported not started\n{out}",
            )
            h.require(
                f"prefixd {h.TARGET} is running" in out and "Done." in out,
                f"helper cleanup failure lost the success result\n{out}",
            )
            h.require(
                re.search(r"helper", out, re.I) and re.search(r"clean|remov|later", out, re.I),
                f"helper cleanup failure was not reported\n{out}",
            )
            h.require(
                not stack.state_path().exists(),
                "helper cleanup failure left the upgrade journal behind",
            )
            h.wait_new_running(stack, timeout=120)
            h.require(
                stack.schema() == h.TARGET_SCHEMA,
                "helper cleanup failure did not migrate",
            )
            h.require(
                h.pins_kind(stack, before) == "new",
                "helper cleanup failure pins are not new",
            )
            h.require(
                stack.container_snapshot("dashboard")["image_id"] == ctx.lab.new_dashboard_id,
                "helper cleanup failure dashboard is not new",
            )
            h.assert_no_secrets(stack, out, "helper cleanup failure output")
            h.assert_active_rules_survive(stack, before, seed)
        finally:
            shutil.rmtree(bin_dir, ignore_errors=True)


def _unreadable_journal(h, ctx, major):
    with h.Stack(ctx, major, "unreadable-journal-pinned") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        run = h.ApplyRun(stack, [], barrier="pinned")
        ctx.lab.wait_reached("pinned", timeout=180)
        run.kill9()
        journal_path = stack.state_path()
        original = journal_path.read_text()
        original_mode = journal_path.stat().st_mode & 0o777
        pinned_oids = stack.db_oids()
        journal_path.write_text("{ this is not valid json\n")
        journal_path.chmod(0o600)
        for command in ("back", "apply"):
            probe = h.ApplyRun(stack, [], command=command)
            code = probe.wait(timeout=120)
            out = probe.stdout + probe.stderr
            _assert_unreadable_journal(
                h, stack, out, code, f"unreadable journal {command} at pinned"
            )
            h.require(
                stack.db_oids() == pinned_oids,
                f"unreadable journal {command} changed the database set",
            )
            controller = stack.container_snapshot("prefixd-rustbgpd")
            h.require(
                controller is not None and not controller["running"],
                f"unreadable journal {command} started a controller",
            )
            h.require(
                stack.env_path().read_text() != before["env"],
                f"unreadable journal {command} restored old pins unexpectedly",
            )
        journal_path.write_text(original)
        journal_path.chmod(original_mode)
        back = h.ApplyRun(stack, [], command="back")
        bcode = back.wait(timeout=360)
        bout = back.stdout + back.stderr
        h.require(bcode == 1, f"back after restoring journal exited {bcode}\n{bout}")
        h.wait_old_running(stack, timeout=150)
        h.require(
            stack.schema() == h.SOURCE_SCHEMA,
            f"back after restoring journal schema is not {h.SOURCE_SCHEMA}",
        )
        h.require(
            h.pins_kind(stack, before) == "old",
            "back after restoring journal pins are not old",
        )
        h.assert_no_secrets(stack, bout, "back after restoring journal output")
        h.assert_active_rules_survive(stack, before, seed)

    with h.Stack(ctx, major, "unreadable-journal-start") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        journal_path = stack.state_path()
        journal_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        journal_path.write_text("{ this is not valid json\n")
        journal_path.chmod(0o600)
        run = h.ApplyRun(stack, [])
        code = run.wait(timeout=120)
        out = run.stdout + run.stderr
        _assert_unreadable_journal(h, stack, out, code, "unreadable journal at start")
        h.require(
            "Backup tested:" not in out and f"Type {h.TARGET} to start" not in out,
            f"unreadable journal at start ran rehearsal or confirmation\n{out}",
        )
        h.require(
            stack.env_path().read_text() == before["env"],
            "unreadable journal at start changed .env",
        )
        h.require(
            stack.schema() == h.SOURCE_SCHEMA,
            "unreadable journal at start changed the schema",
        )
        oids = stack.db_oids()
        h.require(h.COPY not in oids, "unreadable journal at start created a copy")
        h.require(
            not any(name.startswith("prefixd_failed_") for name in oids),
            "unreadable journal at start created a failed database",
        )
        controller = stack.container_snapshot("prefixd-rustbgpd")
        h.require(
            controller is not None
            and controller["running"]
            and controller["image_id"] == before["controller"]["image_id"],
            "unreadable journal at start disturbed the running controller",
        )
        h.assert_active_rules_survive(stack, before, seed)
        journal_path.unlink()
        h.finish_retry(stack, before, seed)


def register(harness):
    cases = {
        "large-db-rollback": _large_db_rollback,
        "slow-docker-rollback": _slow_docker_rollback,
        "journal-unwritable-goback": _journal_unwritable_goback,
        "cron-dashboard-rollback": _cron_dashboard_rollback,
        "lease-without-rules": _lease_without_rules,
        "unknown-leased-rules": _unknown_leased_rules,
        "old-started-at-copied": _old_started_at_copied,
        "pg-restart-starting": _pg_restart_starting,
        "late-handoff": _late_handoff,
        "expired-rule-at-ready": _expired_rule_at_ready,
        "source-0310": _source_0310,
        "helper-cleanup-failure": _helper_cleanup_failure,
        "unreadable-journal": _unreadable_journal,
    }
    return {name: functools.partial(case, harness) for name, case in cases.items()}
