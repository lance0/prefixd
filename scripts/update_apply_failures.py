#!/usr/bin/env python3
"""Live regression cases for lease and helper failures during update apply."""

import functools
import shutil
import sys
import time


def _pg_down_past_start_timeout(h, ctx, major):
    with h.Stack(ctx, major, "pg-down-start-timeout") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        run = h.ApplyRun(stack, [], barrier="pinned,starting")
        ctx.lab.wait_reached("pinned", timeout=180)
        stack.sql("ALTER DATABASE prefixd SET default_transaction_read_only = on", db="postgres")
        ctx.lab.release("pinned")
        ctx.lab.wait_reached("starting", timeout=180)
        stack.compose("stop", "postgres", timeout=60)
        try:
            released = time.monotonic()
            ctx.lab.release("starting")
            code = run.wait(timeout=150)
            elapsed = time.monotonic() - released
            controller = stack.container_snapshot("prefixd-rustbgpd")
        finally:
            stack.compose("start", "postgres", timeout=60)
        out = run.stdout + run.stderr
        stack.note(f"PostgreSQL down for {elapsed:.1f}s; apply exited {code}")
        h.require(elapsed >= 25 and code == 14, f"exit {code} after {elapsed:.1f}s\n{out}")
        h.require("PREFIXD IS NOT RUNNING" in out and "Controller running" not in out, out)
        h.require(
            f"{run.retry_prefix} update apply {stack.target}" in out,
            out,
        )
        stopped = controller and not controller["running"] and controller["status"] != "restarting"
        h.require(stopped, f"start timeout left controller active: {controller}")
        h.wait_for(
            "PostgreSQL ready", lambda: stack.sql("SELECT 1", db="postgres", check=False) == "1", 30
        )
        stack.sql("ALTER DATABASE prefixd RESET default_transaction_read_only", db="postgres")
        after = stack.container_snapshot("prefixd-rustbgpd")
        still_stopped = after and not after["running"] and after["status"] != "restarting"
        h.require(
            still_stopped and after["restart_count"] == controller["restart_count"], f"{after}"
        )
        state = stack.state()
        h.require(state and state.get("phase") == "final", "pg-down timeout lost the journal")
        h.assert_no_secrets(stack, out, "pg-down start timeout")
        h.finish_retry(stack, before, seed)


def _helper_dies_before_finish(h, ctx, major):
    with h.Stack(ctx, major, "helper-dies-before-finish") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        run = h.ApplyRun(stack, [], barrier="starting")
        ctx.lab.wait_reached("starting", timeout=180)
        listing = h.docker(
            "ps",
            "-a",
            "--no-trunc",
            "--filter",
            f"label=prefixd.upgrade.project={stack.project_name}",
            "--format",
            "{{.ID}} {{.Names}}",
            timeout=20,
        ).stdout
        rows = [line.split() for line in listing.splitlines() if line.strip()]
        h.require(
            len(rows) == 1
            and len(rows[0]) == 2
            and rows[0][1].startswith("prefixd-upgrade-helper-"),
            f"{rows}",
        )
        helper_id, helper_name = rows[0]
        stack.note(f"removing upgrade helper {helper_name} before finish")
        removed = h.docker("rm", "-f", helper_id, timeout=60, check=False)
        h.require(removed.returncode == 0, f"could not remove helper: {removed.stderr}")
        ctx.lab.release("starting")
        code = run.wait(timeout=300)
        out = run.stdout + run.stderr
        h.require(
            code == 1 and "Controller running. Upgrade incomplete." in out, f"exit {code}\n{out}"
        )
        h.require(
            "PREFIXD IS NOT RUNNING" not in out
            and f"{run.retry_prefix} update apply {stack.target}" in out,
            out,
        )
        h.assert_no_secrets(stack, out, "helper-dies-before-finish")
        h.wait_new_running(stack, timeout=150)
        stack.require_ready(timeout=60)
        h.require(
            stack.schema() == h.TARGET_SCHEMA and h.pins_kind(stack, before) == "new",
            "schema/pins",
        )
        state = stack.state()
        dash = stack.container_snapshot("dashboard")
        h.require(
            state
            and state.get("phase") == "ready"
            and dash["image_id"] == before["dashboard"]["image_id"],
            f"{state} {dash}",
        )
        h.finish_retry(stack, before, seed)


def _before_handoff(h, ctx, major, *, fault):
    with h.Stack(ctx, major, fault) as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        real = shutil.which("docker")
        h.require(real, "docker missing")
        marker = stack.logs / "fault"
        wrapper = stack.logs / "docker"
        wrapper.write_text(f"""#!{sys.executable}
import os, subprocess, sys, time
from pathlib import Path
real, mode, marker = {real!r}, {fault!r}, Path({str(marker)!r})
args = sys.argv[1:]
if args[-4:] == ["stop", "-t", "65", "prefixd-rustbgpd"]:
    subprocess.run([real, *args], check=True, timeout=72)
    marker.write_text("stopped")
    if mode == "stop-timeout":
        time.sleep(90)
    sys.exit(int(mode == "stop-lost-reply"))
if "df" in args and marker.exists() and mode == "slow-copy-diagnostic":
    if marker.read_text() == "measured":
        marker.write_text("delayed")
        time.sleep(10)
    else:
        marker.write_text("measured")
os.execv(real, [real, *args])
""")
        wrapper.chmod(0o700)
        copy = fault in ("before-create", "slow-copy-diagnostic")
        run = h.ApplyRun(
            stack,
            [],
            path_prefix=stack.logs,
            extra_env={"PREFIXD_UPDATE_COPY_FAULT": "before-create"} if copy else {},
        )
        code = run.wait(timeout=300)
        out = run.stdout + run.stderr
        expected = "delayed" if fault == "slow-copy-diagnostic" else "stopped"
        h.require(marker.is_file() and marker.read_text() == expected, f"missed {fault}: {out}")
        h.require(code == 1, f"{fault} exited {code}: {out}")
        h.require(f"{run.retry_prefix} update apply {stack.target}" in out, out)
        if copy:
            h.require("PostgreSQL did not make the copy" in out, out)
        h.wait_old_running(stack, timeout=30)
        h.require(
            stack.container_snapshot("prefixd-rustbgpd")["id"] == before["controller"]["id"], out
        )
        h.require(stack.db_oids() == before["oids"] and h.pins_kind(stack, before) == "old", out)
        h.require(not stack.state_path().exists(), out)
        h.assert_no_secrets(stack, out, fault)
        h.assert_active_rules_survive(stack, before, seed)


def _original_not_ready(h, ctx, major):
    with h.Stack(ctx, major, "original-not-ready") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        run = h.ApplyRun(
            stack,
            [],
            barrier="stopped",
            extra_env={"PREFIXD_UPDATE_COPY_FAULT": "before-create"},
        )
        ctx.lab.wait_reached("stopped", timeout=180)
        # Only new connections see the fault. The helper already holds the fence.
        stack.sql("ALTER DATABASE prefixd SET default_transaction_read_only = on", db="postgres")
        try:
            ctx.lab.release("stopped")
            code = run.wait(timeout=180)
            out = run.stdout + run.stderr
            h.require(code == 14 and "PostgreSQL did not make the copy" in out, out)
            h.require(f"Docker started prefixd {stack.source} again" in out, out)
            h.require("not ready" in out and "Docker keeps retrying" in out, out)
            h.require("docker logs --tail 50 prefixd" in out, out)
            h.require(f"{run.retry_prefix} update apply {stack.target}" in out, out)
            h.assert_no_secrets(stack, out, "original restart")
            h.require(
                h.pins_kind(stack, before) == "old" and stack.db_oids() == before["oids"], out
            )
            early, _ = h.next_apply(stack, expected_codes=(14,))
            h.require("Docker keeps retrying" in early.stdout, early.stdout)
            h.require(
                f"{early.retry_prefix} update apply {stack.target}" in early.stdout, early.stdout
            )
            controller = stack.container_snapshot("prefixd-rustbgpd")
            h.require(
                controller["id"] == before["controller"]["id"]
                and controller["restart_count"] >= 2
                and (controller["running"] or controller["status"] == "restarting"),
                f"old controller no longer retrying: {controller}",
            )
            h.require(stack.state()["phase"] == "stopping", "lost pre-handoff state")
        finally:
            stack.sql("ALTER DATABASE prefixd RESET default_transaction_read_only", db="postgres")
        h.wait_old_running(stack)
        h.require(stack.container_snapshot("prefixd-rustbgpd")["id"] == controller["id"], out)
        h.finish_retry(stack, before, seed)


def register(harness):
    cases = {
        **{
            name: functools.partial(_before_handoff, fault=name)
            for name in ("before-create", "slow-copy-diagnostic", "stop-lost-reply", "stop-timeout")
        },
        "original-not-ready": _original_not_ready,
        "pg-down-past-start-timeout": _pg_down_past_start_timeout,
        "helper-dies-before-finish": _helper_dies_before_finish,
    }
    return {name: functools.partial(case, harness) for name, case in cases.items()}
