"""Failure interleavings around a controller stop and a database promotion."""

import functools
import shutil
import subprocess
import sys


def _wrapper(stack, body):
    real = shutil.which("docker")
    if not real:
        raise AssertionError("docker executable not found")
    marker = stack.logs / "fault"
    wrapper = stack.logs / "docker"
    wrapper.write_text(f"""#!{sys.executable}
import os, subprocess, sys
from pathlib import Path
real, marker = {real!r}, Path({str(marker)!r})
args = sys.argv[1:]
{body}
os.execv(real, [real, *args])
""")
    wrapper.chmod(0o700)
    return marker


def _pending_stop(h, ctx, major):
    with h.Stack(ctx, major, "pending-stop") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        original = before["controller"]["id"]
        # Lose the stop reply. Hold completion until the next wait or start
        # request. A premature start succeeds against the still-running ID.
        marker = _wrapper(
            stack,
            f"""
if args[-4:] == ["stop", "-t", "65", "prefixd-rustbgpd"]:
    marker.write_text("pending")
    sys.exit(1)
if marker.exists() and marker.read_text() == "pending" and args[-1] == {original!r}:
    if args[-2] in ("wait", "start"):
        if args[-2] == "start":
            subprocess.run([real, *args], check=True, timeout=15)
        subprocess.run([real, "stop", "-t", "65", args[-1]], check=True, timeout=72, stdout=subprocess.DEVNULL)
        marker.write_text("completed")
        if args[-2] == "start":
            sys.exit(0)
""",
        )
        run = h.ApplyRun(stack, [], path_prefix=stack.logs)
        code = run.wait(timeout=240)
        out = run.stdout + run.stderr
        h.require(marker.read_text() == "completed" and code == 1, out)
        h.wait_old_running(stack, timeout=30)
        h.require(stack.container_snapshot("prefixd-rustbgpd")["id"] == original, out)
        h.require(stack.db_oids() == before["oids"] and not stack.state_path().exists(), out)
        h.assert_active_rules_survive(stack, before, seed)


def _block_start(stack, table):
    stack.sql(
        "CREATE FUNCTION lab_delay() RETURNS trigger LANGUAGE plpgsql AS $$ "
        "BEGIN PERFORM pg_sleep(150); RETURN NEW; END $$; "
        f"CREATE TRIGGER lab_delay BEFORE INSERT ON {table} "
        "FOR EACH ROW EXECUTE FUNCTION lab_delay()"
    )


def _promoted(h, ctx, major):
    with h.Stack(ctx, major, "promoted-drain") as stack:
        stack.seed()
        h.kill_at_row(stack, "swapped")
        oids = stack.db_oids()
        h.require(
            h.COPY not in oids and any(n.startswith("prefixd_failed_") for n in oids), str(oids)
        )
        _block_start(stack, "controller_ready")
        h.require(stack.plain_up().returncode == 0, "plain up failed")
        # The ready statement times out after four seconds. Suspend the
        # process at that write so its address survives until the stop.
        h.wait_for(
            "writing readiness on the promoted database",
            lambda: (
                stack.sql(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname='prefixd' "
                    "AND wait_event='PgSleep' AND query LIKE 'INSERT INTO controller_ready%'"
                )
                == "1"
            ),
            timeout=60,
        )
        controller = stack.container_snapshot("prefixd-rustbgpd")
        h.docker("kill", "--signal=STOP", controller["id"])
        h.require(stack.schema() == h.TARGET_SCHEMA, "plain up did not migrate the copy")
        run, _ = h.next_back(stack, expected_codes=(14,))
        out = run.stdout + run.stderr
        h.require(
            "follow the rollback guide" in out and "Cannot confirm the upgrade state" not in out,
            out,
        )
        h.require(stack.db_oids() == oids and stack.state()["phase"] == "forward_only", out)
        h.require(not stack.container_snapshot("prefixd-rustbgpd")["running"], out)


def _failed_drain(h, ctx, major):
    with h.Stack(ctx, major, "failed-drain") as stack:
        stack.seed()
        marker = _wrapper(
            stack,
            """
if args[-4:] == ["stop", "-t", "10", "prefixd-rustbgpd"]:
    subprocess.run([real, *args], check=True, timeout=22)
    marker.write_text("stopped")
    sys.exit(0)
if "psql" in args and args[-2:] == ["-d", "postgres"] and marker.exists():
    sql = sys.stdin.buffer.read()
    if b"pg_stat_activity" in sql and marker.read_text() == "stopped":
        marker.write_text("interrupted")
        sys.exit(1)
    sys.exit(subprocess.run([real, *args], input=sql, timeout=15).returncode)
""",
        )
        run = h.ApplyRun(stack, [], barrier="pinned", path_prefix=stack.logs)
        ctx.lab.wait_reached("pinned", timeout=180)
        _block_start(stack, "schema_migrations")
        ctx.lab.release("pinned")
        code = run.wait(timeout=240)
        out = run.stdout + run.stderr
        h.require(marker.read_text() == "interrupted" and code == 14, out)
        h.require(stack.state()["phase"] == "returning" and " update back" in out, out)
        h.require(h.COPY in stack.db_oids(), out)


def _unidentified(h, ctx, major):
    with h.Stack(ctx, major, "unidentified-session") as stack:
        stack.seed()
        h.kill_at_row(stack, "pinned")
        # A local session has no controller address. Its migration lock must
        # survive the stop. Release it by closing our own psql input only.
        with subprocess.Popen(
            ["docker", "exec", "-i", "prefixd-postgres", "psql", "-XqAt", "-U", "prefixd"],
            stdin=subprocess.PIPE,
        ) as client:
            try:
                client.stdin.write(
                    b"SET application_name='lab-migration'; SELECT pg_advisory_lock(0x707265666978646d);\n"
                )
                client.stdin.flush()
                locked = "SELECT count(*) FROM pg_locks JOIN pg_stat_activity USING(pid) WHERE application_name='lab-migration' AND locktype='advisory' AND granted"
                h.wait_for("migration lock", lambda: stack.sql(locked) == "1", timeout=15)
                run, _ = h.next_back(stack, expected_codes=(14,))
                out = run.stdout + run.stderr
                h.require(
                    "A migration is still running" in out
                    and f"{run.retry_prefix} update back" in out
                    and stack.sql(locked) == "1",
                    out,
                )
            finally:
                client.stdin.close()
                client.wait(timeout=15)
        h.next_back(stack, expected_codes=(1,))
        h.wait_old_running(stack, timeout=30)
        h.require(not stack.state_path().exists(), "return did not finish")


def register(h):
    return {
        "pending-stop": functools.partial(_pending_stop, h),
        "promoted-drain": functools.partial(_promoted, h),
        "failed-drain": functools.partial(_failed_drain, h),
        "unidentified-session": functools.partial(_unidentified, h),
    }
