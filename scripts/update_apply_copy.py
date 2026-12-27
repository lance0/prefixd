"""Copy outcomes and direct recovery after Compose removes all services."""

import re
import shutil
import sys
from functools import partial


def copy_fault(h, ctx, major, *, fault):
    with h.Stack(ctx, major, f"copy-{fault.lower()}") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        run = h.ApplyRun(stack, [], extra_env={"PREFIXD_UPDATE_COPY_FAULT": fault})
        code = run.wait(timeout=240)
        out = run.stdout + run.stderr
        h.assert_no_secrets(stack, out, "copy fault")
        h.require(h.pins_kind(stack, before) == "old", out)
        h.require(stack.schema() == h.SOURCE_SCHEMA, out)
        controller = stack.container_snapshot("prefixd-rustbgpd")
        h.require(controller and controller["id"] == before["controller"]["id"], out)
        oids = stack.db_oids()
        h.require(oids["prefixd"] == before["oids"]["prefixd"], out)
        h.require(
            h.COPY not in oids and not any(k.startswith("prefixd_failed_") for k in oids), out
        )
        h.assert_active_rules_survive(stack, before, seed)
        if fault == "lost-reply":
            h.require(code == 1 and "controller fence was lost" in out, out)
            h.wait_old_running(stack)
            (name,) = [k for k in oids if re.fullmatch(h.COPY + r"_\d{8}_\d{6}_[0-9a-f]{8}", k)]
            h.require(name in out and oids[name] not in before["oids"].values(), out)
            h.require(
                stack.sql("SELECT max(version) FROM schema_migrations", db=name)
                == str(h.SOURCE_SCHEMA),
                out,
            )
        else:
            h.require(code == 14 and "Copy outcome unknown" in out, out)
            h.require(not controller["running"] and controller["status"] == "exited", out)
            h.require(oids == before["oids"] and stack.state()["phase"] == "stopping", out)
            retry, _ = h.next_apply(stack)
            h.require("previous attempt ended before handoff" in retry.stdout, retry.stdout)
            h.wait_new_running(stack)
            h.require(
                stack.schema() == h.TARGET_SCHEMA and h.COPY in stack.db_oids(),
                retry.stdout,
            )
            h.assert_active_rules_survive(stack, before, seed)
        h.require(not stack.state_path().exists(), out)


def direct_resume(h, ctx, major, *, row, command):
    with h.Stack(ctx, major, f"direct-{command}") as stack:
        # A one-off `compose run` survives down. Use a regular service and
        # let Docker allocate a private port, then reuse it during recovery.
        override = stack.logs / "private-ingress.yaml"
        override.write_text('services:\n  nginx:\n    ports: !override ["127.0.0.1::80"]\n')
        stack.compose(
            "-f", "docker-compose.yml", "-f", str(override), "up", "-d", "--no-deps", "nginx"
        )
        port = stack.service_container("nginx")["NetworkSettings"]["Ports"]["80/tcp"][0]["HostPort"]
        stack.ingress = f"http://127.0.0.1:{port}"
        seed = stack.seed()
        before = h.base_before(stack, seed)
        h.kill_at_row(stack, row)
        h.require(stack.compose_down().returncode == 0, "compose down failed")
        h.require(not stack.containers(), "down did not remove the project containers")
        override.write_text(f'services:\n  nginx:\n    ports: !override ["127.0.0.1:{port}:80"]\n')
        wrapper = stack.logs / "docker"
        wrapper.write_text(f"""#!{sys.executable}
import os, sys
real = {shutil.which("docker")!r}
args = sys.argv[1:]
if "compose" in args and "up" in args and "nginx" in args:
    i = args.index("up")
    args[i:i] = ["-f", {str(override)!r}]
os.execv(real, [real, *args])
""")
        wrapper.chmod(0o700)
        api = stack.ingress
        run = h.ApplyRun(
            stack, [], command=command, barrier="support", api_override=api, path_prefix=stack.logs
        )
        ctx.lab.wait_reached("support", timeout=180)
        stack.reconnect_edge()
        ctx.lab.release("support")
        code = run.wait(timeout=360)
        out = run.stdout + run.stderr
        h.assert_no_secrets(stack, out, "direct resume")
        forward = command == "apply"
        h.require(code == (0 if forward else 1), out)
        (h.wait_new_running if forward else h.wait_old_running)(stack)
        h.require(h.http_get(api + "/v1/ready", timeout=5)[0] == 200, out)
        h.wait_for(
            "dashboard through restored nginx",
            lambda: h.http_get(api + "/login")[0] == 200,
            timeout=30,
        )
        h.require(not stack.state_path().exists(), out)
        h.require(h.pins_kind(stack, before) == ("new" if forward else "old"), out)
        h.assert_active_rules_survive(stack, before, seed)


def register(harness):
    return {
        "copy-lost-reply": partial(copy_fault, harness, fault="lost-reply"),
        "copy-57p03": partial(copy_fault, harness, fault="57P03"),
        "direct-apply": partial(direct_resume, harness, row="copied", command="apply"),
        "direct-back": partial(direct_resume, harness, row="swapped", command="back"),
    }
