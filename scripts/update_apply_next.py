#!/usr/bin/env python3
"""Build the isolated 0.33.0 lab target and run 0.32.0 -> 0.33.0 cases.

Build (run by the verifier under hostlock, once):
  python3 scripts/update_apply_next.py build --tree . --out <dir> \\
      --controller-base <0.32 lab controller tag> \\
      --dashboard-base <0.32 lab dashboard tag>

The target tree differs from this checkout only in the version (0.33.0) and
the template image pins. Debug binaries are copied over the existing lab
images; the dashboard image only gets a new label.
"""

import argparse
import functools
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

TARGET = "0.33.0"


# ---------------------------------------------------------------------------
# Build helper
# ---------------------------------------------------------------------------


def _run(args, cwd=None, env=None):
    print("+", " ".join(str(a) for a in args), flush=True)
    subprocess.run([str(a) for a in args], cwd=cwd, env=env, check=True)


def build(args):
    tree = Path(args.tree).resolve()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    isolated = out / "tree"
    if isolated.exists() or out.is_relative_to(tree):
        raise SystemExit("use a fresh output directory outside the checkout")
    shutil.copytree(
        tree,
        isolated,
        ignore=shutil.ignore_patterns(
            ".git", "target", "node_modules", ".next", "__pycache__", "*.pyc"
        ),
        symlinks=True,
    )
    cargo = isolated / "Cargo.toml"
    cargo_text = re.sub(
        r'(?m)^version = "0\.32\.0"$', f'version = "{TARGET}"', cargo.read_text(), count=1
    )
    if f'version = "{TARGET}"' not in cargo_text:
        raise SystemExit("could not set Cargo.toml version")
    cargo.write_text(cargo_text)
    lock = isolated / "Cargo.lock"
    lock_text = lock.read_text()
    lock_text = lock_text.replace(
        'name = "prefixd"\nversion = "0.32.0"',
        f'name = "prefixd"\nversion = "{TARGET}"',
        1,
    )
    lock.write_text(lock_text)
    compose = isolated / "docker-compose.yml"
    compose_text = compose.read_text()
    if ":0.32.0}" in compose_text:
        compose.write_text(compose_text.replace(":0.32.0}", f":{TARGET}}}"))

    env = os.environ.copy()
    target_root = Path(env.setdefault("CARGO_TARGET_DIR", str(out / "cargo-target")))
    if not target_root.is_absolute():
        target_root = isolated / target_root
    env["CARGO_TARGET_DIR"] = str(target_root)
    _run(
        [
            "cargo",
            "build",
            "--locked",
            "--features",
            "test-utils",
            "--bin",
            "prefixd",
            "--bin",
            "prefixdctl",
            "--example",
            "update_sampler",
        ],
        cwd=isolated,
        env=env,
    )
    target_dir = target_root / "debug"
    for name in ("prefixd", "prefixdctl"):
        shutil.copy2(target_dir / name, out / name)
    (out / "examples").mkdir(exist_ok=True)
    shutil.copy2(target_dir / "examples" / "update_sampler", out / "examples/update_sampler")

    controller_ctx = out / "image-controller"
    controller_ctx.mkdir()
    shutil.copy2(target_dir / "prefixd", controller_ctx / "prefixd")
    shutil.copy2(target_dir / "prefixdctl", controller_ctx / "prefixdctl")
    (controller_ctx / "Dockerfile").write_text(
        f"FROM {args.controller_base}\nCOPY prefixd prefixdctl /usr/local/bin/\n"
    )
    _run(
        ["docker", "build", "-t", args.controller_image, controller_ctx],
        cwd=out,
    )

    dashboard_ctx = out / "image-dashboard"
    dashboard_ctx.mkdir()
    (dashboard_ctx / "Dockerfile").write_text(
        f"FROM {args.dashboard_base}\n"
        f'LABEL org.opencontainers.image.version="{TARGET}"\n'
        f'LABEL prefixd.lab.target="{TARGET}"\n'
    )
    _run(
        ["docker", "build", "-t", args.dashboard_image, dashboard_ctx],
        cwd=out,
    )
    info = {
        "pctl": str(out / "prefixdctl"),
        "controller_image": args.controller_image,
        "dashboard_image": args.dashboard_image,
        "target": TARGET,
    }
    (out / "next-lab.json").write_text(json.dumps(info, indent=2) + "\n")
    print(json.dumps(info, indent=2))


# ---------------------------------------------------------------------------
# Lab cases
# ---------------------------------------------------------------------------


def _next_stack(h, ctx, major, case, **kwargs):
    kwargs.setdefault("nginx", True)
    return h.Stack(ctx, major, case, **kwargs)


def _ready_rows(stack, db="prefixd"):
    text = stack.sql(
        "SELECT COALESCE(json_agg(json_build_object("
        "'owner', owner, 'version', version, 'ready_at', ready_at)), '[]'::json) "
        "FROM controller_ready",
        db=db,
    )
    return json.loads(text or "[]")


def _active_counts(stack):
    text = stack.sql(
        "SELECT json_build_object('leased', count(owner), 'unleased', count(*) - count(owner)) "
        "FROM (SELECT expires_at, nullif(CASE WHEN action_type = 'blackhole' "
        "THEN action_params_json::jsonb -> 'blackhole' ->> 'owner' "
        "ELSE action_params_json::jsonb ->> 'injection_owner' END, '') AS owner "
        "FROM mitigations WHERE status IN ('active','escalated') "
        "AND origin_mode IS DISTINCT FROM 'dry-run') active"
    )
    return json.loads(text)


def _finish_success(h, stack, before, seed, run, timeout=420):
    code = run.wait(timeout=timeout)
    out = run.stdout + run.stderr
    h.require(code == 0, f"next success exited {code}\n{out}")
    h.require(f"prefixd {stack.target} is running" in run.stdout, f"missing success line\n{out}")
    h.wait_new_running(stack, timeout=30)
    h.require(
        stack.schema() == stack.target_schema,
        f"schema {stack.schema()} != {stack.target_schema}",
    )
    h.require(h.pins_kind(stack, before) == "new", "new pins missing")
    h.require(not stack.state_path().exists(), "next upgrade left the journal")
    h.assert_no_secrets(stack, out, "next success")
    h.assert_active_rules_survive(stack, before, seed)


def _next_success(h, ctx, major):
    with _next_stack(h, ctx, major, "next-success") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        rows = _ready_rows(stack)
        h.require(
            rows and any(row["version"] == stack.source for row in rows),
            f"old {stack.source} did not record a ready row: {rows}",
        )
        run = h.ApplyRun(stack, [])
        _finish_success(h, stack, before, seed, run)
        rows = _ready_rows(stack)
        h.require(
            any(row["version"] == stack.target for row in rows),
            f"new {stack.target} did not record a ready row: {rows}",
        )


def _seed_sign_ins(stack):
    stack.sql("""
        INSERT INTO tower_sessions.session (id,data,expiry_date)
        VALUES ('lab-session','',now()+interval '1 hour');
        WITH account AS (
            INSERT INTO oidc_identities (issuer,subject)
            VALUES ('https://id.example.net','lab') RETURNING identity_id
        )
        INSERT INTO oidc_grants (identity_id,role,config_hash,expires_at)
        SELECT identity_id,'viewer',repeat('x',32)::bytea,now()+interval '1 hour' FROM account;
        INSERT INTO oidc_logins (state_hash,browser_hash,config_hash,nonce,pkce_verifier,expires_at)
        VALUES (repeat('s',32)::bytea,repeat('b',32)::bytea,repeat('x',32)::bytea,
                'lab','lab',now()+interval '5 minutes');
    """)


def _sign_ins(stack, db="prefixd"):
    return stack.sql(
        "SELECT (SELECT count(*) FROM tower_sessions.session),"
        "(SELECT count(*) FROM oidc_grants),(SELECT count(*) FROM oidc_logins)",
        db=db,
    )


def _sign_out(h, stack):
    h.require(_sign_ins(stack, stack.copy) == "1|1|1", "missing sign-ins on the copy")
    stack.sql(
        "DELETE FROM tower_sessions.session; DELETE FROM oidc_grants; DELETE FROM oidc_logins"
    )
    h.require(_sign_ins(stack) == "0|0|0", "live sign-out failed")


def _next_back_migration(h, ctx, major):
    with _next_stack(h, ctx, major, "next-back-migration") as stack:
        seed = stack.seed()
        _seed_sign_ins(stack)
        before = h.base_before(stack, seed)
        lab = stack.ctx.lab
        run = h.ApplyRun(stack, [], barrier="pinned")
        lab.wait_reached("pinned", timeout=180)
        h.inject_migration_abort(stack)
        lab.release("pinned")
        code = run.wait(timeout=420)
        out = run.stdout + run.stderr
        h.require(code == 1, f"next migration return exited {code}\n{out}")
        h.wait_old_running(stack, timeout=180)
        h.require(
            stack.schema() == stack.source_schema,
            f"return did not keep schema {stack.source_schema}",
        )
        h.require(h.pins_kind(stack, before) == "old", "return pins are not old")
        h.require(not stack.state_path().exists(), "migration return left the journal")
        h.require(
            re.search(r"running again with your data", out),
            f"return output misses restored line\n{out}",
        )
        oids = stack.db_oids()
        h.require(stack.copy not in oids, "return did not archive the unused copy")
        h.require(
            any(re.fullmatch(re.escape(stack.copy) + r"_\d{8}_\d{6}_[0-9a-f]{8}", n) for n in oids),
            f"archived copy missing: {oids}",
        )
        h.require(
            not any(name.startswith("prefixd_failed_") for name in oids),
            "no-swap return created a failed database",
        )
        rows = _ready_rows(stack)
        h.require(
            any(row["version"] == stack.source for row in rows),
            f"old {stack.source} did not write its ready row after return: {rows}",
        )
        h.require(_sign_ins(stack) == "1|1|1", "keeping live data signed users out")
        h.assert_no_secrets(stack, out, "next back migration")
        h.assert_active_rules_survive(stack, before, seed)


def _next_never_ready(h, ctx, major):
    with _next_stack(h, ctx, major, "next-never-ready") as stack:
        seed = stack.seed()
        _seed_sign_ins(stack)
        before = h.base_before(stack, seed)
        lab = stack.ctx.lab
        run = h.ApplyRun(stack, [], barrier="pinned")
        lab.wait_reached("pinned", timeout=180)
        _sign_out(h, stack)
        h.inject_migration_failure(stack)
        lab.release("pinned")
        code = run.wait(timeout=420)
        out = run.stdout + run.stderr
        h.require(code == 1, f"next never ready returned {code}\n{out}")
        h.wait_old_running(stack, timeout=180)
        h.require(
            stack.schema() == stack.source_schema,
            f"never ready return did not restore schema {stack.source_schema}",
        )
        h.require(h.pins_kind(stack, before) == "old", "never ready return pins are not old")
        h.require(not stack.state_path().exists(), "never ready return left the journal")
        h.require(f"prefixd {stack.target} is running" not in out, "never ready reported success")
        h.require(
            re.search(r"running again with your data|Going back", out),
            f"never ready output misses return\n{out}",
        )
        oids = stack.db_oids()
        failed = [name for name in oids if name.startswith("prefixd_failed_")]
        h.require(
            len(failed) == 1,
            f"never ready return did not keep the failed migrated database: {oids}",
        )
        h.require(
            stack.sql("SELECT max(version) FROM schema_migrations", db=failed[0])
            == str(stack.target_schema),
            "failed database is not the migrated live database",
        )
        rows = _ready_rows(stack)
        h.require(
            any(row["version"] == stack.source for row in rows),
            f"old {stack.source} did not write its ready row after return: {rows}",
        )
        h.require(
            _sign_ins(stack) == "0|0|0", "promotion restored signed-out sessions or SSO state"
        )
        h.assert_no_secrets(stack, out, "next never ready")
        h.assert_active_rules_survive(stack, before, seed)


def _interrupted_sign_out(h, ctx, major):
    with _next_stack(h, ctx, major, "interrupted-sign-out") as stack:
        seed = stack.seed()
        _seed_sign_ins(stack)
        before = h.base_before(stack, seed)
        lab = stack.ctx.lab
        run = h.ApplyRun(stack, [], barrier="pinned")
        lab.wait_reached("pinned", timeout=180)
        _sign_out(h, stack)
        oids = stack.db_oids()
        tokens = "SELECT token_id FROM api_tokens WHERE revoked_at IS NULL ORDER BY token_id"
        original = stack.sql(tokens)
        h.require(original, "no API token to preserve")
        stack.sql(
            "CREATE FUNCTION reject_clear() RETURNS trigger LANGUAGE plpgsql AS $$ "
            "BEGIN RAISE EXCEPTION 'lab cleanup failure'; END $$; "
            "CREATE TRIGGER reject_clear BEFORE DELETE OR TRUNCATE ON oidc_grants "
            "FOR EACH STATEMENT EXECUTE FUNCTION reject_clear()",
            db=stack.copy,
        )
        h.inject_migration_failure(stack)
        lab.release("pinned")
        run.check_exit(14)
        h.require("Cannot clear sign-ins" in run.stdout, run.stdout)
        h.require(stack.db_oids() == oids, "promoted after sign-in cleanup failed")
        h.require(_sign_ins(stack, stack.copy) == "1|1|1", "partial sign-in cleanup")
        stack.sql("DROP TRIGGER reject_clear ON oidc_grants", db=stack.copy)

        retry = h.ApplyRun(stack, [], command="back", barrier="signed-out")
        lab.wait_reached("signed-out", timeout=180)
        retry.kill9()
        lab.clear_reached()
        h.require(stack.db_oids() == oids, "renamed before interruption")
        h.require(_sign_ins(stack, stack.copy) == "0|0|0", "cleanup did not commit before swap")
        h.next_back(stack, expected_codes=(1,))
        h.wait_old_running(stack)
        h.require(stack.db_oids()["prefixd"] == oids[stack.copy], "did not promote original copy")
        h.require(_sign_ins(stack) == "0|0|0", "retry restored sign-ins")
        h.require(stack.sql(tokens) == original, "promotion changed API tokens")
        h.require(not stack.state_path().exists(), "return left the journal")
        h.assert_active_rules_survive(stack, before, seed)


def _next_copied(h, ctx, major):
    with _next_stack(h, ctx, major, "next-copied") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        lab = stack.ctx.lab
        first = h.ApplyRun(stack, [], barrier="copied")
        lab.wait_reached("copied", timeout=180)
        first.kill9()
        lab.clear_reached()
        oids = stack.db_oids()
        old_copy_oid = oids.get(stack.copy)
        h.require(old_copy_oid is not None, f"copy missing at copied: {oids}")
        run = h.ApplyRun(stack, [])
        code = run.wait(timeout=420)
        out = run.stdout + run.stderr
        h.require(code == 0, f"resume after copied exited {code}\n{out}")
        h.require(
            f"Type {stack.target} to start" in out,
            "resume after copied did not ask for a fresh confirmation",
        )
        h.require(
            re.search(r"running again with your data|previous attempt", out),
            f"resume after copied did not restore old first\n{out}",
        )
        h.wait_new_running(stack, timeout=180)
        h.require(
            stack.schema() == stack.target_schema,
            "resume after copied did not migrate",
        )
        h.require(h.pins_kind(stack, before) == "new", "resume after copied pins missing")
        h.require(not stack.state_path().exists(), "resume after copied left the journal")
        oids = stack.db_oids()
        archived = [
            name
            for name, oid in oids.items()
            if re.fullmatch(re.escape(stack.copy) + r"_\d{8}_\d{6}_[0-9a-f]{8}", name)
        ]
        h.require(
            len(archived) == 1 and oids[archived[0]] == old_copy_oid,
            f"resume after copied did not archive the confirmed copy: {oids}",
        )
        h.require(
            stack.copy in oids and oids[stack.copy] != old_copy_oid,
            "resume after copied did not make a fresh copy",
        )
        h.assert_no_secrets(stack, out, "next copied")
        h.assert_active_rules_survive(stack, before, seed)


def _next_apply_after_back(h, ctx, major):
    with _next_stack(h, ctx, major, "next-apply-after-back") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        lab = stack.ctx.lab
        first = h.ApplyRun(stack, [], barrier="pinned")
        lab.wait_reached("pinned", timeout=180)
        h.inject_migration_abort(stack)
        lab.release("pinned")
        code = first.wait(timeout=420)
        out = first.stdout + first.stderr
        h.require(code == 1, f"first attempt exited {code}\n{out}")
        h.wait_old_running(stack, timeout=180)
        h.require(h.pins_kind(stack, before) == "old", "first attempt did not restore old pins")
        h.clear_triggers(stack)
        # The old controller has written its own row after the return.
        rows = _ready_rows(stack)
        h.require(
            any(row["version"] == stack.source for row in rows),
            f"old {stack.source} ready row missing before retry: {rows}",
        )
        second = h.ApplyRun(stack, [])
        _finish_success(h, stack, before, seed, second)
        rows = _ready_rows(stack)
        h.require(
            any(row["version"] == stack.target for row in rows),
            f"new {stack.target} ready row missing after retry: {rows}",
        )


def _next_changed_count(h, ctx, major):
    with _next_stack(h, ctx, major, "next-changed-count") as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        initial_counts = _active_counts(stack)
        lab = stack.ctx.lab
        run = h.ApplyRun(stack, [], barrier="rehearsal")
        lab.wait_reached("rehearsal", timeout=180)
        created = []
        for victim in ("203.0.113.40", "203.0.113.41"):
            out = stack.ctl(
                "mitigations",
                "create",
                victim,
                "--protocol",
                "udp",
                "--dst-ports",
                "53",
                "--ttl-seconds",
                "900",
                "--reason",
                "added between check and confirmation",
            )
            mid = h.find_uuid(out)
            h.require(mid, f"no mitigation id from create {victim}: {out[:300]}")
            created.append(mid)
        ended_victim = "203.0.113.10"
        ended_id = seed["victims"][ended_victim]
        stack.ctl("mitigations", "withdraw", ended_id, "--reason", "ended before confirmation")
        h.wait_for(
            "changed rules settle",
            lambda: (
                stack.sql(f"SELECT status FROM mitigations WHERE mitigation_id='{ended_id}'")
                in ("withdrawn", "expired", "rejected")
                and stack.sql("SELECT count(*) FROM withdrawal_requests WHERE completed_at IS NULL")
                == "0"
                and stack.sql(
                    "SELECT count(*) FROM mitigations WHERE mitigation_id IN "
                    f"({','.join(repr(mid) for mid in created)}) AND status='active'"
                )
                == str(len(created))
            ),
            timeout=30,
        )
        counts = _active_counts(stack)
        h.require(
            counts["leased"] == initial_counts["leased"] + 1,
            f"lease count did not change as expected: {initial_counts} -> {counts}",
        )
        stack.wait_healthy()
        lab.release("rehearsal")
        code = run.wait(timeout=420)
        out = run.stdout + run.stderr
        h.require(code == 0, f"changed count apply exited {code}\n{out}")
        h.require(
            f"Active rules: {counts['leased']} with a lease" in out,
            f"confirmation did not show the new lease count {counts}\n{out}",
        )
        h.wait_new_running(stack, timeout=180)
        h.require(stack.schema() == stack.target_schema, "changed count did not migrate")
        h.require(h.pins_kind(stack, before) == "new", "changed count pins missing")
        h.require(not stack.state_path().exists(), "changed count left the journal")
        h.require(
            stack.sql(
                "SELECT count(*) FROM mitigations WHERE mitigation_id IN "
                f"({','.join(repr(mid) for mid in created)}) AND status='active'"
            )
            == str(len(created)),
            "new rules added before confirmation were lost",
        )
        h.require(
            stack.sql(f"SELECT status FROM mitigations WHERE mitigation_id='{ended_id}'")
            in ("withdrawn", "expired", "rejected"),
            "ended rule became active again",
        )
        h.assert_no_secrets(stack, out, "next changed count")


def _https_case(h, ctx, major, *, success):
    case = "next-https-success" if success else "next-https-return"
    with _next_stack(h, ctx, major, case, https=True) as stack:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        status, _body = stack.ingress_get("/v1/ready", timeout=5)
        h.require(status == 200, f"HTTPS ingress not ready: {status}")
        if success:
            run = h.ApplyRun(stack, [])
            code = run.wait(timeout=420)
            out = run.stdout + run.stderr
            h.require(code == 0, f"{case} exited {code}\n{out}")
            h.require(f"prefixd {stack.target} is running" in out, f"{case} missing success\n{out}")
            h.wait_new_running(stack, timeout=180)
            h.require(stack.schema() == stack.target_schema, f"{case} did not migrate")
            h.require(h.pins_kind(stack, before) == "new", f"{case} pins missing")
        else:
            lab = stack.ctx.lab
            run = h.ApplyRun(stack, [], barrier="pinned,rollback")
            lab.wait_reached("pinned", timeout=180)
            h.inject_migration_abort(stack)
            lab.release("pinned")
            lab.wait_reached("rollback", timeout=180)
            lab.release("rollback")
            code = run.wait(timeout=420)
            out = run.stdout + run.stderr
            h.require(code == 1, f"{case} exited {code}\n{out}")
            h.wait_old_running(stack, timeout=180)
            h.require(
                stack.schema() == stack.source_schema,
                f"{case} did not restore schema {stack.source_schema}",
            )
            h.require(h.pins_kind(stack, before) == "old", f"{case} pins are not old")
            h.require(
                re.search(r"running again with your data", out),
                f"{case} output misses restored line\n{out}",
            )
        h.require(
            not stack.state_path().exists(),
            f"{case} left the upgrade journal after a finished command\n{out}",
        )
        status, _body = stack.ingress_get("/v1/ready", timeout=5)
        h.require(status == 200, f"{case} ingress not ready after command: {status}")
        h.require("Check docker compose ps nginx" not in out, f"{case} proxy probe failed\n{out}")
        h.assert_no_secrets(stack, out, case)
        h.assert_active_rules_survive(stack, before, seed)


def _next_https_success(h, ctx, major):
    _https_case(h, ctx, major, success=True)


def _next_https_return(h, ctx, major):
    _https_case(h, ctx, major, success=False)


def _prepared_restored(h, ctx, major, case, *, archived):
    stack = _next_stack(h, ctx, major, case).__enter__()
    try:
        seed = stack.seed()
        before = h.base_before(stack, seed)
        lab = stack.ctx.lab
        barrier = "pinned,rollback,restored,archived"
        run = h.ApplyRun(stack, [], barrier=barrier)
        lab.wait_reached("pinned", timeout=180)
        h.inject_migration_abort(stack)
        lab.release("pinned")
        lab.wait_reached("rollback", timeout=180)
        lab.release("rollback")
        lab.wait_reached("restored", timeout=180)
        if archived:
            lab.release("restored")
            lab.wait_reached("archived", timeout=180)
        run.kill9()
        lab.clear_reached()
        state = stack.state()
        h.require(state and state.get("phase") == "restored", f"expected restored state: {state}")
        h.require(h.pins_kind(stack, before) == "new", "restored state did not keep new pins")
        oids = stack.db_oids()
        archive_oid = None
        copy_oid = oids.get(stack.copy)
        if archived:
            h.require(copy_oid is None, f"copy was not archived at archived barrier: {oids}")
            archived_names = [
                name
                for name in oids
                if re.fullmatch(re.escape(stack.copy) + r"_\d{8}_\d{6}_[0-9a-f]{8}", name)
            ]
            h.require(len(archived_names) == 1, f"archived copy missing: {oids}")
            archive_oid = oids[archived_names[0]]
        else:
            h.require(copy_oid is not None, f"copy missing at restored barrier: {oids}")
        h.clear_triggers(stack)
        h.inject_migration_failure(stack)
        up = stack.plain_up()
        h.require(up.returncode == 0, f"plain up failed: {up.stderr}")
        h.wait_for(
            "new version committed migration without readiness",
            lambda: (
                stack.schema() == stack.target_schema
                and not any(row["version"] == stack.target for row in _ready_rows(stack))
            ),
            timeout=90,
        )
        live_oid = stack.db_oids()["prefixd"]
        h.require(live_oid != archive_oid, "live database became the archived copy")
        stack.compose("stop", "prefixd-rustbgpd", timeout=60)
        h.clear_triggers(stack)
        return stack, seed, before, live_oid, copy_oid, archive_oid
    except BaseException:
        stack.__exit__(*sys.exc_info())
        raise


def _restored_case(h, ctx, major, *, command, archived):
    case = f"next-restored-{command}-{'archived' if archived else 'copy'}"
    stack, seed, before, live_oid, copy_oid, archive_oid = _prepared_restored(
        h, ctx, major, case, archived=archived
    )
    try:
        run = h.ApplyRun(stack, [], command=command)
        code = run.wait(timeout=420)
        out = run.stdout + run.stderr
        h.require(code == 0, f"{case} exited {code}\n{out}")
        h.require(
            "The restored database was migrated again." in out,
            f"{case} did not report the forward continuation\n{out}",
        )
        h.require(f"prefixd {stack.target} is running" in out, f"{case} did not finish\n{out}")
        h.wait_new_running(stack, timeout=180)
        h.require(
            stack.schema() == stack.target_schema,
            f"{case} lost schema {stack.target_schema}",
        )
        h.require(h.pins_kind(stack, before) == "new", f"{case} changed pins")
        h.require(not stack.state_path().exists(), f"{case} left the journal")
        oids = stack.db_oids()
        h.require(
            oids.get("prefixd") == live_oid,
            f"{case} swapped the live database: {oids}",
        )
        h.require(
            not any(name.startswith("prefixd_failed_") for name in oids),
            f"{case} created a failed database",
        )
        if archived:
            h.require("No unused copy remains." in out, f"{case} missing no-copy note\n{out}")
            h.require(stack.copy not in oids, f"{case} recreated the retired copy: {oids}")
            h.require(
                archive_oid is not None and archive_oid in oids.values(),
                f"{case} lost the archived copy",
            )
        else:
            match = re.search(r"Unused copy kept as ([A-Za-z0-9_]+)\.", out)
            h.require(match, f"{case} did not name the unused copy\n{out}")
            kept = match.group(1)
            h.require(
                oids.get(kept) == copy_oid,
                f"{case} named copy {kept} does not match the original copy: {oids}",
            )
            h.require(
                not re.search(r"prefixd_failed_", " ".join(oids)),
                f"{case} kept a failed database",
            )
        h.assert_no_secrets(stack, out, case)
        h.assert_active_rules_survive(stack, before, seed)
    finally:
        stack.__exit__(None, None, None)


def _next_restored_back_copy(h, ctx, major):
    _restored_case(h, ctx, major, command="back", archived=False)


def _next_restored_back_archived(h, ctx, major):
    _restored_case(h, ctx, major, command="back", archived=True)


def _next_restored_apply_copy(h, ctx, major):
    _restored_case(h, ctx, major, command="apply", archived=False)


def _next_restored_apply_archived(h, ctx, major):
    _restored_case(h, ctx, major, command="apply", archived=True)


def register(harness):
    cases = {
        "next-success": _next_success,
        "next-back-migration": _next_back_migration,
        "next-never-ready": _next_never_ready,
        "interrupted-sign-out": _interrupted_sign_out,
        "next-copied": _next_copied,
        "next-apply-after-back": _next_apply_after_back,
        "next-changed-count": _next_changed_count,
        "next-https-success": _next_https_success,
        "next-https-return": _next_https_return,
        "next-restored-back-copy": _next_restored_back_copy,
        "next-restored-back-archived": _next_restored_back_archived,
        "next-restored-apply-copy": _next_restored_apply_copy,
        "next-restored-apply-archived": _next_restored_apply_archived,
    }
    return {name: functools.partial(case, harness) for name, case in cases.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build_parser = sub.add_parser("build", help="prepare the isolated 0.33.0 lab target")
    build_parser.add_argument("--tree", default=str(Path(__file__).resolve().parents[1]))
    build_parser.add_argument("--out", required=True)
    build_parser.add_argument("--controller-base", required=True)
    build_parser.add_argument("--dashboard-base", required=True)
    build_parser.add_argument("--controller-image", default="prefixd-apply:lab-033")
    build_parser.add_argument("--dashboard-image", default="prefixd-dashboard-apply:lab-033")
    args = parser.parse_args()
    if args.command == "build":
        build(args)


if __name__ == "__main__":
    main()
