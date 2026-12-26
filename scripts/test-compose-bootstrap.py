#!/usr/bin/env python3
"""Check scripts/compose-bootstrap.sh against a fake docker: modes, reruns, races and failures."""

import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/compose-bootstrap.sh"
CANONICAL = re.compile(r"^prefixd_[0-9a-f]{42}A$")

# Records each call's argv, then answers like docker compose + prefixdctl would.
# Each mint appends "name secret scope source" to $FAKE_LOG.tokens, which
# `tokens verify` looks the secret up in.
FAKE_DOCKER = r"""#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_LOG"
args="$*"
case "$args" in
    *"config --format yaml"*)
        if [[ -n "${FAKE_BLOCK_ENV:-}" ]]; then
            touch "$FAKE_LOG.blocked"
            for _ in $(seq 300); do [[ -e "$FAKE_LOG.release" ]] && break; sleep 0.1; done
        fi
        major=${PREFIXD_POSTGRES_MAJOR:-}
        if [[ -z "$major" && -f .env ]]; then
            major=$(sed -nE 's/^[[:space:]]*(export[[:space:]]+)?PREFIXD_POSTGRES_MAJOR[[:space:]]*=[[:space:]]*//p' .env | tail -n 1)
        fi
        major=${major:-16}
        echo "name: prefixd"
        echo "services:"
        echo "  postgres:"
        echo "    environment:"
        echo "      POSTGRES_DB: prefixd"
        if [[ -n "${FAKE_PGDATA:-}" ]]; then
            echo "      PGDATA: $FAKE_PGDATA"
        fi
        if [[ "$major" == 18 ]]; then
            echo "    image: postgres:18.7-alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000"
        else
            echo "    image: postgres:16.16-alpine@sha256:0000000000000000000000000000000000000000000000000000000000000000"
        fi
        echo "    volumes:"
        if [[ -n "${FAKE_STORAGE_TARGET:-}" ]]; then
            echo "      - type: bind"
            echo "        source: /custom/storage"
            echo "        target: $FAKE_STORAGE_TARGET"
        elif [[ ( -n "${FAKE_CUSTOM_STORAGE:-}" && "$args" != *"-f docker-compose.yml"* ) || -n "${FAKE_EDITED_BASE:-}" ]]; then
            echo "      - type: bind"
            echo "        source: /custom/storage"
            echo "        target: /var/lib/postgresql/data"
        elif [[ "$major" == 18 ]]; then
            echo "      - type: volume"
            echo "        source: postgres18-data"
            echo "        target: /var/lib/postgresql"
            echo "        volume:"
            echo "          nocopy: true"
        else
            echo "      - type: volume"
            echo "        source: postgres-data"
            echo "        target: /var/lib/postgresql/data"
            echo "        volume:"
            echo "          nocopy: true"
        fi
        echo "      - type: volume"
        echo "        source: postgres-data"
        echo "        target: /pg16"
        echo "        read_only: true"
        echo "      - type: volume"
        echo "        source: postgres18-data"
        echo "        target: /pg18"
        echo "        read_only: true"
        if [[ -n "${FAKE_INIT_MOUNT:-}" && "$args" != *"-f docker-compose.yml"* ]]; then
            echo "      - type: bind"
            echo "        source: /project/init.sql"
            echo "        target: /docker-entrypoint-initdb.d/proof.sql"
            echo "        read_only: true"
        fi
        echo "volumes:"
        echo "  postgres-data:"
        echo "    name: prefixd_postgres-data"
        echo "  postgres18-data:"
        echo "    name: prefixd_postgres18-data" ;;
    "compose"*"config --services"*)
        # The script must ask what .env alone selects.
        [[ -z "${COMPOSE_PROFILES+set}" ]] || { echo "shell COMPOSE_PROFILES leaked" >&2; exit 98; }
        [[ "$args" != *--profile* ]] || { echo "--profile passed" >&2; exit 98; }
        [[ -z "${FAKE_CONFIG_FAIL:-}" ]] || { echo "error: invalid .env" >&2; exit 1; }
        printf '%s\n' postgres nginx dashboard prometheus grafana
        [[ -n "${FAKE_UNSELECTED:-}" ]] || printf '%s\n' init prefixd-rustbgpd rustbgpd prefixd-gobgp gobgp ;;
    "volume ls"*)
        case "$args" in
            *volume=postgres18-data*) volume=postgres18-data; expected=prefixd_postgres18-data ;;
            *volume=postgres-data*) volume=postgres-data; expected=prefixd_postgres-data ;;
            *) echo "unexpected volume query: $*" >&2; exit 99 ;;
        esac
        if [[ -n "${FAKE_VOLUME_FAIL:-}" ]] &&
            [[ -z "${FAKE_VOLUME_FAIL_VOLUME:-}" || "${FAKE_VOLUME_FAIL_VOLUME}" == "$volume" ]]; then
            echo "permission denied" >&2; exit 1
        fi
        [[ -z "${FAKE_VOLUME_NAMES:-}" ]] || { tr ',' '\n' <<<"$FAKE_VOLUME_NAMES"; exit 0; }
        case "$volume" in
            postgres-data) [[ -z "${FAKE_PG_VOLUME:-}" ]] || echo "$expected" ;;
            postgres18-data) [[ -z "${FAKE_PG18_VOLUME:-}" ]] || echo "$expected" ;;
        esac ;;
    *" ps "*) [[ -n "${FAKE_STOPPED:-}" ]] || echo 0123456789ab ;;
    *"exec -T prefixd-rustbgpd bash -c "*|*"exec -T prefixd-gobgp bash -c "*)
        if [[ -n "${FAKE_HEALTH_STARTING:-}" ]]; then
            count=0
            [[ -f "$FAKE_LOG.health" ]] && count=$(<"$FAKE_LOG.health")
            if (( count < FAKE_HEALTH_STARTING )); then
                echo $((count + 1)) > "$FAKE_LOG.health"
                exit 1
            fi
        fi
        exit 0 ;;
    *"operators list"*)
        [[ -z "${FAKE_LIST_FAIL:-}" ]] || { echo "error: database error" >&2; exit 1; }
        if [[ -n "${FAKE_ADMIN:-}" ]]; then
            printf '[\n  {\n    "username": "a",\n    "role" :  "admin"\n  }\n]\n'
        else
            echo '[]'
        fi ;;
    *"operators create"*) echo "Created operator" ;;
    *"tokens verify"*)
        IFS= read -r secret || true
        [[ -n "$secret" ]] || { echo "error: the token file on stdin must hold one token on one line" >&2; exit 1; }
        [[ "$secret" =~ ^prefixd_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$ ]] ||
            { echo "error: malformed token" >&2; exit 1; }
        record=
        [[ -n "${FAKE_DB_EMPTY:-}" ]] || record=$(grep -F " $secret " "$FAKE_LOG.tokens" 2>/dev/null)
        [[ -n "$record" ]] || { echo "error: unknown token" >&2; exit 1; }
        read -r name _ scope source <<<"$record"
        status=active
        [[ "$name" != "${FAKE_REVOKED:-}" ]] || status=revoked
        if [[ "$source" == - ]]; then source=null; else source="\"$source\""; fi
        printf '{\n  "name": "%s",\n  "scope": "%s",\n  "source": %s,\n  "status": "%s"\n}\n' \
            "$name" "$scope" "$source" "$status"
        [[ "$status" == active ]] || { echo "error: token '$name' is $status" >&2; exit 1; } ;;
    *"tokens create"*)
        name=$(sed -E 's/.*--name ([^ ]+).*/\1/' <<<"$args")
        scope=$(sed -E 's/.*--scope ([^ ]+).*/\1/' <<<"$args")
        source=-
        [[ "$args" != *--source* ]] || source=$(sed -E 's/.*--source ([^ ]+).*/\1/' <<<"$args")
        if [[ -n "${FAKE_BLOCK:-}" ]]; then
            touch "$FAKE_LOG.blocked"
            for _ in $(seq 300); do [[ -e "$FAKE_LOG.release" ]] && break; sleep 0.1; done
        fi
        [[ "$name" != "${FAKE_FAIL_ON:-none}"* ]] || { echo "error: database error" >&2; exit 1; }
        echo "Created token '$name' (scope: $scope, source: $source, pop: any, expires: never). The token below is shown once." >&2
        body="prefixd_$(printf '%s' "$name" | sha256sum | head -c 42)"
        echo "$name ${body}A $scope $source" >> "$FAKE_LOG.tokens"
        case "${FAKE_TOKEN:-}" in
            garbage) echo "not a token" ;;
            extra) printf '%sA\nextra line\n' "$body" ;;
            noncanonical) printf '%sB\n' "$body" ;;
            *) printf '%sA\n' "$body" ;;
        esac ;;
    *) echo "unexpected: $*" >&2; exit 99 ;;
esac
"""


class InitConfig(unittest.TestCase):
    def test_failed_copy_is_not_a_starting_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "configs"
            source.mkdir()
            contents = b"# starting configuration\n" * 256
            (source / "correlation.yaml").write_bytes(contents)
            dest = root / "etc"
            # Run the volume initializer as this user, with a real file size limit.
            script = (ROOT / "scripts/init-config.sh").read_text()
            for path, local in [
                ("/usr/local/share/prefixd/configs", source),
                ("/etc/prefixd", dest),
                ("/data", root / "data"),
                ("/run/rustbgpd", root / "run"),
            ]:
                script = script.replace(path, str(local))
            uid, gid = os.getuid(), os.getgid()
            script = script.replace("999:999", f"{uid}:{gid}").replace(
                "-o 999 -g 999", f"-o {uid} -g {gid}"
            )
            init = root / "init.sh"
            init.write_text(script)
            failed = subprocess.run(
                ["sh", "-c", 'ulimit -f 1; exec sh "$1"', "sh", init], capture_output=True
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(list(dest.iterdir()), [])

            config = dest / "correlation.yaml"
            subprocess.run(["sh", init], check=True)
            self.assertEqual(config.read_bytes(), contents)
            self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
            self.assertEqual((config.stat().st_uid, config.stat().st_gid), (uid, gid))
            config.write_text("enabled: true\n")
            subprocess.run(["sh", init], check=True)
            self.assertEqual(config.read_text(), "enabled: true\n")
            self.assertEqual(list(dest.iterdir()), [config])


class Harness(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        # A copy, so the repository root the script resolves is a scratch one.
        self.repo = self.home / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        shutil.copy2(SCRIPT, self.repo / "scripts/compose-bootstrap.sh")
        bin_dir = self.home / "bin"
        bin_dir.mkdir()
        docker = bin_dir / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        self.log = self.home / "calls.log"
        self.tokens = self.repo / ".prefixd"
        self.env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "FAKE_LOG": str(self.log),
            "HOME": str(self.home),
        }

    def command(self, *args, cwd=None, extra=None, **fake):
        env = {**self.env, **(extra or {}), **{f"FAKE_{k.upper()}": v for k, v in fake.items()}}
        script = self.repo / "scripts/compose-bootstrap.sh"
        # A permissive umask must not leak into any secret file.
        argv = ["bash", "-c", 'umask 022; exec "$0" "$@"', str(script), *args]
        return argv, env, cwd or self.home

    def run_script(self, *args, cwd=None, extra=None, **fake):
        argv, env, cwd = self.command(*args, cwd=cwd, extra=extra, **fake)
        return subprocess.run(
            argv,
            env=env,
            cwd=cwd,
            text=True,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            check=False,
            timeout=60,
        )

    def calls(self, needle=""):
        lines = self.log.read_text().splitlines() if self.log.exists() else []
        return [line for line in lines if needle in line]

    def files(self, directory=None):
        directory = directory or self.tokens
        if not directory.exists():
            return []
        return sorted(p.name for p in directory.iterdir())

    def assert_private(self, path, mode=0o600):
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode, path)
        self.assertEqual(path.stat().st_uid, os.getuid(), path)


class Bootstrap(Harness):
    def setUp(self):
        super().setUp()
        self.record("rustbgpd")

    def record(self, profile):
        (self.repo / ".env").write_text(f"POSTGRES_PASSWORD=x\nCOMPOSE_PROFILES={profile}\n")

    def test_fresh_stack_writes_private_token_files(self):
        result = self.run_script("rustbgpd")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_private(self.tokens, 0o700)
        self.assertEqual(
            self.files(),
            ["cli.token", "cli.token.name", "fastnetmon.token", "fastnetmon.token.name"],
        )
        for name in ("cli", "fastnetmon"):
            token = self.tokens / f"{name}.token"
            recorded = self.tokens / f"{name}.token.name"
            self.assert_private(token)
            self.assert_private(recorded)
            self.assertRegex(recorded.read_text(), rf"^{name}-\d{{8}}-\d{{6}}\n$")
            secret = token.read_text().removesuffix("\n")
            self.assertRegex(secret, CANONICAL)
            # The secret is never printed or passed on a command line.
            self.assertNotIn(secret, result.stdout + result.stderr)
            self.assertNotIn(secret, self.log.read_text())
            # The message names the file and no "token below" that never comes.
            self.assertRegex(
                result.stdout,
                rf"Wrote {re.escape(str(token))} \(token '{name}-\d{{8}}-\d{{6}}'\)\. "
                r"The token is not printed, and this file is its only copy\.",
            )
            self.assertRegex(
                result.stderr, rf"Created token '{name}-\d{{8}}-\d{{6}}' \(scope: [^)\n]*\)\.\n"
            )
        self.assertNotIn("shown once", result.stdout + result.stderr)
        calls = self.calls()
        self.assertEqual(calls[0], "compose config --services")
        self.assertTrue(all("--profile rustbgpd" in call for call in calls[1:]), calls)
        creates = self.calls("operators create")
        self.assertEqual(len(creates), 1)
        self.assertIn(
            "exec prefixd-rustbgpd prefixdctl operators create --username admin --role admin",
            creates[0],
        )
        tokens = self.calls("tokens create")
        self.assertEqual(len(tokens), 2)
        self.assertIn("--scope ingest --source fastnetmon", tokens[0])
        self.assertIn("--scope operator", tokens[1])
        self.assertNotIn("--source", tokens[1])
        self.assertIn(
            "exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd prefixdctl status <",
            result.stdout,
        )

    def test_rerun_keeps_live_tokens_fixes_modes_and_skips_existing_admin(self):
        self.record("gobgp")
        self.assertEqual(self.run_script("gobgp").returncode, 0)
        before = {name: (self.tokens / name).read_text() for name in self.files()}
        (self.tokens / "cli.token").chmod(0o644)
        (self.tokens / "fastnetmon.token.name").chmod(0o644)
        self.log.rename(self.home / "first.log")
        # Pretty-printed with odd spacing: matching must not depend on layout.
        result = self.run_script("gobgp", admin="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({name: (self.tokens / name).read_text() for name in self.files()}, before)
        for name in self.files():
            self.assert_private(self.tokens / name)
        self.assertFalse(self.calls("create"), self.calls())
        self.assertEqual(len(self.calls("tokens verify")), 2)
        self.assertIn("already exists", result.stdout)
        self.assertEqual(result.stdout.count("Keeping"), 2)

    def test_kept_token_the_database_lost_or_revoked_fails_loudly(self):
        self.assertEqual(self.run_script("rustbgpd").returncode, 0)
        result = self.run_script("rustbgpd", admin="1", db_empty="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not hold a live token of this database", result.stderr)
        self.assertIn("down -v", result.stderr)
        fnm = (self.tokens / "fastnetmon.token.name").read_text().strip()
        result = self.run_script("rustbgpd", admin="1", revoked=fnm)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"token '{fnm}' is revoked", result.stderr)
        self.assertIn("does not hold a live token", result.stderr)
        self.assertFalse(self.calls("tokens create")[2:], "a rerun minted")

    def test_swapped_emptied_truncated_or_renamed_files_fail_the_rerun(self):
        self.assertEqual(self.run_script("rustbgpd").returncode, 0)
        files = {n: (self.tokens / n).read_text() for n in self.files()}

        def restore():
            for name, text in files.items():
                (self.tokens / name).write_text(text)

        cases = {
            "swapped secrets": {
                "cli.token": files["fastnetmon.token"],
                "fastnetmon.token": files["cli.token"],
            },
            "swapped secrets and names": {
                "cli.token": files["fastnetmon.token"],
                "cli.token.name": files["fastnetmon.token.name"],
                "fastnetmon.token": files["cli.token"],
                "fastnetmon.token.name": files["cli.token.name"],
            },
            "emptied": {"cli.token": ""},
            "truncated": {"fastnetmon.token": files["fastnetmon.token"][:30] + "\n"},
            "renamed": {"cli.token.name": "cli-20000101-000000\n"},
        }
        expected = {
            "swapped secrets": "were the token files swapped",
            "swapped secrets and names": "were the token files swapped",
            "emptied": "does not hold a live token",
            "truncated": "does not hold a live token",
            "renamed": "records 'cli-20000101-000000'",
        }
        for label, changes in cases.items():
            with self.subTest(label=label):
                restore()
                for name, text in changes.items():
                    (self.tokens / name).write_text(text)
                result = self.run_script("rustbgpd", admin="1")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(expected[label], result.stderr)
                for secret in files["cli.token"], files["fastnetmon.token"]:
                    self.assertNotIn(secret.strip(), result.stdout + result.stderr)
        self.assertFalse(self.calls("tokens create")[2:], "a rerun minted")

    def test_bad_mint_output_is_refused_and_names_the_orphan(self):
        for kind in ("garbage", "extra", "noncanonical"):
            with self.subTest(kind=kind):
                shutil.rmtree(self.tokens, ignore_errors=True)
                result = self.run_script("rustbgpd", token=kind)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(self.files(), [])
                self.assertRegex(
                    result.stderr,
                    r"token 'fastnetmon-\d{8}-\d{6}' was minted but not stored; revoke it: "
                    r"docker compose exec prefixd-rustbgpd prefixdctl tokens revoke fastnetmon-",
                )

    def test_failed_listing_stops_before_any_create(self):
        result = self.run_script("rustbgpd", list_fail="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.calls("create"), self.calls())
        self.assertEqual(self.files(), [])

    def test_waits_for_controller_liveness_before_reading_the_database(self):
        result = self.run_script("rustbgpd", health_starting="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        health = [i for i, call in enumerate(calls) if "bash -c" in call]
        self.assertEqual(len(health), 2, calls)
        listed = [i for i, call in enumerate(calls) if "operators list" in call]
        self.assertEqual(len(listed), 1, calls)
        self.assertLess(health[-1], listed[0], calls)
        self.assertTrue(all("--profile rustbgpd" in calls[i] for i in health))

    def test_second_mint_failure_keeps_the_first_and_a_rerun_finishes(self):
        result = self.run_script("rustbgpd", fail_on="cli")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.files(), ["fastnetmon.token", "fastnetmon.token.name"])
        self.assertIn("minting 'cli-", result.stderr)
        self.assertIn("error: database error", result.stderr)
        self.assertIn("revoke it: docker compose exec prefixd-rustbgpd", result.stderr)
        first = (self.tokens / "fastnetmon.token").read_text()
        self.log.write_text("")
        result = self.run_script("rustbgpd", admin="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.tokens / "fastnetmon.token").read_text(), first)
        minted = self.calls("tokens create")
        self.assertEqual(len(minted), 1)
        self.assertIn("--name cli-", minted[0])

    def test_concurrent_run_is_refused_while_one_holds_the_lock(self):
        argv, env, cwd = self.command("rustbgpd", block="1")
        first = subprocess.Popen(
            argv, env=env, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            # Handshake: the first run is inside its first mint, holding the lock.
            blocked = Path(f"{self.log}.blocked")
            deadline = time.monotonic() + 30
            while not blocked.exists():
                if first.poll() is not None:
                    self.fail(f"first run exited early: {first.communicate()[1]}")
                self.assertLess(time.monotonic(), deadline, "first run never reached its mint")
                time.sleep(0.05)
            second = self.run_script("rustbgpd")
            self.assertEqual(second.returncode, 1)
            self.assertIn("another bootstrap holds", second.stderr)
        finally:
            Path(f"{self.log}.release").touch()
            _, err = first.communicate(timeout=60)
        self.assertEqual(first.returncode, 0, err)
        self.assertEqual(len(self.calls("tokens create")), 2)
        self.assertNotIn(".lock", self.files())

    def test_relative_token_dir_is_the_callers(self):
        caller = self.home / "caller"
        caller.mkdir()
        result = self.run_script("rustbgpd", cwd=caller, extra={"PREFIXD_TOKEN_DIR": "secrets"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("cli.token", self.files(caller / "secrets"))
        self.assertFalse((self.repo / "secrets").exists())

    def test_a_lock_path_that_is_not_a_held_lock_is_its_own_error(self):
        self.tokens.mkdir(mode=0o700)
        (self.tokens / ".lock").write_text("not a directory")
        result = self.run_script("rustbgpd")
        self.assertEqual(result.returncode, 1)
        self.assertIn("cannot create the lock directory", result.stderr)
        self.assertNotIn("another bootstrap holds", result.stderr)
        self.assertFalse(self.calls("create"))

    def test_stopped_service_and_bad_profile_fail_loudly(self):
        result = self.run_script("rustbgpd", stopped="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("prefixd-rustbgpd is not running", result.stderr)
        self.assertFalse(self.tokens.exists())
        result = self.run_script("both")
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)
        self.assertFalse(self.calls("create"))


class EnvFile(Harness):
    def env_file(self):
        return self.repo / ".env"

    def test_fresh_checkout_gets_a_private_random_password(self):
        result = self.run_script("env", "rustbgpd")
        self.assertEqual(result.returncode, 0, result.stderr)
        text = self.env_file().read_text()
        self.assertRegex(
            text,
            r"^POSTGRES_PASSWORD=[0-9a-f]{64}\nCOMPOSE_PROFILES=rustbgpd\nPREFIXD_POSTGRES_MAJOR=18\n$",
        )
        self.assert_private(self.env_file())
        password = re.search(r"^POSTGRES_PASSWORD=(.*)$", text, re.MULTILINE).group(1)
        self.assertRegex(password, r"^[0-9a-f]{64}$")
        self.assertNotIn(password, result.stdout + result.stderr)
        self.assertIn("Recorded PREFIXD_POSTGRES_MAJOR=18", result.stdout)

    def test_existing_env_is_extended_or_kept(self):
        self.env_file().write_text("COMPOSE_FILE=a.yml:b.yml")
        self.env_file().chmod(0o644)
        self.assertEqual(self.run_script("env", "rustbgpd").returncode, 0)
        lines = self.env_file().read_text().splitlines()
        self.assertEqual(lines[0], "COMPOSE_FILE=a.yml:b.yml")
        self.assertRegex(lines[1], r"^POSTGRES_PASSWORD=[0-9a-f]{64}$")
        self.assertEqual(lines[2:], ["COMPOSE_PROFILES=rustbgpd", "PREFIXD_POSTGRES_MAJOR=18"])
        self.assert_private(self.env_file())
        before = self.env_file().read_text()
        self.env_file().chmod(0o644)
        result = self.run_script("env", "rustbgpd")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.env_file().read_text(), before)
        self.assert_private(self.env_file())

    def test_published_example_values_are_kept_with_a_warning(self):
        for value in ("your-secure-password", "prefixd_secret"):
            with self.subTest(value=value):
                self.env_file().write_text(f"POSTGRES_PASSWORD={value}\n")
                result = self.run_script("env", "rustbgpd")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("published example value", result.stderr)
                self.assertEqual(
                    self.env_file().read_text(),
                    f"POSTGRES_PASSWORD={value}\nCOMPOSE_PROFILES=rustbgpd\n"
                    "PREFIXD_POSTGRES_MAJOR=18\n",
                )

    def test_an_exported_password_is_refused_on_both_paths(self):
        exported = {"POSTGRES_PASSWORD": "exported-canary"}
        result = self.run_script("env", "rustbgpd", extra=exported)
        self.assertEqual(result.returncode, 1)
        self.assertIn("unset POSTGRES_PASSWORD", result.stderr)
        self.assertFalse(self.env_file().exists())
        self.env_file().write_text("POSTGRES_PASSWORD=kept\n")
        result = self.run_script("env", "rustbgpd", extra=exported)
        self.assertEqual(result.returncode, 1)
        self.assertIn("overrides .env", result.stderr)
        self.assertEqual(self.env_file().read_text(), "POSTGRES_PASSWORD=kept\n")
        self.assertNotIn("exported-canary", result.stdout + result.stderr)
        self.assertFalse(self.calls("volume ls"))

    def test_concurrent_env_runs_write_one_password(self):
        argv, env, cwd = self.command("env", "rustbgpd", block_env="1")
        first = subprocess.Popen(
            argv, env=env, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            # Handshake: the first run holds the lock between its read and write.
            blocked = Path(f"{self.log}.blocked")
            deadline = time.monotonic() + 30
            while not blocked.exists():
                if first.poll() is not None:
                    self.fail(f"first run exited early: {first.communicate()[1]}")
                self.assertLess(time.monotonic(), deadline, "first run never took the lock")
                time.sleep(0.05)
            second = self.run_script("env", "rustbgpd")
            self.assertEqual(second.returncode, 1, second.stdout)
            self.assertIn("another 'env' run holds", second.stderr)
        finally:
            Path(f"{self.log}.release").touch()
            _, err = first.communicate(timeout=60)
        self.assertEqual(first.returncode, 0, err)
        self.assertRegex(
            self.env_file().read_text(),
            r"^POSTGRES_PASSWORD=[0-9a-f]{64}\nCOMPOSE_PROFILES=rustbgpd\n"
            r"PREFIXD_POSTGRES_MAJOR=18\n$",
        )
        self.assertFalse((self.repo / ".env.lock").exists())

    def test_a_rerun_changes_no_byte_of_an_existing_env_or_token(self):
        # CRLF, comments, an unquoted inline comment and no final newline: the
        # profile is added after the existing bytes, which stay as they were.
        original = (
            b"# local settings\r\nCOMPOSE_FILE=a.yml:b.yml\r\n"
            b"POSTGRES_PASSWORD = \"kept-'secret'#1\" # set by hand"
        )
        self.env_file().write_bytes(original)
        self.env_file().chmod(0o644)
        self.tokens.mkdir(mode=0o700)
        (self.tokens / "cli.token").write_bytes(b"kept-token\n")
        result = self.run_script("env", "rustbgpd", pg_volume="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Kept the POSTGRES_PASSWORD", result.stdout)
        self.assertNotIn("kept-'secret'", result.stdout + result.stderr)
        self.assertEqual(self.env_file().read_bytes(), original + b"\nCOMPOSE_PROFILES=rustbgpd\n")
        self.assert_private(self.env_file())
        written = self.env_file().read_bytes()
        result = self.run_script("env", "rustbgpd", pg_volume="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.env_file().read_bytes(), written)
        self.assertEqual((self.tokens / "cli.token").read_bytes(), b"kept-token\n")
        self.assertEqual(
            sorted(p.name for p in self.repo.iterdir()), [".env", ".prefixd", "scripts"]
        )
        self.assertNotIn("PREFIXD_POSTGRES_MAJOR", written.decode())

    def test_password_lines_are_read_as_compose_reads_them(self):
        for line in ("POSTGRES_PASSWORD: kept", "export POSTGRES_PASSWORD='kept'"):
            with self.subTest(line=line):
                self.env_file().write_text(f"{line}\n")
                result = self.run_script("env", "rustbgpd", pg_volume="1")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    self.env_file().read_text(), f"{line}\nCOMPOSE_PROFILES=rustbgpd\n"
                )
        self.log.unlink(missing_ok=True)
        for line, message in (
            ("POSTGRES_PASSWORD=''", "is empty"),
            ('POSTGRES_PASSWORD="" # unset', "is empty"),
            ('POSTGRES_PASSWORD="canary-secret', "does not close it"),
            ("POSTGRES_PASSWORD=\"canary-secret'", "does not close it"),
            ('POSTGRES_PASSWORD="canary"-secret', "text after its closing quote"),
        ):
            with self.subTest(line=line):
                self.env_file().write_text(f"{line}\n")
                result = self.run_script("env", "rustbgpd")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)
                self.assertNotIn("canary", result.stdout + result.stderr)
                self.assertEqual(self.env_file().read_text(), f"{line}\n")
        self.assertFalse(self.calls(), "a refused run called docker")

    def test_an_unreadable_env_is_refused_in_both_modes_and_left_unchanged(self):
        if os.geteuid() == 0:
            self.skipTest("root reads any file")
        content = "POSTGRES_PASSWORD=x\n"
        self.env_file().write_text(content)
        self.addCleanup(self.env_file().chmod, 0o600)
        for mode in (0o200, 0o000):
            for args in (("env", "rustbgpd"), ("rustbgpd",)):
                with self.subTest(mode=oct(mode), args=args):
                    self.env_file().chmod(mode)
                    result = self.run_script(*args)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn("cannot read", result.stderr)
                    self.assertEqual(stat.S_IMODE(self.env_file().stat().st_mode), mode)
                    self.env_file().chmod(0o600)
                    self.assertEqual(self.env_file().read_text(), content)
        self.assertFalse(self.calls(), "a refused run called docker")
        self.assertFalse((self.repo / ".env.lock").exists())

    def test_a_failed_volume_listing_writes_no_password(self):
        result = self.run_script("env", "rustbgpd", volume_fail="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot list Docker volumes", result.stderr)
        self.assertFalse(self.env_file().exists())

    def test_placeholder_duplicate_symlink_and_existing_database_are_refused(self):
        for content in (
            "POSTGRES_PASSWORD=\n",
            "POSTGRES_PASSWORD=a\nPOSTGRES_PASSWORD=b\n",
        ):
            with self.subTest(content=content):
                self.env_file().write_text(content)
                result = self.run_script("env", "rustbgpd")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(self.env_file().read_text(), content)
        self.env_file().unlink()
        self.env_file().symlink_to(self.home / "elsewhere")
        self.assertEqual(self.run_script("env", "rustbgpd").returncode, 1)
        self.assertFalse((self.home / "elsewhere").exists())
        self.env_file().unlink()
        for fake in ("pg_volume", "pg18_volume"):
            with self.subTest(fake=fake):
                result = self.run_script("env", "rustbgpd", **{fake: "1"})
                self.assertEqual(result.returncode, 1)
                self.assertIn("already has a PostgreSQL volume", result.stderr)
                self.assertFalse(self.env_file().exists())

    def test_custom_storage_is_not_fresh_without_volume_labels(self):
        result = self.run_script("env", "rustbgpd", custom_storage="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("custom PostgreSQL storage", result.stderr)
        self.assertFalse(self.env_file().exists())
        self.env_file().write_text("POSTGRES_PASSWORD=kept\n")
        result = self.run_script("env", "rustbgpd", custom_storage="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.env_file().read_text(), "POSTGRES_PASSWORD=kept\nCOMPOSE_PROFILES=rustbgpd\n"
        )

    def test_edited_base_storage_is_not_fresh(self):
        result = self.run_script("env", "rustbgpd", edited_base="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("custom PostgreSQL storage", result.stderr)
        self.assertFalse(self.env_file().exists())
        self.assertFalse(any("-f docker-compose.yml" in call for call in self.calls()))

    def test_custom_named_volume_is_accepted_and_multiple_are_refused(self):
        self.env_file().write_text("POSTGRES_PASSWORD=kept\n")
        result = self.run_script("env", "rustbgpd", volume_names="production-db")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.env_file().read_text(), "POSTGRES_PASSWORD=kept\nCOMPOSE_PROFILES=rustbgpd\n"
        )
        self.log.unlink()
        result = self.run_script("env", "rustbgpd", volume_names="one,two")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Refusing to guess which storage", result.stderr)

    def test_pgdata_mount_is_storage_and_not_unreadable(self):
        self.env_file().write_text("POSTGRES_PASSWORD=kept\n")
        result = self.run_script("env", "rustbgpd", pgdata="/db/cluster", storage_target="/db")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.env_file().read_text(), "POSTGRES_PASSWORD=kept\nCOMPOSE_PROFILES=rustbgpd\n"
        )

    def test_existing_selector_18_without_password_is_fresh(self):
        self.env_file().write_text("PREFIXD_POSTGRES_MAJOR=18\n")
        result = self.run_script("env", "rustbgpd")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(
            self.env_file().read_text(),
            r"^PREFIXD_POSTGRES_MAJOR=18\nPOSTGRES_PASSWORD=[0-9a-f]{64}\nCOMPOSE_PROFILES=rustbgpd\n$",
        )
        self.assertIn("Kept PREFIXD_POSTGRES_MAJOR=18", result.stdout)

    def test_init_mount_is_not_custom_storage(self):
        result = self.run_script("env", "rustbgpd", init_mount="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        text = self.env_file().read_text()
        self.assertRegex(
            text,
            r"^POSTGRES_PASSWORD=[0-9a-f]{64}\nCOMPOSE_PROFILES=rustbgpd\n"
            r"PREFIXD_POSTGRES_MAJOR=18\n$",
        )
        self.assertIn("Recorded PREFIXD_POSTGRES_MAJOR=18", result.stdout)

    def test_selector_preserved_existing_volume_unset_and_failures(self):
        for fake in ("pg_volume", "pg18_volume"):
            with self.subTest(fake=fake):
                self.env_file().write_text("POSTGRES_PASSWORD=kept\n")
                result = self.run_script("env", "rustbgpd", **{fake: "1"})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    self.env_file().read_text(),
                    "POSTGRES_PASSWORD=kept\nCOMPOSE_PROFILES=rustbgpd\n",
                )
        for major in ("16", "18"):
            with self.subTest(major=major):
                self.env_file().write_text(
                    f"POSTGRES_PASSWORD=kept\nPREFIXD_POSTGRES_MAJOR={major}\n"
                )
                self.env_file().chmod(0o644)
                result = self.run_script("env", "rustbgpd")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    self.env_file().read_text(),
                    f"POSTGRES_PASSWORD=kept\nPREFIXD_POSTGRES_MAJOR={major}\n"
                    "COMPOSE_PROFILES=rustbgpd\n",
                )
                self.assert_private(self.env_file())
        self.env_file().write_text("POSTGRES_PASSWORD=kept\n")
        for fake, message in (
            ({"volume_fail": "1"}, "cannot list Docker volumes"),
            (
                {"volume_fail": "1", "volume_fail_volume": "postgres18-data"},
                "cannot list Docker volumes",
            ),
            ({"volume_names": "one,two"}, "Refusing to guess which storage"),
        ):
            with self.subTest(fake=fake):
                result = self.run_script("env", "rustbgpd", **fake)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)
                self.assertEqual(self.env_file().read_text(), "POSTGRES_PASSWORD=kept\n")

    def test_invalid_duplicate_and_shell_selector_are_refused(self):
        for line, message in (
            ("PREFIXD_POSTGRES_MAJOR=", "is empty"),
            ("PREFIXD_POSTGRES_MAJOR=17", "not 16 or 18"),
            ("PREFIXD_POSTGRES_MAJOR=16\nPREFIXD_POSTGRES_MAJOR=18", "more than once"),
        ):
            with self.subTest(line=line):
                content = f"POSTGRES_PASSWORD=x\nCOMPOSE_PROFILES=rustbgpd\n{line}\n"
                self.env_file().write_text(content)
                for args in (("env", "rustbgpd"), ("rustbgpd",)):
                    result = self.run_script(*args)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn(message, result.stderr)
                    self.assertEqual(self.env_file().read_text(), content)
        content = "POSTGRES_PASSWORD=x\nCOMPOSE_PROFILES=rustbgpd\n"
        self.env_file().write_text(content)
        for args in (("env", "rustbgpd"), ("rustbgpd",)):
            result = self.run_script(*args, extra={"PREFIXD_POSTGRES_MAJOR": "18"})
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("unset PREFIXD_POSTGRES_MAJOR", result.stderr)
            self.assertEqual(self.env_file().read_text(), content)
        self.assertFalse(self.calls(), "a refused run called docker")


class Profile(Harness):
    """env records COMPOSE_PROFILES once; nothing silently changes or ignores it."""

    def env_file(self):
        return self.repo / ".env"

    def test_env_requires_a_profile_and_nothing_more(self):
        for args in (
            ("env",),
            ("env", "both"),
            ("env", "rustbgpd", "gobgp"),
            ("env", "rustbgpd", ""),
            ("rustbgpd", "gobgp"),
        ):
            with self.subTest(args=args):
                result = self.run_script(*args)
                self.assertEqual(result.returncode, 2)
                self.assertIn("usage:", result.stderr)
                self.assertFalse(self.env_file().exists())

    def test_rerun_keeps_one_line_and_another_profile_is_refused(self):
        first = self.run_script("env", "gobgp")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn("Recorded COMPOSE_PROFILES=gobgp", first.stdout)
        before = self.env_file().read_text()
        self.assertEqual(before.splitlines()[1], "COMPOSE_PROFILES=gobgp")
        self.assertEqual(before.splitlines()[2], "PREFIXD_POSTGRES_MAJOR=18")
        again = self.run_script("env", "gobgp")
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertIn("Kept COMPOSE_PROFILES=gobgp", again.stdout)
        self.assertEqual(self.env_file().read_text(), before)
        other = self.run_script("env", "rustbgpd")
        self.assertEqual(other.returncode, 1, other.stdout)
        self.assertIn("records COMPOSE_PROFILES=gobgp, not rustbgpd", other.stderr)
        self.assertIn("drained target transfer", other.stderr)
        self.assertIn("change COMPOSE_PROFILES in", other.stderr)
        self.assertEqual(self.env_file().read_text(), before)

    def test_a_conflict_is_refused_before_any_password_is_written(self):
        self.env_file().write_text("COMPOSE_PROFILES=gobgp\n")
        result = self.run_script("env", "rustbgpd")
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(self.env_file().read_text(), "COMPOSE_PROFILES=gobgp\n")
        self.assertFalse(self.calls("volume ls"))

    def test_existing_stack_gets_the_profile_and_keeps_its_password(self):
        # Written by an earlier bootstrap: a password and no profile.
        self.env_file().write_text("POSTGRES_PASSWORD=kept")
        result = self.run_script("env", "rustbgpd", pg_volume="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.env_file().read_text(), "POSTGRES_PASSWORD=kept\nCOMPOSE_PROFILES=rustbgpd\n"
        )
        self.assert_private(self.env_file())

    def test_equivalent_spellings_are_kept(self):
        # Each makes Compose 2.24.4 and 5.1.0 select exactly the rustbgpd profile.
        for line in (
            'COMPOSE_PROFILES="rustbgpd"',
            "COMPOSE_PROFILES='rustbgpd'",
            "export COMPOSE_PROFILES='rustbgpd'",
            "export\tCOMPOSE_PROFILES=rustbgpd",
            "  COMPOSE_PROFILES = rustbgpd ",
            "COMPOSE_PROFILES: rustbgpd",
            "COMPOSE_PROFILES=rustbgpd # speaker",
            'COMPOSE_PROFILES="rustbgpd" # speaker',
            'COMPOSE_PROFILES="rustbgpd"# speaker',
            "COMPOSE_PROFILES=rustbgpd\r",
            'COMPOSE_PROFILES="rustbgpd"\r',
        ):
            with self.subTest(line=line):
                content = f"POSTGRES_PASSWORD=x\n{line}\n".encode()
                self.env_file().write_bytes(content)
                result = self.run_script("env", "rustbgpd", pg_volume="1")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.env_file().read_bytes(), content)
                result = self.run_script("rustbgpd", admin="1")
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_empty_duplicate_and_mixed_values_are_refused(self):
        for line, message in (
            ("COMPOSE_PROFILES=", "is empty"),
            ("COMPOSE_PROFILES=rustbgpd\nCOMPOSE_PROFILES=rustbgpd", "more than once"),
            ('COMPOSE_PROFILES=""', "is empty"),
            ("COMPOSE_PROFILES=rustbgpd,gobgp", "not rustbgpd or gobgp"),
            # Compose reads each of these as something other than one profile,
            # or refuses the file.
            ('COMPOSE_PROFILES="rust bgpd"', "not rustbgpd or gobgp"),
            ('COMPOSE_PROFILES=" rustbgpd "', "not rustbgpd or gobgp"),
            ("COMPOSE_PROFILES=rust bgpd", "not rustbgpd or gobgp"),
            ("COMPOSE_PROFILES=rustbgpd# speaker", "not rustbgpd or gobgp"),
            ("COMPOSE_PROFILES=rustbgpd\t# speaker", "not rustbgpd or gobgp"),
            ("COMPOSE_PROFILES=${PROFILE:-rustbgpd}", "not rustbgpd or gobgp"),
            ("COMPOSE_PROFILES=\"rustbgpd'", "does not close it"),
            ("COMPOSE_PROFILES='rustbgpd\"", "does not close it"),
            ('COMPOSE_PROFILES="rustbgpd', "does not close it"),
            ('COMPOSE_PROFILES="rustbgpd" gobgp', "text after its closing quote"),
            ("COMPOSE_PROFILES=rustbgpd\nexport COMPOSE_PROFILES=rustbgpd", "more than once"),
            ("COMPOSE_PROFILES=rustbgpd\nCOMPOSE_PROFILES: gobgp", "more than once"),
        ):
            with self.subTest(line=line):
                content = f"POSTGRES_PASSWORD=x\n{line}\n".encode()
                self.env_file().write_bytes(content)
                for args in (("env", "rustbgpd"), ("rustbgpd",)):
                    result = self.run_script(*args)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn(message, result.stderr)
                    self.assertEqual(self.env_file().read_bytes(), content)
        self.assertFalse(self.calls(), "a refused run called docker")

    def test_a_shell_profile_that_differs_is_refused_in_both_modes(self):
        for value in ("gobgp", ""):
            for args in (("env", "rustbgpd"), ("rustbgpd",)):
                with self.subTest(value=value, args=args):
                    self.env_file().write_text("POSTGRES_PASSWORD=x\nCOMPOSE_PROFILES=rustbgpd\n")
                    result = self.run_script(*args, extra={"COMPOSE_PROFILES": value})
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn("unset COMPOSE_PROFILES", result.stderr)
        self.assertFalse(self.calls(), "a refused run called docker")
        result = self.run_script("env", "rustbgpd", extra={"COMPOSE_PROFILES": "rustbgpd"})
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_shell_env_file_override_is_refused_in_both_modes(self):
        # Each makes plain Compose read another file, or none, instead of .env.
        for variable in ("COMPOSE_DISABLE_ENV_FILE", "COMPOSE_ENV_FILES"):
            for value in ("1", "other.env", ""):
                for content in (
                    None,
                    "POSTGRES_PASSWORD=x\n",
                    "POSTGRES_PASSWORD=x\nCOMPOSE_PROFILES=rustbgpd\n",
                ):
                    for args in (("env", "rustbgpd"), ("rustbgpd",)):
                        with self.subTest(
                            variable=variable, value=value, content=content, args=args
                        ):
                            if content is None:
                                self.env_file().unlink(missing_ok=True)
                            else:
                                self.env_file().write_text(content)
                            result = self.run_script(*args, extra={variable: value})
                            self.assertEqual(result.returncode, 1, result.stdout)
                            self.assertIn(f"{variable} is set in your environment", result.stderr)
                            self.assertIn(f"unset {variable}", result.stderr)
                            if content is None:
                                self.assertFalse(self.env_file().exists())
                            else:
                                self.assertEqual(self.env_file().read_text(), content)
                            self.assertEqual(
                                sorted(p.name for p in self.repo.iterdir()),
                                ["scripts"] if content is None else [".env", "scripts"],
                            )
        self.assertFalse(self.calls(), "a refused run called docker")

    def test_a_profile_compose_does_not_select_is_refused_and_changes_nothing(self):
        # What the line reading cannot see, e.g. COMPOSE_PROFILES inside a value
        # with an escaped quote: Compose decides, and the run fails closed.
        hides = "Compose does not select the rustbgpd profile from .env"
        recorded = "POSTGRES_PASSWORD=x\nCOMPOSE_PROFILES=rustbgpd\n"
        # A fresh .env, one gaining the profile, one kept whole, and bootstrap.
        cases = (
            (("env", "rustbgpd"), None),
            (("env", "rustbgpd"), "POSTGRES_PASSWORD=x\n"),
            (("env", "rustbgpd"), recorded),
            (("rustbgpd",), recorded),
        )
        for fake, message in (({"unselected": "1"}, hides), ({"config_fail": "1"}, "cannot list")):
            for args, content in cases:
                with self.subTest(fake=fake, args=args, content=content):
                    if content is None:
                        self.env_file().unlink(missing_ok=True)
                    else:
                        self.env_file().write_text(content)
                    self.log.unlink(missing_ok=True)
                    shutil.rmtree(self.tokens, ignore_errors=True)
                    result = self.run_script(*args, **fake)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn(message, result.stderr)
                    if content is None:
                        self.assertFalse(self.env_file().exists())
                    else:
                        self.assertEqual(self.env_file().read_text(), content)
                    self.assertEqual(
                        sorted(p.name for p in self.repo.iterdir()),
                        ["scripts"] if content is None else [".env", "scripts"],
                    )
                    self.assertTrue(self.calls("config --services"))
                    self.assertFalse(self.calls("--profile"), "acted after the refusal")

    def test_a_multiline_value_is_refused_before_its_lines_are_read(self):
        # Compose reads the inner line as quoted content, not an assignment.
        for opener in ("NOTE='first line", 'NOTE="first line', "export NOTE: 'x"):
            content = f"POSTGRES_PASSWORD=x\n{opener}\nCOMPOSE_PROFILES=rustbgpd\nend'\n"
            for args in (("env", "rustbgpd"), ("rustbgpd",)):
                with self.subTest(opener=opener, args=args):
                    self.env_file().write_text(content)
                    result = self.run_script(*args)
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn("line 2 of", result.stderr)
                    self.assertIn("multiline value", result.stderr)
                    self.assertEqual(self.env_file().read_text(), content)
        self.assertFalse(self.calls(), "a refused run called docker")
        # A quote inside an unquoted value or a closed one is not an opener.
        self.env_file().write_text("POSTGRES_PASSWORD=it's\nNOTE='a' # it's\n")
        result = self.run_script("env", "rustbgpd")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bootstrap_needs_the_recorded_profile(self):
        for content, message in (
            ("POSTGRES_PASSWORD=x\n", "does not record the speaker profile"),
            ("POSTGRES_PASSWORD=x\nCOMPOSE_PROFILES=gobgp\n", "not rustbgpd"),
        ):
            with self.subTest(content=content):
                self.env_file().write_text(content)
                result = self.run_script("rustbgpd")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)
                self.assertFalse(self.calls(), "a refused run called docker")
                self.assertFalse(self.tokens.exists())


if __name__ == "__main__":
    unittest.main()
