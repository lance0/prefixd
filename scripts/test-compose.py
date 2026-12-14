#!/usr/bin/env python3
"""Check profile isolation and missing-only initialization using the built image.

PREFIXD_TEST_QUICKSTART=1 also starts the rustbgpd stack in a disposable project.
"""

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTROLLER_IMAGE = os.environ.get("PREFIXD_IMAGE") or "ghcr.io/lance0/prefixd:main"
DASHBOARD_IMAGE = (
    os.environ.get("PREFIXD_DASHBOARD_IMAGE") or "ghcr.io/lance0/prefixd-dashboard:main"
)
RUSTBGPD_IMAGE = os.environ.get("PREFIXD_RUSTBGPD_IMAGE")
# Compose refuses to start without a database password; these tests supply one.
DB_PASSWORD = "compose-test-password"


def docker(*args, check=True, env=None):
    env = {**os.environ, "POSTGRES_PASSWORD": DB_PASSWORD} if env is None else env
    try:
        return subprocess.run(
            ["docker", *args], cwd=ROOT, text=True, capture_output=True, check=check, env=env
        )
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"{error.stdout}\n{error.stderr}") from error


class Profiles(unittest.TestCase):
    def model(self, profile, *, host_inventory=False):
        files = ["-f", "docker-compose.yml"]
        if host_inventory:
            files += ["-f", "docker-compose.inventory.yml"]
        return json.loads(
            docker("compose", *files, "--profile", profile, "config", "--format", "json").stdout
        )

    def test_profiles_isolate_backends_and_management(self):
        releases = json.loads((ROOT / "tests/fixtures/rustbgpd/releases.json").read_text())
        for profile in ("rustbgpd", "gobgp"):
            with self.subTest(profile=profile):
                services = self.model(profile)["services"]
                selected = f"prefixd-{profile}"
                other = "gobgp" if profile == "rustbgpd" else "rustbgpd"
                self.assertIn(selected, services)
                self.assertNotIn(f"prefixd-{other}", services)
                self.assertNotIn(other, services)
                self.assertEqual(services[selected]["user"], "999:999")
                # prefixdctl in the controller reaches its own listener, not nginx.
                self.assertEqual(
                    services[selected]["environment"]["PREFIXD_API"], "http://127.0.0.1:8080"
                )
                # Outlasts the shipped shutdown.drain_timeout_seconds of 30 plus
                # the listener's 30 seconds for open connections. Compose
                # normalizes 65s to 1m5s.
                self.assertEqual(services[selected]["stop_grace_period"], "1m5s")
                self.assertEqual(services[selected]["image"], CONTROLLER_IMAGE)
                self.assertEqual(services["init"]["image"], CONTROLLER_IMAGE)
                self.assertEqual(services["dashboard"]["image"], DASHBOARD_IMAGE)
                mounts = {v["target"]: v for v in services[selected]["volumes"]}
                self.assertNotIn("/etc/prefixd/inventory.yaml", mounts)
                self.assertFalse(mounts["/etc/prefixd"].get("read_only", False))
                self.assertTrue(mounts["/etc/prefixd/prefixd.yaml"]["read_only"])
                for service in services.values():
                    for mount in service.get("volumes", []):
                        if mount["target"] in ("/etc/prefixd", "/data", "/run/rustbgpd"):
                            self.assertTrue(mount["volume"]["nocopy"], mount)
                self.assertTrue(
                    mounts["/etc/prefixd/prefixd.yaml"]["source"].endswith(
                        "prefixd.yaml" if profile == "rustbgpd" else "prefixd-gobgp.yaml"
                    )
                )
                for service in services.values():
                    for port in service.get("ports", []):
                        self.assertNotIn(str(port["target"]), ("8080", "50051", "5432"))
                for name, target, published in (
                    ("prometheus", 9090, "9091"),
                    ("grafana", 3000, "3001"),
                ):
                    ports = services[name]["ports"]
                    self.assertEqual(len(ports), 1)
                    self.assertEqual(ports[0]["host_ip"], "127.0.0.1")
                    self.assertEqual(ports[0]["target"], target)
                    self.assertEqual(ports[0]["published"], published)
                if profile == "rustbgpd":
                    expected = RUSTBGPD_IMAGE or releases["0.83.0"]["image"]
                    self.assertEqual(services[profile]["image"], expected)
                    self.assertEqual(services[profile]["user"], "999:999")
                    self.assertIn("prefixd", services[selected]["networks"]["default"]["aliases"])
                    socket_users = {
                        name
                        for name, service in services.items()
                        if any(v["target"] == "/run/rustbgpd" for v in service.get("volumes", []))
                    }
                    self.assertEqual(socket_users, {"init", "rustbgpd", selected})
                else:
                    self.assertEqual(services[selected]["network_mode"], "service:gobgp")
                    self.assertIn("prefixd", services[profile]["networks"]["default"]["aliases"])
                    self.assertIn("--api-hosts=127.0.0.1:50051", services[profile]["command"])
                    self.assertIn("--pprof-disable", services[profile]["command"])
                    self.assertIn("--metrics-path=", services[profile]["command"])
                    self.assertIn("@sha256:", services[profile]["image"])

    def test_missing_database_password_refuses_every_profile(self):
        env = {k: v for k, v in os.environ.items() if k != "POSTGRES_PASSWORD"}
        for profile in ("rustbgpd", "gobgp"):
            with self.subTest(profile=profile):
                services = self.model(profile)["services"]
                self.assertEqual(
                    services["postgres"]["environment"]["POSTGRES_PASSWORD"], DB_PASSWORD
                )
                self.assertIn(
                    f"prefixd:{DB_PASSWORD}@postgres",
                    services[f"prefixd-{profile}"]["environment"]["DATABASE_URL"],
                )
                # --env-file /dev/null: no checkout .env can supply it.
                result = docker(
                    "compose",
                    "--env-file",
                    "/dev/null",
                    "-f",
                    "docker-compose.yml",
                    "--profile",
                    profile,
                    "config",
                    check=False,
                    env=env,
                )
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("required variable POSTGRES_PASSWORD is missing", result.stderr)
                self.assertIn(
                    "scripts/compose-bootstrap.sh env rustbgpd|gobgp generates one", result.stderr
                )

    def test_env_profile_covers_plain_commands_and_a_flag_replaces_it(self):
        # The bootstrap records COMPOSE_PROFILES in .env, so plain commands
        # (down included) see the controller and speaker; --profile still wins.
        profiled = {"init", "rustbgpd", "prefixd-rustbgpd", "gobgp", "prefixd-gobgp"}
        env = {k: v for k, v in os.environ.items() if k != "COMPOSE_PROFILES"}
        env["POSTGRES_PASSWORD"] = DB_PASSWORD
        with tempfile.TemporaryDirectory() as project:
            dotenv = Path(project) / ".env"

            def services(*flags, shell=None):
                run_env = env if shell is None else {**env, "COMPOSE_PROFILES": shell}
                result = docker(
                    "compose",
                    "--project-directory",
                    project,
                    "-f",
                    str(ROOT / "docker-compose.yml"),
                    *flags,
                    "config",
                    "--services",
                    env=run_env,
                )
                return set(result.stdout.split()) & profiled

            dotenv.write_text("")
            self.assertEqual(services(), set())
            dotenv.write_text("COMPOSE_PROFILES=rustbgpd\n")
            self.assertEqual(services(), {"init", "rustbgpd", "prefixd-rustbgpd"})
            gobgp = {"init", "gobgp", "prefixd-gobgp"}
            self.assertEqual(services("--profile", "gobgp"), gobgp)
            self.assertEqual(services(shell="gobgp"), gobgp)
            self.assertEqual(services(shell=""), set())

    def test_two_profiles_fail_before_startup(self):
        result = docker(
            "compose",
            "-f",
            "docker-compose.yml",
            "--profile",
            "rustbgpd",
            "--profile",
            "gobgp",
            "config",
            check=False,
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("prefixd", result.stderr)

    def test_host_inventory_preserves_profile_and_writable_volume_mounts(self):
        for profile in ("rustbgpd", "gobgp"):
            with self.subTest(profile=profile):
                base = self.model(profile)["services"]
                services = self.model(profile, host_inventory=True)["services"]
                self.assertEqual(services.keys(), base.keys())
                selected = f"prefixd-{profile}"
                for name, service in services.items():
                    if name != selected:
                        self.assertEqual(service, base[name])
                mounts = {v["target"]: v for v in services[selected]["volumes"]}
                inventory = mounts.pop("/etc/prefixd/inventory.yaml")
                self.assertEqual(inventory["type"], "bind")
                self.assertEqual(inventory["source"], str(ROOT / "configs/inventory.yaml"))
                self.assertTrue(inventory["read_only"])
                self.assertFalse(inventory["bind"].get("create_host_path", False))
                self.assertEqual(mounts, {v["target"]: v for v in base[selected]["volumes"]})


class ConfigSeeding(unittest.TestCase):
    def test_recreated_initializer_preserves_edits_and_atomic_writes(self):
        image = CONTROLLER_IMAGE
        volumes = [f"prefixd-init-test-{uuid.uuid4().hex}" for _ in range(3)]
        paths = ["/etc/prefixd", "/data", "/run/rustbgpd"]
        mounts = [
            arg
            for volume, path in zip(volumes, paths, strict=True)
            for arg in ("--mount", f"type=volume,source={volume},target={path},volume-nocopy")
        ]
        cpuset = os.environ.get("PREFIXD_TEST_CPUSET")
        affinity = ["--cpuset-cpus", cpuset] if cpuset else []
        try:
            for volume in volumes:
                docker("volume", "create", volume)
            for iteration in range(2):
                docker(
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    *affinity,
                    "--user",
                    "0:0",
                    *mounts,
                    "--entrypoint",
                    "/usr/local/bin/prefixd-init",
                    image,
                )
                result = docker(
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    *affinity,
                    "--user",
                    "999:999",
                    *mounts,
                    "--entrypoint",
                    "/bin/sh",
                    image,
                    "-exc",
                    """
for directory in /etc/prefixd /data /run/rustbgpd; do
    test "$(stat -c '%u:%g:%a' "$directory")" = '999:999:700'
done
for file in inventory playbooks correlation; do test -r /etc/prefixd/$file.yaml; done
test ! -e /etc/prefixd/prefixd.yaml
if test -f /data/edited; then
    test "$(cat /etc/prefixd/playbooks.yaml)" = 'operator edit'
    test "$(cat /etc/prefixd/alerting.yaml)" = 'saved alerting'
else
    cp /etc/prefixd/playbooks.yaml /etc/prefixd/playbooks.yaml.bak
    printf '%s\\n' 'operator edit' > /etc/prefixd/.playbooks.tmp
    mv /etc/prefixd/.playbooks.tmp /etc/prefixd/playbooks.yaml
    printf '%s\\n' 'saved alerting' > /etc/prefixd/.alerting.tmp
    mv /etc/prefixd/.alerting.tmp /etc/prefixd/alerting.yaml
    touch /data/edited
fi
""",
                )
                self.assertEqual(result.returncode, 0, f"initializer iteration {iteration}")
        finally:
            for volume in volumes:
                docker("volume", "rm", volume, check=False)

    def test_host_inventory_mount_and_return_to_persisted_inventory(self):
        for profile in ("rustbgpd", "gobgp"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as temporary:
                project = f"prefixd-inventory-test-{uuid.uuid4().hex}"
                directory = Path(temporary)
                configs = directory / "configs"
                configs.mkdir()
                for name in ("prefixd.yaml", "prefixd-gobgp.yaml"):
                    shutil.copyfile(ROOT / "configs" / name, configs / name)
                inventory = configs / "inventory.yaml"
                inventory.write_text("customers: []\n")
                inventory.chmod(0o644)
                # Exercise the real mounts without starting a GoBGP namespace owner or BGP listener.
                isolated = directory / "isolated.yml"
                services = {"prefixd-gobgp": {"network_mode": "none"}}
                if cpuset := os.environ.get("PREFIXD_TEST_CPUSET"):
                    for name in ("init", "prefixd-rustbgpd", "prefixd-gobgp"):
                        services.setdefault(name, {})["cpuset"] = cpuset
                # JSON is valid YAML.
                isolated.write_text(json.dumps({"services": services}))
                base = [
                    "compose",
                    "--project-name",
                    project,
                    "--project-directory",
                    str(directory),
                    "-f",
                    str(ROOT / "docker-compose.yml"),
                    "-f",
                    str(isolated),
                ]
                overlay = [*base, "-f", str(ROOT / "docker-compose.inventory.yml")]
                selected = f"prefixd-{profile}"

                def run(files, service, script, *, check=True, profile=profile):
                    return docker(
                        *files,
                        "--profile",
                        profile,
                        "run",
                        "--rm",
                        "--no-deps",
                        "-T",
                        "--entrypoint",
                        "/bin/sh",
                        service,
                        "-ec",
                        script,
                        check=check,
                    )

                try:
                    docker(*base, "--profile", profile, "run", "--rm", "--no-deps", "-T", "init")
                    # An existing volume inventory must survive both enabling and disabling the mount.
                    run(
                        base,
                        selected,
                        "printf '%s\\n' 'persisted inventory' > /etc/prefixd/inventory.yaml",
                    )
                    run(
                        overlay,
                        selected,
                        """
test "$(id -u):$(id -g)" = '999:999'
test "$(cat /etc/prefixd/inventory.yaml)" = 'customers: []'
if printf 'overwrite' > /etc/prefixd/inventory.yaml; then exit 1; fi
for file in playbooks correlation alerting; do
    printf '%s\\n' 'operator edit' > /etc/prefixd/.$file.tmp
    mv /etc/prefixd/.$file.tmp /etc/prefixd/$file.yaml
done
""",
                    )
                    self.assertEqual(inventory.read_text(), "customers: []\n")
                    # A recreated container must see an editor's atomic replacement.
                    replacement = configs / "inventory.next.yaml"
                    replacement.write_text("customers: [] # edited\n")
                    replacement.chmod(0o644)
                    replacement.replace(inventory)
                    result = run(overlay, selected, "cat /etc/prefixd/inventory.yaml")
                    self.assertEqual(result.stdout.strip(), "customers: [] # edited")
                    run(
                        base,
                        selected,
                        """
test "$(cat /etc/prefixd/inventory.yaml)" = 'persisted inventory'
for file in playbooks correlation alerting; do
    test "$(cat /etc/prefixd/$file.yaml)" = 'operator edit'
done
""",
                    )
                    inventory.unlink()
                    result = run(overlay, selected, "true", check=False)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("bind source path does not exist", result.stderr)
                    self.assertFalse(inventory.exists())
                finally:
                    docker(*base, "--profile", profile, "down", "--volumes", check=False)


@unittest.skipUnless(os.environ.get("PREFIXD_TEST_QUICKSTART") == "1", "starts a Compose stack")
class Quickstart(unittest.TestCase):
    """docs/tutorials/quickstart.md on the rustbgpd profile, with the built images."""

    def get(self, path, request=None):
        with urllib.request.urlopen(request or self.url + path, timeout=5) as response:
            return response.read().decode()

    def wait(self, path):
        deadline = time.monotonic() + 120
        while True:
            try:
                return self.get(path)
            except (urllib.error.URLError, OSError):
                if time.monotonic() > deadline:
                    raise
                time.sleep(2)

    def test_rustbgpd_stack_announces_a_detector_event(self):
        # Bootstrap and teardown must never use an operator's checkout, project or volumes.
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        tokens = root / ".prefixd"
        env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
        env.pop("PREFIXD_TOKEN_DIR", None)
        env["COMPOSE_PROJECT_NAME"] = f"prefixd-quickstart-{uuid.uuid4().hex}"
        shutil.copy(ROOT / "docker-compose.yml", root)
        (root / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/compose-bootstrap.sh", root / "scripts")
        for directory in ("configs", "grafana"):
            (root / directory).symlink_to(ROOT / directory)
        (root / "docker-compose.override.yml").write_text(
            """services:
  nginx:
    container_name: !reset null
    ports: !override ["127.0.0.1::80"]
  prefixd-rustbgpd:
    container_name: !reset null
  dashboard:
    container_name: !reset null
  postgres:
    container_name: !reset null
  rustbgpd:
    container_name: !reset null
    ports: !reset []
  prometheus:
    container_name: !reset null
    ports: !reset []
  grafana:
    container_name: !reset null
    ports: !reset []
"""
        )

        def bootstrap(*args):
            subprocess.run(["scripts/compose-bootstrap.sh", *args], cwd=root, env=env, check=True)

        def compose(*args, stdin=None, check=True):
            return subprocess.run(
                ["docker", "compose", *args],
                cwd=root,
                env=env,
                input=stdin,
                text=True,
                stdout=subprocess.PIPE,
                check=check,
            ).stdout

        def ctl(*args):
            return compose(
                "exec",
                "-T",
                "-e",
                "PREFIXD_TOKEN_FILE=/dev/stdin",
                "prefixd-rustbgpd",
                "prefixdctl",
                *args,
                stdin=(tokens / "cli.token").read_text(),
            )

        bootstrap("env", "rustbgpd")
        try:
            compose("up", "-d", "--no-build")
            self.url = "http://" + compose("port", "nginx", "80").strip()
            self.wait("/v1/ready")
            self.assertIn("<html", self.wait("/login"))
            # The bootstrap would ask for this password on a terminal.
            compose(
                "exec",
                "-T",
                "prefixd-rustbgpd",
                "sh",
                "-ec",
                'read -r pw; prefixdctl operators create --username admin --role admin --password "$pw"',
                stdin=uuid.uuid4().hex + "\n",
            )
            bootstrap("rustbgpd")
            self.assertIn("Mode: enforced", ctl("status"))
            event = {
                "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": "fastnetmon",
                "victim_ip": "203.0.113.10",
                "vector": "udp_flood",
                "bps": 5000000000,
                "confidence": 0.9,
            }
            token = (tokens / "fastnetmon.token").read_text().strip()
            answer = self.get(
                None,
                urllib.request.Request(
                    self.url + "/v1/events",
                    json.dumps(event).encode(),
                    {"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                ),
            )
            self.assertEqual(json.loads(answer)["status"], "accepted", answer)
            self.assertIn("203.0.113.10/32", ctl("speaker", "list-routes"))
        except BaseException:
            print(compose("logs", "--tail", "50", check=False))
            raise
        finally:
            compose("down", "--volumes")


if __name__ == "__main__":
    unittest.main()
