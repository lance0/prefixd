#!/usr/bin/env python3
"""Check profile isolation and missing-only initialization using the built image.

PREFIXD_TEST_QUICKSTART=1 also starts the rustbgpd stack in a disposable project.
PREFIXD_TEST_SPEAKER_RESTART=1 also restarts and crashes each profile's speaker.
PREFIXD_TEST_DASHBOARD_PROXY=1 also recreates the GoBGP network and checks the dashboard proxy.
PREFIXD_TEST_FASTNETMON=1 also runs the FastNetMon starter kit's demo in another.
PREFIXD_TEST_ROUTER=1 also peers that stack with a directly connected FRR router,
inside a disposable Docker host (privileged Docker-in-Docker).
"""

import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def compose_default(variable):
    """Resolve the single ${VARIABLE:-default} value in docker-compose.yml."""
    text = (ROOT / "docker-compose.yml").read_text()
    values = re.findall(r"\$\{" + re.escape(variable) + r":-([^}]+)\}", text)
    if not values or len(set(values)) != 1:
        raise RuntimeError(f"docker-compose.yml has no single {variable} default")
    return values[0]


# An explicit override selects a development or local build; otherwise use the
# release pins the Compose file ships, the same defaults docker compose uses.
CONTROLLER_IMAGE = os.environ.get("PREFIXD_IMAGE") or compose_default("PREFIXD_IMAGE")
DASHBOARD_IMAGE = os.environ.get("PREFIXD_DASHBOARD_IMAGE") or compose_default(
    "PREFIXD_DASHBOARD_IMAGE"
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
    def model(self, profile, *, overlay=None, env=None):
        files = ["-f", "docker-compose.yml"]
        if overlay:
            files += ["-f", overlay]
        run_env = None if env is None else {**env, "POSTGRES_PASSWORD": DB_PASSWORD}
        return json.loads(
            docker(
                "compose",
                *files,
                "--profile",
                profile,
                "config",
                "--format",
                "json",
                env=run_env,
            ).stdout
        )

    def test_release_image_defaults_and_development_overrides(self):
        release = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
        self.assertEqual(compose_default("PREFIXD_IMAGE"), f"ghcr.io/lance0/prefixd:{release}")
        self.assertEqual(
            compose_default("PREFIXD_DASHBOARD_IMAGE"),
            f"ghcr.io/lance0/prefixd-dashboard:{release}",
        )
        # Empty values select :- defaults without falling back to the checkout's .env.
        clean = {**os.environ, "PREFIXD_IMAGE": "", "PREFIXD_DASHBOARD_IMAGE": ""}
        services = self.model("gobgp", env=clean)["services"]
        self.assertEqual(services["prefixd-gobgp"]["image"], compose_default("PREFIXD_IMAGE"))
        self.assertEqual(services["init"]["image"], compose_default("PREFIXD_IMAGE"))
        self.assertEqual(services["dashboard"]["image"], compose_default("PREFIXD_DASHBOARD_IMAGE"))
        development = {
            **clean,
            "PREFIXD_IMAGE": "prefixd:dev",
            "PREFIXD_DASHBOARD_IMAGE": "prefixd-dashboard:dev",
        }
        services = self.model("rustbgpd", env=development)["services"]
        self.assertEqual(services["prefixd-rustbgpd"]["image"], "prefixd:dev")
        self.assertEqual(services["init"]["image"], "prefixd:dev")
        self.assertEqual(services["dashboard"]["image"], "prefixd-dashboard:dev")

    def test_auxiliary_images_are_version_and_digest_pinned(self):
        services = self.model("gobgp")["services"]
        for name in ("nginx", "postgres", "prometheus", "grafana", "gobgp-net"):
            with self.subTest(image=name):
                image = services[name]["image"]
                self.assertRegex(image, r"^[^@]+:[^:@]+@sha256:[0-9a-f]{64}$")
                tag = image.split("@")[0].rsplit(":", 1)[1]
                self.assertRegex(tag, r"\d", f"{name} tag must name a version")
                self.assertNotEqual(tag, "latest")

    def test_controller_healthcheck_probes_readiness(self):
        for profile in ("rustbgpd", "gobgp"):
            with self.subTest(profile=profile):
                health = self.model(profile)["services"][f"prefixd-{profile}"]["healthcheck"]
                command = " ".join(health["test"])
                self.assertIn("/v1/ready", command)
                self.assertNotIn("/v1/health", command)
                self.assertNotIn("PREFIXD_TOKEN", command)
                self.assertEqual(health["interval"], "10s")
                self.assertEqual(health["timeout"], "3s")
                self.assertEqual(health["retries"], 3)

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
                # Outlasts the 30-second default shutdown.drain_timeout_seconds
                # (the shipped configs use 5) plus the listener's 30 seconds
                # for open connections. Compose normalizes 65s to 1m5s.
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
                    # Compose ships the newest qualified release, the last entry.
                    expected = RUSTBGPD_IMAGE or list(releases.values())[-1]["image"]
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
                    # Neither depends on the other's network: a GoBGP restart
                    # must leave the controller connected.
                    for name in (selected, profile):
                        self.assertEqual(services[name]["network_mode"], "service:gobgp-net")
                        self.assertTrue(services[name]["depends_on"]["gobgp-net"]["restart"])
                    owner = services["gobgp-net"]
                    self.assertIn("prefixd", owner["networks"]["default"]["aliases"])
                    self.assertEqual([p["target"] for p in owner["ports"]], [179])
                    # It holds a network, so it needs no root, capability or disk.
                    for key, value in {
                        "user": "999:999",
                        "init": True,
                        "entrypoint": ["sleep", "infinity"],
                        "command": [],
                        "read_only": True,
                        "cap_drop": ["ALL"],
                        "security_opt": ["no-new-privileges:true"],
                    }.items():
                        self.assertEqual(owner.get(key), value, key)
                    self.assertFalse(owner.get("privileged"))
                    self.assertFalse(owner.get("cap_add"))
                    self.assertFalse(owner.get("volumes"))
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
        gobgp = {"init", "gobgp-net", "gobgp", "prefixd-gobgp"}
        profiled = {"rustbgpd", "prefixd-rustbgpd"} | gobgp
        env = {k: v for k, v in os.environ.items() if k != "COMPOSE_PROFILES"}
        env["POSTGRES_PASSWORD"] = DB_PASSWORD
        with tempfile.TemporaryDirectory() as project:
            dotenv = Path(project) / ".env"
            shutil.copy(ROOT / "docker-compose.postgres.yml", project)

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
                services = self.model(profile, overlay="docker-compose.inventory.yml")["services"]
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

    def test_router_overlay_changes_only_the_rustbgpd_speaker(self):
        for profile in ("rustbgpd", "gobgp"):
            with self.subTest(profile=profile):
                base = self.model(profile)["services"]
                services = self.model(profile, overlay="docker-compose.router.yml")["services"]
                speaker = services.pop("rustbgpd", None)
                if profile == "gobgp":
                    self.assertIsNone(speaker)
                else:
                    before = base.pop("rustbgpd")
                    self.assertEqual(speaker["network_mode"], "host")
                    self.assertFalse(speaker.get("ports"))
                    for key in ("image", "command", "volumes", "healthcheck"):
                        self.assertEqual(speaker[key], before[key])
                self.assertEqual(services, base)

    def test_guide_shows_the_bgp_port_that_a_leftover_override_publishes(self):
        # Compose merges a leftover reset away, so no check of the merged
        # configuration can find it. The guide's command is the safeguard.
        guide = (ROOT / "docs/how-to/upgrading.md").read_text()
        section = guide.split("## GoBGP network service\n")[1].split("\n## ")[0]
        command = section.split("```bash\n")[1].split("```")[0]
        self.assertIn("config gobgp-net", command)
        with tempfile.TemporaryDirectory() as directory:
            override = Path(directory) / "override.yml"

            def shown(service, ports):
                override.write_text(f"services:\n  {service}:\n    ports: {ports}\n")
                env = {
                    **os.environ,
                    "COMPOSE_FILE": f"docker-compose.yml:{override}",
                    "POSTGRES_PASSWORD": DB_PASSWORD,
                }
                # grep exits 1 without a match; anything on stderr is a failure.
                result = subprocess.run(
                    ["bash", "-c", command], cwd=ROOT, env=env, text=True, capture_output=True
                )
                self.assertEqual(result.stderr, "")
                return result.stdout.split()

            base = self.model("gobgp")
            self.assertEqual(shown("gobgp", "!reset []"), ["target:", "179", "published:", '"179"'])
            self.assertEqual(self.model("gobgp", overlay=str(override)), base)
            self.assertEqual(shown("gobgp-net", "!reset []"), [])
            self.assertEqual(
                shown("gobgp-net", '!override ["127.0.0.1:1179:179"]'),
                ["host_ip:", "127.0.0.1", "target:", "179", "published:", '"1179"'],
            )
            # A random host port has no "published" line.
            self.assertEqual(shown("gobgp-net", '!override ["179"]'), ["target:", "179"])
            self.assertEqual(
                shown("gobgp-net", '!override ["127.0.0.1:1179:50051"]'),
                ["host_ip:", "127.0.0.1", "target:", "50051", "published:", '"1179"'],
            )

    def test_router_check_overlay_keeps_the_key_and_the_database_apart(self):
        base = self.model("rustbgpd")["services"]
        model = self.model("rustbgpd", overlay="docker-compose.router-check.yml")
        services = model["services"]
        reader = services.pop("router-check")
        controller = services["prefixd-rustbgpd"]
        reports = controller["volumes"].pop()
        self.assertEqual(services, base)
        self.assertTrue(reports.pop("read_only"))
        self.assertEqual(reader["image"], controller["image"])
        settings, shared = reader["volumes"]
        self.assertEqual(shared, reports)
        self.assertEqual(settings["target"], "/etc/prefixd-router")
        self.assertTrue(settings["read_only"])
        # The reader has no way to the database, the API or their passwords.
        self.assertEqual(list(reader["networks"]), ["router-check"])
        self.assertTrue(all("router-check" not in s.get("networks", {}) for s in services.values()))
        self.assertNotIn("environment", reader)
        self.assertNotIn("ports", reader)
        self.assertEqual((reader["user"], reader["cap_drop"]), ("998:999", ["ALL"]))
        # The reports end with the containers.
        self.assertEqual(model["volumes"]["router-reports"]["driver_opts"]["type"], "tmpfs")
        self.assertNotIn(
            "router-check",
            self.model("gobgp", overlay="docker-compose.router-check.yml")["services"],
        )

    def test_lab_overlay_adds_frr_without_publishing_bgp_ports(self):
        frr_image = (
            "quay.io/frrouting/frr:10.7.1"
            "@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2"
        )
        frr_conf = (ROOT / "lab/compose/frr.conf").read_text()
        self.assertIn("router bgp 65001", frr_conf)
        self.assertIn("neighbor 192.0.2.2 remote-as 65010", frr_conf)
        rustbgpd = tomllib.loads((ROOT / "configs/rustbgpd.toml").read_text())
        gobgp = tomllib.loads((ROOT / "configs/gobgp.conf").read_text())
        self.assertNotIn("neighbors", rustbgpd)
        self.assertNotIn("neighbors", gobgp)
        lab_rustbgpd = tomllib.loads((ROOT / "lab/compose/rustbgpd.toml").read_text())
        lab_gobgp = tomllib.loads((ROOT / "lab/compose/gobgp.conf").read_text())
        self.assertEqual(
            (
                lab_rustbgpd["neighbors"][0]["address"],
                lab_rustbgpd["neighbors"][0]["remote_asn"],
            ),
            ("192.0.2.1", 65001),
        )
        self.assertEqual(
            (
                lab_gobgp["neighbors"][0]["config"]["neighbor-address"],
                lab_gobgp["neighbors"][0]["config"]["peer-as"],
            ),
            ("192.0.2.1", 65001),
        )
        for profile in ("rustbgpd", "gobgp"):
            with self.subTest(profile=profile):
                base = self.model(profile)
                model = self.model(profile, overlay="docker-compose.lab.yml")
                services = model["services"]
                self.assertNotIn("frr", base["services"])
                frr = services["frr"]
                self.assertEqual(frr["image"], frr_image)
                self.assertEqual(frr["networks"]["lab"]["ipv4_address"], "192.0.2.1")
                speaker = "gobgp-net" if profile == "gobgp" else profile
                self.assertEqual(services[speaker]["networks"]["lab"]["ipv4_address"], "192.0.2.2")
                self.assertFalse(services[speaker].get("ports"))
                config_service = "gobgp" if profile == "gobgp" else "rustbgpd"
                config_target = (
                    "/etc/gobgp/gobgp.conf" if profile == "gobgp" else "/etc/rustbgpd/config.toml"
                )
                config_source = (
                    "lab/compose/gobgp.conf" if profile == "gobgp" else "lab/compose/rustbgpd.toml"
                )
                mounts = {
                    volume["target"]: volume for volume in services[config_service]["volumes"]
                }
                self.assertEqual(mounts[config_target]["source"], str(ROOT / config_source))
                self.assertTrue(mounts[config_target]["read_only"])
                changed = {"volumes"}
                if config_service == speaker:
                    changed |= {"networks", "ports"}
                self.assertEqual(
                    {k: v for k, v in services[config_service].items() if k not in changed},
                    {k: v for k, v in base["services"][config_service].items() if k not in changed},
                )
                self.assertEqual(
                    {volume["target"] for volume in frr["volumes"]},
                    {"/etc/frr/frr.conf", "/etc/frr/vtysh.conf", "/etc/frr/daemons"},
                )
                for volume in frr["volumes"]:
                    self.assertEqual(volume["type"], "bind")
                    self.assertTrue(Path(volume["source"]).is_file(), volume["source"])
                for name, service in services.items():
                    if name not in ("frr", speaker, config_service):
                        self.assertEqual(service, base["services"][name])
                lab = model["networks"]["lab"]
                self.assertTrue(lab["enable_ipv6"])
                self.assertEqual(
                    {entry["subnet"]: entry["gateway"] for entry in lab["ipam"]["config"]},
                    {"192.0.2.0/24": "192.0.2.254", "2001:db8:1::/64": "2001:db8:1::ffff"},
                )

    def test_fastnetmon_overlay_adds_one_service_and_forces_dry_run(self):
        base = self.model("rustbgpd")["services"]
        services = self.model("rustbgpd", overlay="docker-compose.fastnetmon.yml")["services"]
        self.assertNotIn("fastnetmon", base)
        kit = services.pop("fastnetmon")
        self.assertEqual(
            kit["environment"],
            {
                "PREFIXD_API": "http://prefixd:8080",
                "PREFIXD_TOKEN_FILE": "/etc/prefixd/fastnetmon.token",
            },
        )
        self.assertEqual({port["host_ip"] for port in kit["ports"]}, {"127.0.0.1"})
        self.assertTrue(all(volume["read_only"] for volume in kit["volumes"]))
        token = next(v for v in kit["volumes"] if v["source"].endswith("fastnetmon.token"))
        self.assertFalse(token["bind"].get("create_host_path", False))

        # The controller differs only in its main config, and that only in mode.
        def settings(path):
            lines = (re.sub(r"(^|\s+)#.*", "", line) for line in path.read_text().splitlines())
            return [line for line in lines if line.strip()]

        mounts = {v["target"]: v for v in services["prefixd-rustbgpd"]["volumes"]}
        config = Path(mounts["/etc/prefixd/prefixd.yaml"]["source"])
        shipped = settings(ROOT / "configs/prefixd.yaml")
        self.assertIn("mode: enforced", shipped)
        self.assertEqual(
            settings(config),
            ["mode: dry-run" if line == "mode: enforced" else line for line in shipped],
        )
        services["prefixd-rustbgpd"].pop("volumes")
        base["prefixd-rustbgpd"].pop("volumes")
        self.assertFalse(services["rustbgpd"].pop("ports", None))
        base["rustbgpd"].pop("ports")
        self.assertEqual(services, base)

        # prefixd stays the only BGP writer.
        conf = (ROOT / "lab/interop/configs/fastnetmon.conf").read_text().splitlines()
        self.assertIn("exabgp = off", conf)
        self.assertIn("gobgp = off", conf)

    def test_heartbeat_companion_is_opt_in_and_observes_only_fastnetmon(self):
        model = self.model("heartbeat", overlay="docker-compose.fastnetmon.yml")
        companion = model["services"]["fastnetmon-heartbeat"]
        self.assertEqual(companion["pid"], "service:fastnetmon")
        self.assertEqual(companion["network_mode"], "service:fastnetmon")
        self.assertTrue(companion["depends_on"]["fastnetmon"]["restart"])
        self.assertTrue(companion["read_only"])
        self.assertTrue(companion["tmpfs"])
        token = next(
            v for v in companion["volumes"] if v["target"] == "/etc/prefixd-heartbeat/token"
        )
        self.assertTrue(token["read_only"])
        self.assertFalse(token["bind"].get("create_host_path", False))
        self.assertNotIn(9209, [p["target"] for p in model["services"]["fastnetmon"]["ports"]])

    def test_every_service_has_bounded_logging(self):
        seen = set()
        for profile in ("rustbgpd", "gobgp"):
            with self.subTest(profile=profile):
                services = self.model(profile)["services"]
                seen.update(services.keys())
                for name, service in services.items():
                    with self.subTest(service=name):
                        logging = service.get("logging")
                        self.assertIsNotNone(logging, f"{name} must set logging limits")
                        self.assertEqual(logging.get("driver"), "json-file")
                        options = logging.get("options", {})
                        self.assertEqual(options.get("max-size"), "50m")
                        self.assertEqual(options.get("max-file"), "4")
        # Ensure no unprofiled or unknown-profile service escaped the check.
        all_services = set(
            docker(
                "compose",
                "-f",
                "docker-compose.yml",
                "--profile",
                "*",
                "config",
                "--services",
            ).stdout.split()
        )
        self.assertEqual(seen, all_services)

        # Verify the documented !reset null override clears both driver and options.
        with tempfile.TemporaryDirectory() as directory:
            override = Path(directory) / "docker-compose.logging.yml"
            override.write_text(
                "services:\n"
                + "".join(f"  {name}:\n    logging: !reset null\n" for name in sorted(all_services))
            )
            for profile in ("rustbgpd", "gobgp"):
                with self.subTest(reset_profile=profile):
                    services = json.loads(
                        docker(
                            "compose",
                            "-f",
                            "docker-compose.yml",
                            "-f",
                            str(override),
                            "--profile",
                            profile,
                            "config",
                            "--format",
                            "json",
                        ).stdout
                    )["services"]
                    for name, service in services.items():
                        self.assertNotIn("logging", service, f"{name} kept logging after !reset")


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
                shutil.copy(ROOT / "docker-compose.postgres.yml", directory)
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


# Stands in for docker in the demo: jq runs on the host, over canned answers.
# Each event listing takes the next outcome; the last one repeats.
DEMO_DOCKER = r"""#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys

args, state = sys.argv[1:], pathlib.Path(os.environ["DEMO_STATE"])


def calls(name):
    count = int((state / name).read_text()) if (state / name).exists() else 0
    (state / name).write_text(str(count + 1))
    return count


if args[1] == "ps":
    print("running")
elif "bash" in args:
    sys.stdin.read()
    path, victim, port, jq = args[-4:]
    if path.startswith("/v1/config"):
        body = {"settings": {"mode": "dry-run"}}
    elif path.startswith("/v1/mitigations?"):
        body = {"count": 0}
    elif path.startswith("/v1/events"):
        outcomes = [None, *os.environ["DEMO_OUTCOMES"].split(",")]
        outcome = outcomes[min(calls("events"), len(outcomes) - 1)]
        event = {"event_id": "e1", "victim_ip": victim, "action": "ban", "vector": "udp_flood"}
        ids = ["m1"] if outcome == "dry_run" else []
        event |= {"pps": 3625, "outcome": outcome, "outcome_mitigation_ids": ids}
        body = {"events": [event] if outcome else []}
    else:
        body = {"protocol": 17, "dst_prefix": victim + "/32", "dst_ports": [], "src_ports": []}
        body |= {"action_type": "police", "rate_bps": 5000000, "expires_at": "later"}
        body |= {"status": "withdrawn" if calls("rule") else "active"}
        body |= {"withdrawn_at": "now", "reason": "Detector unban: fastnetmon"}
    jq = ["jq", "-r", "--arg", "victim", victim, "--argjson", "port", port, jq]
    sys.exit(subprocess.run(jq, input=json.dumps(body), text=True).returncode)
"""


class FastNetMonDemo(unittest.TestCase):
    """scripts/fastnetmon-demo.sh against canned answers, with a 3-second event limit."""

    def demo(self, outcomes, **settings):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for directory in ("scripts", "bin", "state", ".prefixd"):
            (root / directory).mkdir()
        (root / ".prefixd/cli.token").write_text("token\n")
        (root / "lab").symlink_to(ROOT / "lab")
        script = (ROOT / "scripts/fastnetmon-demo.sh").read_text()
        self.assertIn("wait_for 45 new_ban", script)
        (root / "scripts/demo.sh").write_text(script.replace("wait_for 45 ", "wait_for 3 "))
        (root / "bin/docker").write_text(DEMO_DOCKER)
        (root / "bin/docker").chmod(0o755)
        env = {
            **os.environ,
            "PATH": f"{root / 'bin'}:{os.environ['PATH']}",
            "DEMO_STATE": str(root / "state"),
            "DEMO_OUTCOMES": outcomes,
            **settings,
        }
        return subprocess.run(
            ["bash", root / "scripts/demo.sh"], env=env, text=True, capture_output=True, timeout=60
        )

    def test_waits_for_the_final_outcome(self):
        for outcomes in ("dry_run", "not_recorded,dry_run", "not_recorded,failed,dry_run"):
            with self.subTest(outcomes=outcomes):
                result = self.demo(outcomes)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for outcome, message in (
            ("not_recorded", "its outcome was still 'not_recorded'"),
            ("failed", "its outcome was still 'failed'"),
            ("safelisted", "outcome 'safelisted', not dry_run"),
        ):
            with self.subTest(outcome=outcome):
                result = self.demo(outcome)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)

    def test_flood_limit_is_the_most_a_record_can_encode(self):
        sys.path.insert(0, str(ROOT / "lab/interop"))
        self.addCleanup(sys.path.pop, 0)
        from netflow_v5 import datagram

        most = 8388607
        datagram("203.0.113.10", 0, most, 1000)
        with self.assertRaises(struct.error):
            datagram("203.0.113.10", 0, most + 1, 1000)
        result = self.demo("dry_run", FLOOD_PACKETS=str(most))
        self.assertEqual(result.returncode, 0, result.stderr)
        for packets in (most + 1, 9999999, 0):
            with self.subTest(packets=packets):
                result = self.demo("dry_run", FLOOD_PACKETS=str(packets))
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"from 1 to {most}", result.stderr)


def disposable_checkout(case):
    """A checkout and environment with a project name of their own, for one live stack."""
    # Bootstrap and teardown must never use an operator's checkout, project or volumes.
    root = Path(case.enterContext(tempfile.TemporaryDirectory()))
    env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
    env.pop("PREFIXD_TOKEN_DIR", None)
    env["COMPOSE_PROJECT_NAME"] = f"prefixd-quickstart-{uuid.uuid4().hex}"
    shutil.copy(ROOT / "docker-compose.yml", root)
    shutil.copy(ROOT / "docker-compose.postgres.yml", root)
    shutil.copy(ROOT / "docker-compose.fastnetmon.yml", root)
    (root / "scripts").mkdir()
    for script in (
        "compose-bootstrap.sh",
        "postgres-guard.sh",
        "fastnetmon-demo.sh",
        "prefixd-fastnetmon.sh",
    ):
        shutil.copy(ROOT / "scripts" / script, root / "scripts")
    for directory in ("configs", "grafana", "lab"):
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
  prefixd-gobgp:
    container_name: !reset null
  gobgp-net:
    container_name: !reset null
    ports: !reset []
  gobgp:
    container_name: !reset null
  prometheus:
    container_name: !reset null
    ports: !reset []
  grafana:
    container_name: !reset null
    ports: !reset []
"""
    )
    return root, env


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
        root, env = disposable_checkout(self)
        tokens = root / ".prefixd"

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

            def health():
                container = compose("ps", "-q", "prefixd-rustbgpd").strip()
                self.assertTrue(container)
                return docker(
                    "inspect", "--format", "{{.State.Health.Status}}", container
                ).stdout.strip()

            deadline = time.monotonic() + 60
            while health() != "healthy":
                if time.monotonic() > deadline:
                    self.fail(f"controller healthcheck did not pass: {health()}")
                time.sleep(2)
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


@unittest.skipUnless(
    os.environ.get("PREFIXD_TEST_SPEAKER_RESTART") == "1", "starts two Compose stacks"
)
class SpeakerRestart(unittest.TestCase):
    """The controller stays connected and restores its rules, with nobody's help."""

    # One reconciliation interval, plus time for the speaker to start again.
    LIMIT = 60

    def test_controller_survives_a_speaker_restart_and_crash(self):
        # SIGQUIT is a Go crash. PID 1 only gets signals that it handles, and
        # rustbgpd handles SIGTERM; the restart policy applies to either exit.
        for profile, signal in (("gobgp", "QUIT"), ("rustbgpd", "TERM")):
            with self.subTest(profile=profile):
                self.exercise(profile, signal)

    def exercise(self, profile, signal):
        root, env = disposable_checkout(self)
        controller = f"prefixd-{profile}"

        def run(*command, check=True, stdin=None):
            result = subprocess.run(
                command, cwd=root, env=env, input=stdin, text=True, capture_output=True, timeout=180
            )
            if check and result.returncode:
                self.fail(f"{command}: {result.stdout}\n{result.stderr}")
            return result

        def compose(*args, **options):
            return run("docker", "compose", *args, **options)

        def ctl(*args, check=True):
            return compose(
                *("exec", "-T", "-e", "PREFIXD_TOKEN_FILE=/dev/stdin", controller),
                *("prefixdctl", "--format", "json", *args),
                stdin=token,
                check=check,
            )

        def working():
            # From another container, the way nginx and the dashboard connect.
            ready = ("wget", "-q", "-T", "3", "-O", "/dev/null", "http://prefixd:8080/v1/ready")
            bgp = ("nc", "-z", "-w", "3", "prefixd" if profile == "gobgp" else profile, "179")
            for probe in (ready, bgp):
                if compose("exec", "-T", "postgres", *probe, check=False).returncode:
                    return False
            routes = ctl("speaker", "list-routes", check=False)
            return not routes.returncode and "203.0.113.10/32" in routes.stdout

        def wait(what):
            deadline = time.monotonic() + self.LIMIT
            while not working():
                if time.monotonic() > deadline:
                    self.fail(f"{profile}: no connected controller with its rule {what}")
                time.sleep(1)

        def rules():
            query = "SELECT mitigation_id, status, expires_at FROM mitigations"
            return compose(
                *("exec", "-T", "postgres", "psql", "-XqAt", "-U", "prefixd", "-c", query)
            ).stdout

        def started(service=profile):
            # Also while it is stopped, as it is for a moment after a crash.
            container = compose("ps", "-aq", service).stdout.strip()
            form = "{{.State.StartedAt}}"
            return container, run("docker", "inspect", "--format", form, container).stdout

        run("scripts/compose-bootstrap.sh", "env", profile)
        try:
            compose("up", "-d", "--no-build", "--wait", controller)
            token = compose(
                *("exec", "-T", controller, "prefixdctl", "tokens", "create"),
                *("--name", "test", "--scope", "operator"),
            ).stdout
            ctl(
                *("mitigations", "create", "203.0.113.10", "--protocol", "udp"),
                *("--dst-ports", "53", "--ttl-seconds", "1800", "--reason", "speaker restart"),
            )
            wait("before the restart")
            before = rules()
            self.assertIn("|active|", before)
            controlling = started(controller)

            speaker, start = started()
            compose("restart", profile)
            self.assertNotEqual(started()[1], start)
            wait("after docker compose restart")
            self.assertEqual(rules(), before)
            self.assertEqual(started(controller), controlling)

            speaker, start = started()
            run(
                *("docker", "run", "--rm", "--network", "none", "--pid", f"container:{speaker}"),
                *("--user", "999:999", "--entrypoint", "bash", CONTROLLER_IMAGE),
                *("-c", f"kill -{signal} 1"),
            )
            deadline = time.monotonic() + self.LIMIT
            while started()[1] == start:
                self.assertLess(time.monotonic(), deadline, "the speaker did not crash")
                time.sleep(0.5)
            wait("after a crash")
            self.assertEqual(rules(), before)
            self.assertEqual(started(controller), controlling)

            if profile == "gobgp":
                # Both containers must follow when their network goes away.
                compose("restart", "gobgp-net")
                self.assertNotEqual(started(controller), controlling)
                wait("after a restart of its network")
                self.assertEqual(rules(), before)
        except BaseException:
            print(compose("logs", "--tail", "50", check=False).stdout)
            raise
        finally:
            compose("down", "--volumes", check=False)


@unittest.skipUnless(
    os.environ.get("PREFIXD_TEST_DASHBOARD_PROXY") == "1",
    "starts a GoBGP Compose stack with the dashboard",
)
class DashboardProxyReconnect(unittest.TestCase):
    """The dashboard proxy recovers promptly when the controller gets a new address."""

    # Well below Bun's old 30-second DNS cache and Linux SYN retry timeouts.
    PROXY_LIMIT = 5
    READY_LIMIT = 60

    def test_dashboard_proxy_recovers_after_gobgp_network_recreate(self):
        root, env = disposable_checkout(self)

        def run(*command, check=True, stdin=None):
            result = subprocess.run(
                command, cwd=root, env=env, input=stdin, text=True, capture_output=True, timeout=180
            )
            if check and result.returncode:
                self.fail(f"{command}: {result.stdout}\n{result.stderr}")
            return result

        def compose(*args, **options):
            return run("docker", "compose", *args, **options)

        def inspect(service, template):
            container = compose("ps", "-aq", service).stdout.strip()
            self.assertTrue(container, f"missing container for {service}")
            return container, run(
                "docker", "inspect", "--format", template, container
            ).stdout.strip()

        def address_and_network(service):
            template = "{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{$v.IPAddress}}{{end}}"
            return inspect(service, template)[1].split()

        def started_of(service):
            return inspect(service, "{{.State.StartedAt}}")

        def proxy_auth_me(url):
            # Unauthenticated /v1/auth/me answers 401 with authentication_required once the
            # request reaches the controller; a proxy failure answers 502 or 504 or hangs.
            try:
                with urllib.request.urlopen(
                    f"{url}/api/prefixd/v1/auth/me", timeout=self.PROXY_LIMIT
                ) as response:
                    return response.status, response.read().decode()
            except urllib.error.HTTPError as error:
                return error.code, error.read().decode()

        def wait_ready():
            deadline = time.monotonic() + self.READY_LIMIT
            probe = ("wget", "-q", "-T", "3", "-O", "/dev/null", "http://prefixd:8080/v1/ready")
            while compose("exec", "-T", "postgres", *probe, check=False).returncode:
                if time.monotonic() > deadline:
                    self.fail("prefixd-gobgp did not become ready after recreate")
                time.sleep(1)

        run("scripts/compose-bootstrap.sh", "env", "gobgp")
        holders = [f"{env['COMPOSE_PROJECT_NAME']}-ip-holder-{n}" for n in range(4)]
        try:
            compose("up", "-d", "--no-build", "--wait", "prefixd-gobgp")
            compose("up", "-d", "--no-build", "dashboard", "nginx")
            url = "http://" + compose("port", "nginx", "80").stdout.strip()

            # Prime the dashboard proxy so it resolves and talks to the first controller address.
            deadline = time.monotonic() + self.READY_LIMIT
            while True:
                try:
                    status, body = proxy_auth_me(url)
                    if status == 401 and json.loads(body).get("code") == "authentication_required":
                        break
                except (urllib.error.URLError, OSError, json.JSONDecodeError):
                    pass
                if time.monotonic() > deadline:
                    self.fail("dashboard proxy did not reach prefixd-gobgp before recreate")
                time.sleep(1)

            network, ip_before = address_and_network("gobgp-net")
            gobgp_net_image = inspect("gobgp-net", "{{.Config.Image}}")[1]
            dashboard_before = started_of("dashboard")
            self.assertTrue(ip_before)

            # Recreate gobgp-net while other containers hold its old address, so the replacement
            # receives a new one. Older Docker refuses --ip on this network, so take what it
            # gives until the old address is held. An allocator that never gives it here does
            # not give it to the replacement either; the check below proves the change.
            compose("rm", "-f", "-s", "prefixd-gobgp", "gobgp", "gobgp-net")
            template = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
            for name in holders:
                run(
                    *("docker", "run", "-d", "--name", name, "--network", network),
                    *("--entrypoint", "sleep", gobgp_net_image, "infinity"),
                )
                if run("docker", "inspect", "--format", template, name).stdout.strip() == ip_before:
                    break
            try:
                compose("up", "-d", "--no-build", "--wait", "prefixd-gobgp")
            finally:
                run("docker", "rm", "-fv", *holders, check=False)
            wait_ready()

            _, ip_after = address_and_network("gobgp-net")
            self.assertNotEqual(ip_after, ip_before, "gobgp-net kept its old address")
            self.assertEqual(started_of("dashboard"), dashboard_before)

            # The very first proxied request after recreate must reach the new controller promptly.
            started = time.monotonic()
            status, body = proxy_auth_me(url)
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, self.PROXY_LIMIT)
            self.assertEqual(status, 401, f"expected controller 401, got {status}: {body}")
            self.assertEqual(json.loads(body).get("code"), "authentication_required", body)
        except BaseException:
            print(compose("logs", "--tail", "50", check=False).stdout)
            raise
        finally:
            run("docker", "rm", "-fv", *holders, check=False)
            compose("down", "--volumes", check=False)


@unittest.skipUnless(
    os.environ.get("PREFIXD_TEST_FASTNETMON") == "1", "starts a Compose stack with FastNetMon"
)
class FastNetMonKit(unittest.TestCase):
    """docs/tutorials/fastnetmon-starter.md. Uses host UDP ports 2055 and 6343 on loopback."""

    def test_demo_needs_dry_run_and_follows_a_flood_to_its_withdrawal(self):
        root, env = disposable_checkout(self)
        plain = "docker-compose.yml:docker-compose.override.yml"
        kit = f"{plain}:docker-compose.fastnetmon.yml"

        def run(*command, files=kit, check=True, **options):
            env["COMPOSE_FILE"] = files
            result = subprocess.run(
                command, cwd=root, env=env, text=True, capture_output=True, timeout=600, **options
            )
            if check:
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return result

        up = ("docker", "compose", "up", "-d", "--no-build", "--wait")
        run("scripts/compose-bootstrap.sh", "env", "rustbgpd")
        try:
            run(*up, "prefixd-rustbgpd", files=plain)
            # The bootstrap would ask for this password on a terminal.
            run(
                *("docker", "compose", "exec", "-T", "prefixd-rustbgpd", "sh", "-ec"),
                'read -r pw; prefixdctl operators create --username admin --role admin --password "$pw"',
                input=uuid.uuid4().hex + "\n",
            )
            run("scripts/compose-bootstrap.sh", "rustbgpd")
            run("docker", "compose", "up", "-d", "--no-deps", "fastnetmon")
            refused = run("scripts/fastnetmon-demo.sh", check=False)
            self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
            self.assertIn("'enforced' mode, not dry-run", refused.stderr)
            self.assertNotIn("Sending", refused.stdout)

            run(*up, "prefixd-rustbgpd")
            demo = run("scripts/fastnetmon-demo.sh")
            self.assertIn("It covers the flood", demo.stdout)
            self.assertIn("Detector unban: fastnetmon", demo.stdout)
        except BaseException:
            print(run("docker", "compose", "logs", "--tail", "50", check=False).stdout)
            raise
        finally:
            run("docker", "compose", "down", "--volumes", "--rmi", "local", check=False)


# A Docker host of its own, so that host networking and port 179 never touch the
# machine that runs the test. FRR matches the interop labs' pin.
HOST_IMAGE = (
    "docker:29.10.2-dind@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c"
)
FRR_IMAGE = (
    "quay.io/frrouting/frr:10.7.1"
    "@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2"
)


@unittest.skipUnless(
    os.environ.get("PREFIXD_TEST_ROUTER") == "1", "starts a privileged Docker host"
)
class DirectRouter(unittest.TestCase):
    """An eBGP router on the host's own subnet: no session through the published
    port, and one per address family with docker-compose.router.yml."""

    SERVICES = ("init", "postgres", "rustbgpd", "prefixd-rustbgpd")
    HOST = ("198.51.100.10", "2001:db8:0:10::10")
    ROUTER = ("198.51.100.9", "2001:db8:0:10::9")

    def until(self, what, probe, seconds=60):
        deadline = time.monotonic() + seconds
        while not (value := probe()):
            if time.monotonic() > deadline:
                self.fail(f"{what} did not happen within {seconds}s")
            time.sleep(0.5)
        return value

    def compose(self, *args, files=None, stdin=None, check=True):
        env = self.env if files is None else {**self.env, "COMPOSE_FILE": ":".join(files)}
        result = subprocess.run(
            ["docker", "compose", *args],
            cwd=self.root,
            env=env,
            input=stdin,
            text=True,
            capture_output=True,
            timeout=180,
        )
        if check and result.returncode:
            self.fail(f"docker compose {args}: {result.stdout}\n{result.stderr}")
        return result.stdout

    def vtysh(self, command):
        """FRR's JSON answer. A failed read raises; it is never an empty table."""
        return json.loads(docker("exec", self.router, "vtysh", "-c", command).stdout)

    def router_started(self):
        """Only this wait accepts a failed read: bgpd is still starting."""
        command = ("vtysh", "-c", "show bgp neighbors json")
        result = docker("exec", self.router, *command, check=False)
        return result.returncode == 0 and set(self.HOST) <= json.loads(result.stdout).keys()

    def established(self):
        """The host addresses that FRR holds an Established session with."""
        neighbors = self.vtysh("show bgp neighbors json")
        return {a for a in self.HOST if neighbors[a]["bgpState"] == "Established"}

    def time_exceeded(self):
        """ICMP time-exceeded messages the router has received."""
        lines = docker("exec", self.router, "cat", "/proc/net/snmp").stdout.splitlines()
        names, values = (line.split() for line in lines if line.startswith("Icmp:"))
        return int(values[names.index("InTimeExcds")])

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        name = f"pfx-ebgp-{uuid.uuid4().hex[:12]}"
        self.host, self.router = f"{name}-host", f"{name}-router"
        shutil.copytree(ROOT / "configs", self.root / "configs")
        (self.root / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/compose-bootstrap.sh", self.root / "scripts")
        shutil.copy(ROOT / "scripts/postgres-guard.sh", self.root / "scripts")
        for file in (
            "docker-compose.yml",
            "docker-compose.postgres.yml",
            "docker-compose.router.yml",
        ):
            shutil.copy(ROOT / file, self.root)

        speaker = self.root / "configs/rustbgpd.toml"
        speaker.write_text((ROOT / "lab/compose/rustbgpd.toml").read_text())
        text = speaker.read_text()
        start = text.index("[[neighbors]]")
        peers = [text[start:].replace("192.0.2.1", address) for address in self.ROUTER]
        speaker.write_text(text[:start] + "\n".join(peers))
        router = ["router bgp 65001", "no bgp ebgp-requires-policy", "no bgp default ipv4-unicast"]
        for address in self.HOST:
            # No ebgp-multihop: FRR sends TTL 1, like a router's default.
            router += [
                f"neighbor {address} remote-as 65010",
                f"neighbor {address} timers connect 2",
            ]
        for family in ("ipv4", "ipv6"):
            router += [f"address-family {family} flowspec"]
            router += [f"neighbor {address} activate" for address in self.HOST]
            router += ["exit-address-family"]
        (self.root / "frr.conf").write_text("\n".join(router) + "\n")

        # docker save drops digests, so the inner host uses plain tags.
        model = json.loads(
            docker(
                "compose",
                "--profile",
                "rustbgpd",
                "config",
                "--format",
                "json",
                env={
                    **os.environ,
                    "POSTGRES_PASSWORD": DB_PASSWORD,
                    "PREFIXD_POSTGRES_MAJOR": "18",
                },
            ).stdout
        )["services"]
        images = {service: f"{name}/{service}:test" for service in self.SERVICES}
        for service, tag in images.items():
            source = model[service]["image"]
            if docker("image", "inspect", source, check=False).returncode:
                docker("pull", "--quiet", source)
            docker("tag", source, tag)
            self.addCleanup(docker, "rmi", tag, check=False)
        (self.root / "images.yml").write_text(
            json.dumps({"services": {s: {"image": tag} for s, tag in images.items()}})
        )

        docker(
            *("network", "create", "--ipv6"),
            *("--subnet", "198.51.100.0/28", "--gateway", "198.51.100.14"),
            *("--subnet", "2001:db8:0:10::/64", "--gateway", "2001:db8:0:10::e"),
            name,
        )
        self.addCleanup(docker, "network", "rm", name, check=False)
        # Containers start with ip_unprivileged_port_start=0; a real host has 1024.
        self.addCleanup(docker, "rm", "--force", "--volumes", self.host, check=False)
        docker(
            *("run", "--detach", "--privileged", "--name", self.host, "--network", name),
            *("--ip", self.HOST[0], "--ip6", self.HOST[1]),
            *("--sysctl", "net.ipv4.ip_unprivileged_port_start=1024"),
            # Its entrypoint would mount /tmp over the shared directory below.
            *("--tmpfs", "/tmp", "--volume", f"{self.root}:{self.root}"),
            *(HOST_IMAGE, "dockerd", f"--group={os.getgid()}"),
            f"--host=unix://{self.root}/docker.sock",
        )
        self.env = {
            k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "POSTGRES_"))
        }
        self.env["DOCKER_HOST"] = f"unix://{self.root}/docker.sock"
        self.until(
            "the Docker host", lambda: not docker("info", check=False, env=self.env).returncode
        )
        with subprocess.Popen(
            ["docker", "save", *images.values()], stdout=subprocess.PIPE
        ) as saved:
            subprocess.run(
                ["docker", "load", "--quiet"],
                stdin=saved.stdout,
                env=self.env,
                check=True,
                stdout=subprocess.DEVNULL,
            )
        self.assertEqual(saved.returncode, 0)

        self.addCleanup(docker, "rm", "--force", "--volumes", self.router, check=False)
        docker(
            *("run", "--detach", "--name", self.router, "--network", name),
            *("--ip", self.ROUTER[0], "--ip6", self.ROUTER[1]),
            *("--cap-add", "NET_ADMIN", "--cap-add", "SYS_ADMIN"),
            *("--volume", f"{self.root}/frr.conf:/etc/frr/frr.conf:ro"),
            *("--volume", f"{ROOT}/lab/interop/configs/frr-daemons:/etc/frr/daemons:ro"),
            FRR_IMAGE,
        )
        self.until("the router", self.router_started)

    def test_router_overlay_peers_where_the_published_port_cannot(self):
        # The bootstrap accepts the overlay through COMPOSE_FILE in .env.
        (self.root / ".env").write_text(
            "COMPOSE_FILE=docker-compose.yml:images.yml:docker-compose.router.yml\n"
        )
        subprocess.run(
            ["scripts/compose-bootstrap.sh", "env", "rustbgpd"],
            cwd=self.root,
            env=self.env,
            check=True,
        )
        try:
            self.peer_and_mitigate()
        except BaseException:
            print(self.compose("logs", "--tail", "40", check=False))
            raise

    def peer_and_mitigate(self):
        # Negative control: the default install, until both failures have shown.
        default = ("docker-compose.yml", "images.yml")
        self.compose("up", "-d", "--no-build", "prefixd-rustbgpd", files=default)
        self.until("ICMP time exceeded at the router", lambda: self.time_exceeded() >= 5)
        # Docker's proxy carries IPv6 to the IPv4-only container from the bridge.
        self.until(
            "an IPv6 connection from the wrong address",
            lambda: "inbound connection from unknown peer" in self.compose("logs", "rustbgpd"),
        )
        self.assertEqual(self.established(), set())

        # Adding the overlay to the running install fixes both sessions.
        self.compose("up", "-d", "--no-build", "prefixd-rustbgpd")
        self.until("both sessions", lambda: self.established() == set(self.HOST))

        # rustbgpd is UID 999 with CAP_NET_BIND_SERVICE alone, and adds no
        # management listener outside loopback.
        status = self.compose("exec", "-T", "rustbgpd", "cat", "/proc/1/status")
        self.assertRegex(status, r"(?m)^Uid:\t999\t999\t999\t999$")
        for capabilities in ("CapEff", "CapPrm", "CapBnd"):
            self.assertRegex(status, rf"(?m)^{capabilities}:\t0000000000000400$")
        listeners = docker("exec", self.host, "netstat", "-ltn").stdout
        self.assertEqual(
            {a for a in re.findall(r"(?m)^tcp\s+\d+\s+\d+\s+(\S+)", listeners)}
            - set(re.findall(r"127\.0\.0\.11:\d+", listeners)),
            {"0.0.0.0:179", ":::179", "127.0.0.1:9179"},
        )
        neighbors = self.compose(
            *("exec", "-T", "rustbgpd", "rbgp"),
            *("--addr", "unix:///run/rustbgpd/grpc.sock", "neighbor"),
        )
        self.assertEqual(neighbors.count("Established"), 2, neighbors)

        # prefixd still reaches the speaker over the socket volume.
        controller = ("exec", "-T", "prefixd-rustbgpd", "prefixdctl")
        self.until("a ready controller", lambda: self.ready())
        token = self.compose(
            *controller, "tokens", "create", "--name", "test", "--scope", "operator"
        )

        def ctl(*args):
            return self.compose(
                *("exec", "-T", "-e", "PREFIXD_TOKEN_FILE=/dev/stdin", "prefixd-rustbgpd"),
                *("prefixdctl", "--format", "json", *args),
                stdin=token,
            )

        def rules():
            # FRR sends both keys for an empty table too.
            table = self.vtysh("show bgp ipv4 flowspec json")
            self.assertEqual(table["totalRoutes"], len(table["routes"]), table)
            return set(table["routes"])

        self.assertEqual(rules(), set())
        created = ctl(
            *("mitigations", "create", "203.0.113.10", "--protocol", "udp", "--dst-ports", "53"),
            *("--ttl-seconds", "300", "--reason", "router overlay test"),
        )
        mitigation = re.search(r'"mitigation_id":\s*"([0-9a-f-]{36})"', created)
        self.assertTrue(mitigation, created)
        installed = self.until("the rule at the router", rules)
        self.assertEqual(len(installed), 1, installed)
        self.assertIn("203.0.113.10/32", installed.pop())
        ctl("mitigations", "withdraw", mitigation[1], "--reason", "router overlay test")
        self.until("the withdrawal at the router", lambda: not rules())
        self.assertEqual(self.established(), set(self.HOST))

    def ready(self):
        status = self.compose("ps", "--format", "{{.Health}}", "prefixd-rustbgpd")
        return status.strip() == "healthy"


if __name__ == "__main__":
    unittest.main()
