#!/usr/bin/env python3
"""A restore without a pause cannot qualify a release that ships pause."""

import runpy
import tempfile
import unittest
from pathlib import Path

LIVE = runpy.run_path(str(Path(__file__).with_name("test-restore-live.py")))
result_line = LIVE["result_line"]
parse_postgres_model = LIVE["parse_postgres_model"]

IMAGES = {
    "16": f"postgres:16.16-alpine@sha256:{'a' * 64}",
    "18": f"postgres:18.7-alpine@sha256:{'b' * 64}",
}


def mount(source, target, read_only=False):
    return {"type": "volume", "source": source, "target": target, "read_only": read_only}


def rendered_model(major):
    source, target = LIVE["POSTGRES_LAYOUT"][major]
    return {
        "services": {
            "postgres": {
                "image": IMAGES[major],
                "environment": {"POSTGRES_PASSWORD": "rendered-secret"},
                "volumes": [
                    mount(source, target),
                    mount("postgres-data", "/pg16", read_only=True),
                    {
                        "type": "bind",
                        "source": "/guard.sh",
                        "target": "/guard.sh",
                        "read_only": True,
                    },
                ],
            }
        }
    }


class RestoreResultTests(unittest.TestCase):
    def test_pre_pause_success_is_qualified(self):
        with tempfile.TemporaryDirectory() as root:
            tree = Path(root)
            (tree / "migrations").mkdir()
            (tree / "migrations/028_unban_hold.sql").touch()
            line = result_line(tree, False)
            self.assertTrue(line.startswith("PASS "))
            self.assertTrue(line.endswith("pause=SKIPPED (not evidence for a pause release)"))

    def test_pause_required_independent_of_version_and_later_migrations(self):
        with tempfile.TemporaryDirectory() as root:
            tree = Path(root)
            (tree / "migrations").mkdir()
            (tree / "migrations/041_automation_controls.sql").touch()
            (tree / "migrations/042_later.sql").touch()
            with self.assertRaisesRegex(RuntimeError, "automation_controls"):
                result_line(tree, False)
            self.assertTrue(result_line(tree, True).endswith("pause=verified"))


class PostgresModelTests(unittest.TestCase):
    def test_resolves_both_majors(self):
        for major in ("16", "18"):
            with self.subTest(major=major):
                self.assertEqual(
                    parse_postgres_model(rendered_model(major), major),
                    (IMAGES[major], LIVE["POSTGRES_LAYOUT"][major][1]),
                )

    def test_rejects_bad_image_or_writable_mount(self):
        cases = [
            ("16", {"image": "postgres:16-alpine"}),
            ("16", {"image": IMAGES["18"]}),
            ("16", {"volumes": []}),
            ("16", {"volumes": [mount("postgres-data", "/var/lib/postgresql/data", True)]}),
            ("16", {"volumes": [mount("postgres18-data", "/var/lib/postgresql/data")]}),
            ("16", {"volumes": [mount("postgres-data", "/var/lib/postgresql")]}),
        ]
        for major, change in cases:
            model = rendered_model(major)
            model["services"]["postgres"].update(change)
            with (
                self.subTest(change=change),
                self.assertRaisesRegex(RuntimeError, "unexpected PostgreSQL"),
            ):
                parse_postgres_model(model, major)


if __name__ == "__main__":
    unittest.main()
