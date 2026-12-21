#!/usr/bin/env python3
"""A restore without a pause cannot qualify a release that ships pause."""

import runpy
import tempfile
import unittest
from pathlib import Path

result_line = runpy.run_path(str(Path(__file__).with_name("test-restore-live.py")))["result_line"]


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


if __name__ == "__main__":
    unittest.main()
