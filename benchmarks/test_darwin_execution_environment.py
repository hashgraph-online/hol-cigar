"""Finite metadata tests: strict registered CF startup shape, no work authority."""
import os
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import durable_acceptance_controller as controller


class DarwinExecutionEnvironmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        for name in ("home", "tmp"):
            (self.root / name).mkdir(mode=0o700)
        self.environment = {"HOME": str(self.root / "home"), "TMPDIR": str(self.root / "tmp"),
            "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C", "LC_ALL": "C",
            "PYTHONHASHSEED": "0", "PYTHONCOERCECLOCALE": "0", "PYTHONUTF8": "1"}

    def test_historical_nine_keys_unchanged(self) -> None:
        controller.execution_environment(self.environment, self.root, actual=False)

    def test_darwin_exact_public_formula_registered(self) -> None:
        with patch.object(sys, "platform", "darwin"):
            self.environment["__CF_USER_TEXT_ENCODING"] = controller.darwin_text_encoding()
            self.assertEqual(self.environment["__CF_USER_TEXT_ENCODING"], f"0x{os.getuid():X}:0x0:0x0")
            controller.execution_environment(self.environment, self.root, actual=False)

    def test_wrong_encoding_value_refused(self) -> None:
        with patch.object(sys, "platform", "darwin"):
            self.environment["__CF_USER_TEXT_ENCODING"] = f"0x{os.getuid():X}:0:0"
            with self.assertRaisesRegex(ValueError, "^RegisteredDarwinStartupEnvironmentRequired$"):
                controller.execution_environment(self.environment, self.root, actual=False)

    def test_foreign_platform_cf_refused(self) -> None:
        self.environment["__CF_USER_TEXT_ENCODING"] = f"0x{os.getuid():X}:0x0:0x0"
        with patch.object(sys, "platform", "linux"):
            with self.assertRaisesRegex(ValueError, "^DarwinStartupEnvironmentPlatformRequired$"):
                controller.execution_environment(self.environment, self.root, actual=False)

    def test_unknown_registered_field_refused(self) -> None:
        self.environment["UNREGISTERED_FIELD"] = "not-authority"
        with self.assertRaisesRegex(ValueError, "^ClosedExecutionEnvironmentRequired$"):
            controller.execution_environment(self.environment, self.root, actual=False)

    def test_actual_exact_tenth_field_matches(self) -> None:
        with patch.object(sys, "platform", "darwin"):
            self.environment["__CF_USER_TEXT_ENCODING"] = controller.darwin_text_encoding()
            with patch.dict(os.environ, self.environment, clear=True):
                controller.execution_environment(self.environment, self.root, actual=True)

    def test_actual_unregistered_extra_still_refused(self) -> None:
        with patch.object(sys, "platform", "darwin"):
            self.environment["__CF_USER_TEXT_ENCODING"] = controller.darwin_text_encoding()
            actual = dict(self.environment, UNKNOWN_ACTUAL_ONLY="not-authority")
            with patch.dict(os.environ, actual, clear=True):
                with self.assertRaisesRegex(ValueError, "^InheritedExecutionEnvironmentMismatch$"):
                    controller.execution_environment(self.environment, self.root, actual=True)


if __name__ == "__main__":
    unittest.main()
