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


class FreshExecutionEnvironmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.private_directory = self.root / "private"
        self.temporary_directory = self.root / "temporary"
        self.private_directory.mkdir(mode=0o700)
        self.temporary_directory.mkdir(mode=0o700)

    def environment(self) -> dict[str, str]:
        return controller.fresh_execution_environment(self.private_directory, self.temporary_directory, self.root)

    def test_fresh_linux_factory_has_explicit_version_and_no_home(self) -> None:
        with patch.object(sys, "platform", "linux"):
            value = self.environment()
            self.assertEqual(value["CIGAR_STUDY_ENVIRONMENT_PROFILE"], "cigar.owned-execution-environment.v2")
            self.assertNotIn("HOME", value)
            self.assertNotIn("USERPROFILE", value)
            self.assertNotIn("__CF_USER_TEXT_ENCODING", value)
            controller.execution_environment(value, self.root, actual=False)

    def test_fresh_darwin_factory_binds_exact_public_startup_value(self) -> None:
        with patch.object(sys, "platform", "darwin"):
            value = self.environment()
            self.assertEqual(value["__CF_USER_TEXT_ENCODING"], f"0x{os.getuid():X}:0x0:0x0")
            controller.execution_environment(value, self.root, actual=False)

    def test_unknown_version_and_missing_profile_cannot_fall_back(self) -> None:
        value = self.environment()
        with self.assertRaisesRegex(ValueError, "^FreshExecutionEnvironmentVersionRequired$"):
            controller.execution_environment({**value, "CIGAR_STUDY_ENVIRONMENT_PROFILE": "unknown"}, self.root, actual=False)
        del value["CIGAR_STUDY_ENVIRONMENT_PROFILE"]
        with self.assertRaisesRegex(ValueError, "^ClosedExecutionEnvironmentRequired$"):
            controller.execution_environment(value, self.root, actual=False)

    def test_home_userprofile_and_unregistered_keys_are_refused(self) -> None:
        for key in ("HOME", "USERPROFILE", "UNREGISTERED"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "^ClosedExecutionEnvironmentRequired$"):
                controller.execution_environment({**self.environment(), key: str(self.private_directory)}, self.root, actual=False)

    def test_nonstring_empty_nul_and_oversized_values_are_refused(self) -> None:
        for bad in (False, "", "a\x00b", "a" * 4097):
            with self.subTest(bad_type=type(bad).__name__), self.assertRaisesRegex(ValueError, "^BoundedExecutionEnvironmentRequired$"):
                controller.execution_environment({**self.environment(), "PATH": bad}, self.root, actual=False)

    def test_deterministic_values_stay_required(self) -> None:
        for key, bad in (("PATH", "/unregistered"), ("LANG", "changed"), ("LC_ALL", "changed"),
                         ("PYTHONCOERCECLOCALE", "1"), ("PYTHONUTF8", "0"),
                         ("PYTHONHASHSEED", "1"), ("PYTHONDONTWRITEBYTECODE", "0")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "^RegisteredDeterministicEnvironmentRequired$"):
                controller.execution_environment({**self.environment(), key: bad}, self.root, actual=False)

    def test_each_private_directory_must_be_below_artifact_root(self) -> None:
        for key in ("CIGAR_STUDY_PRIVATE_DIRECTORY", "TMPDIR"):
            for invalid in (self.root, self.root.parent):
                with self.subTest(key=key, invalid=str(invalid)), self.assertRaisesRegex(ValueError, "^PrivateExecutionEnvironmentDirectoryRequired$"):
                    controller.execution_environment({**self.environment(), key: str(invalid)}, self.root, actual=False)

    def test_relative_and_symlinked_private_paths_are_refused(self) -> None:
        alias = self.root / "alias"
        alias.symlink_to(self.private_directory, target_is_directory=True)
        for invalid in (Path("private"), alias):
            with self.subTest(invalid=str(invalid)), self.assertRaisesRegex(ValueError, "^CanonicalInputRequired$"):
                controller.fresh_execution_environment(invalid, self.temporary_directory, self.root)

    def test_owner_and_mode_drift_are_refused_on_fresh_admission(self) -> None:
        with patch.object(sys, "platform", "linux"):
            value = self.environment()
        original_uid = os.getuid()
        with patch.object(os, "getuid", return_value=original_uid + 1):
            with self.assertRaisesRegex(ValueError, "^OwnedPrivateExecutionEnvironmentDirectoryRequired$"):
                controller.execution_environment(value, self.root, actual=False)
        self.private_directory.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "^OwnedPrivateExecutionEnvironmentDirectoryRequired$"):
            controller.execution_environment(value, self.root, actual=False)

    def test_both_directory_modes_are_checked(self) -> None:
        for directory in (self.private_directory, self.temporary_directory):
            with self.subTest(directory=directory.name):
                directory.chmod(0o755)
                with self.assertRaisesRegex(ValueError, "^OwnedPrivateExecutionEnvironmentDirectoryRequired$"):
                    self.environment()
                directory.chmod(0o700)

    def test_actual_environment_must_match_complete_fresh_record(self) -> None:
        value = self.environment()
        with patch.dict(os.environ, value, clear=True):
            controller.execution_environment(value, self.root, actual=True)
        with patch.dict(os.environ, {**value, "UNKNOWN_ACTUAL_ONLY": "not-authority"}, clear=True):
            with self.assertRaisesRegex(ValueError, "^InheritedExecutionEnvironmentMismatch$"):
                controller.execution_environment(value, self.root, actual=True)

    def test_fresh_cf_value_and_platform_are_not_interchangeable(self) -> None:
        with patch.object(sys, "platform", "darwin"):
            value = self.environment()
            with self.assertRaisesRegex(ValueError, "^RegisteredDarwinStartupEnvironmentRequired$"):
                controller.execution_environment({**value, "__CF_USER_TEXT_ENCODING": "invalid"}, self.root, actual=False)
        with patch.object(sys, "platform", "linux"):
            with self.assertRaisesRegex(ValueError, "^DarwinStartupEnvironmentPlatformRequired$"):
                controller.execution_environment(value, self.root, actual=False)

    def test_factory_rejects_unsupported_platform(self) -> None:
        with patch.object(sys, "platform", "win32"):
            with self.assertRaisesRegex(ValueError, "^FreshExecutionEnvironmentPlatformRequired$"):
                self.environment()


if __name__ == "__main__":
    unittest.main()
