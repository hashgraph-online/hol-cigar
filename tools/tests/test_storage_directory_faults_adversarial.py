"""Independent directory-sync ledger admission; no native worker launches."""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import storage_directory_faults as directory  # noqa: E402

PROFILES = (
    "control", "pre-parent-directory", "post-parent-directory",
    "pre-store-directory", "post-store-directory",
    "pre-maintenance-directory", "post-maintenance-directory",
)
STAGES = ("parent-directory", "store-directory", "maintenance-directory")


def witness(profile: str, stage: str) -> dict[str, object]:
    target = profile != "control" and profile.removeprefix("pre-").removeprefix("post-") == stage
    pre = target and profile.startswith("pre-")
    return {"schema": "cigar.directory-sync-witness.v1", "profile": profile, "stage": stage,
            "call_index": 1, "original_called": not pre, "original_ok": None if pre else True,
            "modeled_error": target, "physical_power_loss": False}


class DirectoryWitnessAdversarialTests(unittest.TestCase):
    def rejected(self, profile: str, stage: str, value: object) -> None:
        with self.assertRaises(ValueError):
            directory.validate_directory_witness(profile, stage, value)

    def test_all_registered_positive_stage_and_profile_controls(self) -> None:
        self.assertEqual(tuple(directory.PROFILES), PROFILES)
        for profile in PROFILES:
            for stage in STAGES:
                with self.subTest(profile=profile, stage=stage):
                    directory.validate_directory_witness(profile, stage, witness(profile, stage))

    def test_exact_object_fields_and_schema_are_required(self) -> None:
        profile, stage = "post-store-directory", "store-directory"
        good = witness(profile, stage)
        for key in good:
            bad = deepcopy(good)
            del bad[key]
            with self.subTest(missing=key):
                self.rejected(profile, stage, bad)
        for value in (None, [], True, 1, "ok", {**good, "extra": 1}, {**good, "schema": "cigar.directory-sync-witness.v2"}):
            self.rejected(profile, stage, value)

    def test_counts_require_exact_positive_unsigned_integers(self) -> None:
        profile, stage = "post-store-directory", "store-directory"
        good = witness(profile, stage)
        for value in (True, False, 0, -1, 1.0, "1", None, 2**64):
            with self.subTest(value=value):
                self.rejected(profile, stage, {**good, "call_index": value})
        for value in (1, 2**64 - 1):
            directory.validate_directory_witness(profile, stage, {**good, "call_index": value})

    def test_boolean_fields_cannot_accept_integer_or_string_aliases(self) -> None:
        profile, stage = "post-store-directory", "store-directory"
        good = witness(profile, stage)
        for field in ("original_called", "original_ok", "modeled_error", "physical_power_loss"):
            for value in (0, 1, 0.0, 1.0, "true", "false", [], {}):
                with self.subTest(field=field, value=value):
                    self.rejected(profile, stage, {**good, field: value})
        for field in ("original_called", "modeled_error", "physical_power_loss"):
            self.rejected(profile, stage, {**good, field: None})

    def test_pre_error_cannot_claim_an_original_sync(self) -> None:
        for stage in STAGES:
            profile = "pre-" + stage
            good = witness(profile, stage)
            for change in ({"original_called": True}, {"original_ok": True}, {"original_ok": False}, {"modeled_error": False}):
                with self.subTest(stage=stage, change=change):
                    self.rejected(profile, stage, {**good, **change})

    def test_post_error_requires_successful_unchanged_original_sync(self) -> None:
        for stage in STAGES:
            profile = "post-" + stage
            good = witness(profile, stage)
            for change in ({"original_called": False}, {"original_ok": None}, {"modeled_error": False}):
                with self.subTest(stage=stage, change=change):
                    self.rejected(profile, stage, {**good, **change})
            with self.assertRaisesRegex(ValueError, "OriginalDirectorySyncFailed"):
                directory.validate_directory_witness(profile, stage, {**good, "original_ok": False})

    def test_control_and_unselected_stages_cannot_invent_failures(self) -> None:
        for profile, stage in (("control", "store-directory"), ("pre-parent-directory", "store-directory"),
                               ("post-store-directory", "maintenance-directory")):
            good = witness(profile, stage)
            for change in ({"modeled_error": True}, {"original_called": False}, {"original_ok": None}, {"physical_power_loss": True}):
                with self.subTest(profile=profile, stage=stage, change=change):
                    self.rejected(profile, stage, {**good, **change})
            with self.assertRaisesRegex(ValueError, "OriginalDirectorySyncFailed"):
                directory.validate_directory_witness(profile, stage, {**good, "original_ok": False})

    def test_unknown_or_mismatched_stage_profile_and_labels_are_refused(self) -> None:
        profile, stage = "post-store-directory", "store-directory"
        good = witness(profile, stage)
        for value in ("post-xdelete", "pre-store", "", None, True, 1):
            self.rejected(value, stage, good)
        for value in ("store", "file-sync", "", None, True, 1):
            self.rejected(profile, value, good)
        for field, value in (("profile", "pre-store-directory"), ("stage", "parent-directory"),
                             ("profile", None), ("stage", 1), ("schema", True)):
            self.rejected(profile, stage, {**good, field: value})

    def test_registered_operation_controls_and_fault_prefixes_are_admitted(self) -> None:
        stages = {"new-init": STAGES[:2], "resume": STAGES[1:2], "backup": STAGES, "restore": STAGES}
        kinds = {"control": tuple(stages), "pre-parent-directory": ("new-init",),
                 "post-parent-directory": ("new-init",), "pre-store-directory": ("new-init", "resume"),
                 "post-store-directory": ("new-init", "resume"),
                 "pre-maintenance-directory": ("backup", "restore"),
                 "post-maintenance-directory": ("backup", "restore")}
        self.assertEqual(sum(len(value) for value in kinds.values()) * 4, 56)
        for profile, operations in kinds.items():
            self.assertEqual(directory.operation_kinds(profile), operations)
            for kind in operations:
                selected = stages[kind]
                if profile != "control":
                    target = profile.removeprefix("pre-").removeprefix("post-")
                    selected = selected[:selected.index(target) + 1]
                values = [{**witness(profile, stage), "call_index": i}
                          for i, stage in enumerate(selected, 1)]
                with self.subTest(profile=profile, kind=kind):
                    directory.validate_operation_ledger(profile, kind, values)

    def test_operation_ledger_rejects_missing_reordered_and_per_stage_counts(self) -> None:
        profile = "post-maintenance-directory"
        good = [{**witness(profile, stage), "call_index": i} for i, stage in enumerate(STAGES, 1)]
        directory.validate_operation_ledger(profile, "backup", good)
        bad_values = [None, {}, [], good[:-1], good + [good[-1]], list(reversed(good)),
                      [{**item, "call_index": 1} for item in good],
                      [good[0], good[1], {**good[2], "call_index": 4}],
                      [good[0], good[1], {**good[2], "modeled_error": False}],
                      [good[0], {**good[1], "modeled_error": True}, good[2]]]
        for values in bad_values:
            with self.subTest(values=values), self.assertRaises(ValueError):
                directory.validate_operation_ledger(profile, "backup", values)
        for kind in ("new-init", "resume", "migrate", "", None):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                directory.validate_operation_ledger(profile, kind, good)

    def test_operation_ledger_cannot_qualify_underlying_sync_failure_or_other_profile(self) -> None:
        good = [{**witness("control", stage), "call_index": i} for i, stage in enumerate(STAGES, 1)]
        directory.validate_operation_ledger("control", "restore", good)
        for index in range(len(good)):
            bad = deepcopy(good)
            bad[index]["original_ok"] = False
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "OriginalDirectorySyncFailed"):
                directory.validate_operation_ledger("control", "restore", bad)
        forged = deepcopy(good)
        forged[-1] = {**witness("post-maintenance-directory", "maintenance-directory"), "call_index": 3}
        with self.assertRaises(ValueError):
            directory.validate_operation_ledger("control", "restore", forged)


if __name__ == "__main__":
    unittest.main()
