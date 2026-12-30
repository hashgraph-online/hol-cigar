"""Independent rejection cases for modeled callback-delegation evidence."""
from __future__ import annotations

import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import storage_io_fault_after as after  # noqa: E402


def prefix() -> dict[str, object]:
    return {"kind": "prefix-write", "requested_bytes": 512, "delegated_bytes": 256,
            "original_offset": 4096, "original_sync_flags": 0,
            "delegated_result": 0, "returned_error": 778}


def synced() -> dict[str, object]:
    return {"kind": "sync-then-error", "requested_bytes": 0, "delegated_bytes": 0,
            "original_offset": 0, "original_sync_flags": 3,
            "delegated_result": 0, "returned_error": 1034}


class DelegationEvidenceTests(unittest.TestCase):
    def test_registered_positive_controls_are_admitted(self) -> None:
        after.validate_delegation("control", None)
        for profile in ("partial-journal-write", "partial-database-write"):
            after.validate_delegation(profile, prefix())
            after.validate_delegation(profile, {**prefix(), "requested_bytes": 511, "delegated_bytes": 255,
                                                "original_offset": 2**63 - 1 - 511})
        for profile in ("post-journal-sync", "post-database-sync"):
            for flags in (2, 3, 18, 19):
                after.validate_delegation(profile, {**synced(), "original_sync_flags": flags})

    def test_callback_return_must_prove_original_success(self) -> None:
        for profile, witness in (("partial-journal-write", prefix()), ("post-database-sync", synced())):
            for code in (1, 5, 10, 778, 1034, -1):
                with self.subTest(profile=profile, delegated_result=code):
                    with self.assertRaisesRegex(ValueError, "SuccessfulOriginalCallbackRequired"):
                        after.validate_delegation(profile, {**witness, "delegated_result": code})

    def test_primitive_types_and_exact_record_are_required(self) -> None:
        for profile, witness in (("partial-database-write", prefix()), ("post-journal-sync", synced())):
            for field in witness.keys() - {"kind"}:
                for forged in (True, False, 0.0, "0", None):
                    with self.subTest(profile=profile, field=field, forged=forged):
                        with self.assertRaisesRegex(ValueError, "PrimitiveDelegationIntegersRequired"):
                            after.validate_delegation(profile, {**witness, field: forged})
            for field in witness:
                with self.subTest(profile=profile, missing=field):
                    with self.assertRaisesRegex(ValueError, "ExactDelegationWitnessRequired"):
                        after.validate_delegation(profile, {name: value for name, value in witness.items() if name != field})
            for forged in (None, True, 0):
                with self.subTest(profile=profile, kind=forged):
                    with self.assertRaisesRegex(ValueError, "PrimitiveDelegationIntegersRequired"):
                        after.validate_delegation(profile, {**witness, "kind": forged})
            with self.assertRaisesRegex(ValueError, "ExactDelegationWitnessRequired"):
                after.validate_delegation(profile, {**witness, "physical_bytes_written": 256})

    def test_partial_write_cannot_claim_full_or_wrong_prefix(self) -> None:
        for field, values in {
            "requested_bytes": (-1, 0, 1, 2**31),
            "delegated_bytes": (-1, 0, 255, 257, 512),
            "original_offset": (-1, 2**63),
            "original_sync_flags": (2, 3, 18),
            "returned_error": (0, 10, 1034),
            "kind": ("sync-then-error", "early-error"),
        }.items():
            for forged in values:
                with self.subTest(field=field, forged=forged):
                    with self.assertRaisesRegex(ValueError, "ExactEligiblePrefixThenIOERRRequired"):
                        after.validate_delegation("partial-database-write", {**prefix(), field: forged})

    def test_prefix_original_request_cannot_overflow_sqlite_signed_offset(self) -> None:
        for offset in (2**63 - 1, 2**63 - 256):
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(ValueError, "ExactEligiblePrefixThenIOERRRequired"):
                    after.validate_delegation("partial-journal-write", {**prefix(), "original_offset": offset})

    def test_post_sync_requires_original_flags_and_fsync_error(self) -> None:
        for field, values in {
            "requested_bytes": (-1, 1, 512),
            "delegated_bytes": (-1, 1, 256),
            "original_offset": (-1, 1),
            "original_sync_flags": (-1, 0, 1, 4, 16, 17, 20, 2**31),
            "returned_error": (0, 10, 778),
            "kind": ("prefix-write", "early-error"),
        }.items():
            for forged in values:
                with self.subTest(field=field, forged=forged):
                    with self.assertRaisesRegex(ValueError, "OriginalSyncFlagsThenIOERRRequired"):
                        after.validate_delegation("post-journal-sync", {**synced(), field: forged})

    def test_control_and_unknown_profile_cannot_smuggle_a_fault(self) -> None:
        with self.assertRaisesRegex(ValueError, "ControlMustNotInjectDelegation"):
            after.validate_delegation("control", prefix())
        for profile in ("journal-write", "post-commit-pre-emit-drop", "partial-temp-write", ""):
            with self.subTest(profile=profile):
                with self.assertRaisesRegex(ValueError, "UnregisteredDelegationProfile"):
                    after.validate_delegation(profile, prefix())


if __name__ == "__main__":
    unittest.main()
