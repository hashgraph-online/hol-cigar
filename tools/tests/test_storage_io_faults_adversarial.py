"""Independent negative controls for modeled SQLite fault evidence."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import storage_io_faults as faults  # noqa: E402


class FaultWitnessAdmissionTests(unittest.TestCase):
    def witness(self) -> dict:
        return {
            "codec": "rows", "phase": "journal-sync",
            "callback_order": ["journal-write", "database-write", "journal-sync", "database-sync"],
            "calls": [2, 0, 1, 0], "injected": 1, "commit_ok": False,
            "prior_version": "1", "recovered_version": "1", "fresh_epoch": True,
            "direct_core_test": True, "protocol_ack_witness": False, "physical_power_loss": False,
        }

    def parse(self, value: dict, codec: str = "rows", phase: str = "journal-sync") -> dict:
        return faults.parse_case("IO_FAULT_RESULT " + json.dumps(value), codec, phase)

    def refuse(self, value: dict, codec: str = "rows", phase: str = "journal-sync") -> None:
        with self.assertRaises((ValueError, TypeError, KeyError)):
            self.parse(value, codec, phase)

    def test_valid_direct_core_witness(self) -> None:
        self.assertEqual(self.parse(self.witness()), self.witness())

    def test_injection_requires_exact_integer(self) -> None:
        for value in (True, 1.0, "1"):
            with self.subTest(value=repr(value)):
                self.refuse(self.witness() | {"injected": value})

    def test_evidence_flags_require_exact_booleans(self) -> None:
        replacements = {
            "fresh_epoch": (1, "true"), "direct_core_test": (1, "true", False),
            "commit_ok": (0, None), "protocol_ack_witness": (0, None),
            "physical_power_loss": (0, None),
        }
        for key, values in replacements.items():
            for value in values:
                with self.subTest(key=key, value=repr(value)):
                    self.refuse(self.witness() | {key: value})

    def test_direct_core_and_callback_witnesses_required(self) -> None:
        for key in ("direct_core_test", "calls", "callback_order"):
            value = self.witness()
            del value[key]
            with self.subTest(key=key):
                self.refuse(value)

    def test_target_callback_must_have_executed(self) -> None:
        self.refuse(self.witness() | {"calls": [2, 0, 0, 0]})

    def test_callback_counters_require_four_nonnegative_integers(self) -> None:
        for calls in ([], [1, 0, 1], [1, 0, 1, 0, 0], [1, 0, True, 0],
                      [1, 0, -1, 0], [1, 0, 1.0, 0], "2010"):
            with self.subTest(calls=calls):
                self.refuse(self.witness() | {"calls": calls})

    def test_callback_classes_cannot_be_reordered(self) -> None:
        value = copy.deepcopy(self.witness())
        value["callback_order"][0], value["callback_order"][2] = (
            value["callback_order"][2], value["callback_order"][0]
        )
        self.refuse(value)

    def test_revisions_require_canonical_bounded_unsigned_decimal(self) -> None:
        for version in (-1, True, 1, "-1", "01", "1_0", "18446744073709551616"):
            with self.subTest(version=repr(version)):
                self.refuse(self.witness() | {"prior_version": version, "recovered_version": version})

    def test_unknown_phase_and_codec_cannot_self_authenticate(self) -> None:
        self.refuse(self.witness() | {"phase": "imaginary-sync"}, phase="imaginary-sync")
        self.refuse(self.witness() | {"codec": "imaginary-codec"}, codec="imaginary-codec")


if __name__ == "__main__":
    unittest.main()
