"""Fail-closed registration and witness controls without invoking SQLite."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
from typing import Any
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import storage_io_faults as faults  # noqa: E402


class WitnessTests(unittest.TestCase):
    def value(self) -> dict[str, Any]:
        return {"codec": "rows", "phase": "journal-sync", "injected": 1,
                "callback_order": faults.CALLBACKS, "calls": [2, 0, 1, 0], "direct_core_test": True,
                "commit_ok": False, "fresh_epoch": True, "protocol_ack_witness": False,
                "physical_power_loss": False, "prior_version": "1", "recovered_version": "1"}

    def log(self, value: dict[str, Any]) -> str:
        return "test fixture ...\nIO_FAULT_RESULT " + json.dumps(value) + "\nok\n"

    def test_matching_failure_witness(self) -> None:
        value = self.value()
        self.assertEqual(faults.parse_case(self.log(value), "rows", "journal-sync"), value)

    def test_success_control_requires_new_revision(self) -> None:
        value = self.value() | {"phase": "off", "injected": 0, "commit_ok": True, "recovered_version": "2"}
        faults.parse_case(self.log(value), "rows", "off")
        value["recovered_version"] = "1"
        with self.assertRaisesRegex(ValueError, "RecoveryState"):
            faults.parse_case(self.log(value), "rows", "off")

    def test_failure_cannot_claim_new_state(self) -> None:
        value = self.value() | {"recovered_version": "2"}
        with self.assertRaisesRegex(ValueError, "RecoveryState"):
            faults.parse_case(self.log(value), "rows", "journal-sync")

    def test_injection_missing_or_multiple_refused(self) -> None:
        for count in (0, 2):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "FaultOutcome"):
                faults.parse_case(self.log(self.value() | {"injected": count}), "rows", "journal-sync")

    def test_wrong_condition_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "CaseIdentity"):
            faults.parse_case(self.log(self.value()), "checkpoint", "journal-sync")

    def test_duplicate_or_missing_record_refused(self) -> None:
        for log in ("", self.log(self.value()) * 2):
            with self.assertRaisesRegex(ValueError, "ExactlyOneCaseWitnessRequired"):
                faults.parse_case(log, "rows", "journal-sync")

    def test_powerloss_ack_and_stale_epoch_claims_refused(self) -> None:
        for key in ("physical_power_loss", "protocol_ack_witness", "fresh_epoch"):
            value = copy.deepcopy(self.value())
            value[key] = not value[key]
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "OverclaimedWitness"):
                faults.parse_case(self.log(value), "rows", "journal-sync")


class RegistrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = Path(__file__).resolve().parents[2]

    def test_existing_output_refused_before_build(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "NewOutsideCheckoutOutputRequired"):
                faults.prepare(self.repo, Path(directory))

    def test_checkout_output_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "NewOutsideCheckoutOutputRequired"):
            faults.prepare(self.repo, self.repo / "not-created-storage-io-fault-study")

    def test_only_copied_test_build_changes(self) -> None:
        before = faults.inventory(self.repo)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "study"
            plan = faults.prepare(self.repo, output)
            self.assertEqual(plan["inputs"], before)
            self.assertEqual(plan["phases"], list(faults.PHASES))
            self.assertEqual(len(plan["codecs"]) * len(plan["phases"]), 10)
            self.assertFalse(plan["release_qualified"])
            production = (self.repo / "crates/cigar-context/src/worker.rs").read_text()
            copied = (output / "build/src/main.rs").read_text()
            self.assertEqual(copied, production + "\n#[cfg(test)]\nmod fault_vfs;\n")
            original = self.repo / "crates/cigar-context/src/broker_worker/persistence/sqlite/tests.rs"
            copied_tests = output / "build/src/broker_worker/persistence/sqlite/tests.rs"
            self.assertEqual(copied_tests.read_text(), original.read_text() + "\n" +
                             (self.repo / "tools/storage_io_fault_cases.rs").read_text())
            self.assertIn("publish = false", (output / "build/Cargo.toml").read_text())
            self.assertEqual(faults.inventory(self.repo), before)


if __name__ == "__main__":
    unittest.main()
