"""Real private paged metadata refusals, no signer or process authority fixtures."""
from __future__ import annotations

from pathlib import Path
import time
from typing import Any
import unittest

import provider_signed_bridge as bridge
import provider_study_ledger as pages
import provider_study_protocol_replay as archived
import test_provider_study_ledger as metadata


class StudyProtocolReplayBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        # Composition avoids discovering the twelve existing storage methods again.
        self.base = metadata.StudyPagedLedgerTests("test_exact_registered_runtime_allowances")
        self.base._testMethodName = self._testMethodName
        self.addCleanup(self.base.doCleanups)
        self.base.setUp()
        self.writer = self.base.writer()
        self.base.begin(self.writer)
        failed = self.base.record(self.writer, "actor", 0, released=False)
        started = time.monotonic_ns()
        failed["request"].update(started_ns=str(started), expiry_ns=str(started + 5_000_000_000))
        failed["primary"] = "ValueError:MetadataOriginalActorRefused"
        self.window = pages.publish(self.writer.root / "failed-actor.json", failed, self.base.end)
        self.writer.append(failed, self.window, self.base.end)
        self.root_pin = self.base.finish(self.writer)
        self.case_body: dict[str, Any] = {
            "schema": "cigar.controller-study-case-ledger.v1", "registration": self.base.registration,
            "plan": self.writer.plan_pin, "index": 0,
            "case": self.writer.plan["cases"][0]["case"], "windows": [self.window],
            "acceptance_enabled": False}
        self.program = bridge.binding(Path(bridge.__file__).resolve().with_name("provider_recorded_verify.mjs"),
                                      bridge.caller_deadline(None))
        self.archive = self.base.root / "signature-refusal"

    def replay(self, case_pin: dict[str, Any]) -> dict[str, Any]:
        # The runtime descriptor is deliberately metadata-only and names no file.
        # These exact refusals occur before any capsule execution, not simulated crypto.
        return archived.replay_case(ledger_pin=self.root_pin, case_ledger_pin=case_pin,
            registration=self.base.registration, node=self.base.runtime, program=self.program,
            archive=self.archive, timeout_seconds=300)

    def test_failed_actor_case_retains_refusal_without_verifier_or_positive_completion(self) -> None:
        case_pin = pages.publish(self.base.root / "case-ledger.json", self.case_body, self.base.end)
        with self.assertRaisesRegex(ValueError, "^StudyReleasedActorAndSignatureRequired$") as caught:
            self.replay(case_pin)
        self.assertFalse((self.archive / "completion.json").exists())
        failure_pin = getattr(caught.exception, "study_signature_failure")
        failure = pages.read(failure_pin, self.base.end)
        self.assertEqual(failure["primary_class"], "ValueError")
        self.assertEqual(failure["completed"], [])
        self.assertEqual(failure["failed_windows"], [self.window])
        self.assertIsNone(failure["failed_original"])
        self.assertFalse(failure["acceptance_authenticated"])
        self.assertFalse(failure["numeric_acceptance"])
        self.assertFalse(failure["release_qualified"])
        self.assertEqual(list(self.archive.glob("window-*")), [])

    def test_coherently_pinned_foreign_case_is_refused_before_archive_or_verifier(self) -> None:
        # New private bytes and a matching fresh hash reach the cross-page join,
        # rather than merely failing an unchanged outer descriptor checksum.
        substituted = dict(self.case_body, index=1, case=self.writer.plan["cases"][1]["case"])
        case_pin = pages.publish(self.base.root / "foreign-case-ledger.json", substituted, self.base.end)
        self.assertEqual(pages.read(case_pin, self.base.end), substituted)
        with self.assertRaisesRegex(ValueError, "^StudyStreamedCaseLedgerJoin$"):
            self.replay(case_pin)
        self.assertFalse(self.archive.exists())


if __name__ == "__main__":
    unittest.main()
