"""Actual original pre-input disposal; no signature, SDK or acceptance claim."""
from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path
import signal
import tempfile
import threading
from typing import Any
import unittest
from unittest.mock import patch

from benchmark_test_executables import kernel_python_executable
import durable_update_ownership as ownership


class PreWorkDisposalTests(unittest.TestCase):
    def setUp(self) -> None:
        retained = os.environ.get("CIGAR_PROVIDER_BRIDGE_RECORDS")
        if retained:
            self.root = Path(retained) / self._testMethodName
            self.root.mkdir(mode=0o700)
        else:
            temporary = tempfile.TemporaryDirectory(prefix="cigar-pre-work-disposal-")
            self.addCleanup(temporary.cleanup)
            self.root = Path(temporary.name).resolve()
        self.marker = self.root / "unreleased-work"
        self.birth: dict[str, Any] | None = None

    def run_denied(self, *, malformed: bool) -> dict[str, Any]:
        def refuse(birth: dict[str, Any], deadline: float) -> dict[str, Any]:
            self.birth = birth
            # A synthetic refusal exercises ownership only, never authentication.
            if malformed:
                return {"invalid": "not-a-role-proof"}
            raise ValueError("SyntheticAdmissionWithheld")
        program = "import sys,pathlib; sys.stdin.buffer.read(); pathlib.Path(sys.argv[1]).write_text('work')"
        return ownership.run_actor([kernel_python_executable(), "-I", "-B", "-c", program, str(self.marker)],
            b"unreleased", self.root, timeout=30, stdout_limit=65536, stderr_limit=65536, before_work=refuse)

    def assert_disposal(self, result: dict[str, Any]) -> None:
        self.assertIsNotNone(self.birth)
        assert self.birth is not None
        receipt = result["pre_work_disposal"]
        self.assertTrue(receipt["complete"], result)
        self.assertEqual(receipt["supervisor_pid"], self.birth["supervisor_pid"])
        self.assertEqual(receipt["cleanup_pgid"], self.birth["launch_group"])
        self.assertEqual(receipt["supervisor_returncode"], -signal.SIGKILL)
        self.assertTrue(receipt["reservation_checked_before_signal"])
        self.assertTrue(receipt["group_signal_sent"])
        self.assertEqual(receipt["started_threads"], 0)
        self.assertTrue(all(receipt["pipes_closed"].values()))
        self.assertTrue(all(receipt["output_files_closed"].values()))
        self.assertFalse(receipt["input_delivered"])
        self.assertFalse(receipt["unread_pipe_output_qualified"])
        self.assertFalse(result["complete"])
        self.assertFalse(result["cleanup_complete"])
        self.assertFalse(result["reader_complete"])
        self.assertFalse(result["writer_complete"])
        self.assertNotIn("work_released_ns", result)
        self.assertFalse(self.marker.exists())
        self.assertEqual(json.loads((self.root / "actor-ownership.json").read_bytes()), result)

    def test_actual_hook_refusal_disposes_original_without_qualifying_case(self) -> None:
        result = self.run_denied(malformed=False)
        self.assertIn("SyntheticAdmissionWithheld", result["primary_error"])
        self.assert_disposal(result)

    def test_actual_malformed_proof_disposes_original_without_input(self) -> None:
        result = self.run_denied(malformed=True)
        self.assertIn("RetainedOriginalRoleProofRequired", result["primary_error"])
        self.assert_disposal(result)

    def test_actual_optin_thread_start_refusal_never_qualifies_zero_io_disposal(self) -> None:
        # This exercises the trusted hook's descriptor shape, not signed authority.
        proof = self.root / "ownership-only-hook-shape"
        proof.write_bytes(b"synthetic ownership fixture, never signed admission")
        proof.chmod(0o600)
        pin = {"path": str(proof), "bytes": proof.stat().st_size,
               "sha256": hashlib.sha256(proof.read_bytes()).hexdigest()}
        def shape_only(birth: dict[str, Any], deadline: float) -> dict[str, Any]:
            self.birth = birth
            return pin
        program = "import sys,pathlib; sys.stdin.buffer.read(); pathlib.Path(sys.argv[1]).write_text('work')"
        with patch.object(threading.Thread, "start", side_effect=RuntimeError("SyntheticOptinThreadStartRefusal")):
            result = ownership.run_actor([kernel_python_executable(), "-I", "-B", "-c", program, str(self.marker)],
                b"unreleased", self.root, timeout=30, stdout_limit=65536, stderr_limit=65536,
                before_work=shape_only)
        self.assertIsNotNone(self.birth)
        self.assertEqual(result["work_admission"], pin)
        self.assertIn("SyntheticOptinThreadStartRefusal", result["primary_error"])
        self.assertEqual(result["started_threads"], 0)
        self.assertEqual(result["supervisor_returncode"], -signal.SIGKILL)
        self.assertTrue(result["reservation_checked_before_signal"])
        self.assertTrue(result["group_signal_sent"])
        self.assertNotIn("pre_work_disposal", result)
        self.assertNotIn("work_released_ns", result)
        self.assertFalse(result["cleanup_complete"])
        self.assertFalse(result["complete"])
        self.assertFalse(result["release_qualified"])
        self.assertFalse(self.marker.exists())
        self.assertEqual(json.loads((self.root / "actor-ownership.json").read_bytes()), result)
