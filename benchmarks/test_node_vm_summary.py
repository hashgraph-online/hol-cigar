"""Own-child target constraints and bounded OS-helper failure dispositions."""

from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from node_vm_summary import VMMAP, OwnedVmSampler, bounded_command, summary_pid


class VmSummaryTests(unittest.TestCase):
    def vmmap_fixture(self, directory):
        if sys.platform == "darwin":
            return VMMAP
        utility = Path(directory) / "vmmap"
        utility.write_bytes(b"synthetic vmmap for mocked captures")
        self.enterContext(patch("node_vm_summary.VMMAP", utility))
        return utility

    def test_summary_header_identity_not_arbitrary_pid_text(self):
        self.assertEqual(summary_pid(b"Process:         node [123]\n"), 123)
        self.assertIsNone(summary_pid(b"Parent Process: python [123]\n"))
        self.assertIsNone(summary_pid(b"Process: node [123] trailing\n"))

    def test_output_budget_and_timeout_kill_only_new_helper(self):
        status, code, output = bounded_command(
            [sys.executable, "-c", "print('x'*4096)"], limit=128
        )
        self.assertEqual(status, "output-limit")
        self.assertEqual(len(output), 128)
        self.assertIsNotNone(code)
        status, code, output = bounded_command(
            [sys.executable, "-c", "import time; time.sleep(1)"], timeout=0.05
        )
        self.assertEqual(status, "timeout")
        self.assertIsNotNone(code)

    def test_nonzero_helper_is_not_success(self):
        status, code, output = bounded_command(
            [sys.executable, "-c", "raise SystemExit(7)"]
        )
        self.assertEqual((status, code, output), ("nonzero", 7, b""))

    def test_foreign_resource_pid_refused_before_vmmap(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch("node_vm_summary.birth_identity", return_value="a" * 64),
        ):
            child = SimpleNamespace(pid=123, poll=lambda: None)
            self.vmmap_fixture(temporary)
            sampler = OwnedVmSampler(child, Path(temporary) / "vm")
            with patch("node_vm_summary.bounded_command") as command:
                self.assertEqual(
                    sampler.capture("initial", 999, 0)["status"], "identity-unavailable"
                )
                command.assert_not_called()
            with self.assertRaises(ValueError):
                sampler.capture("initial", 123, 0)

    def test_changed_birth_refused_and_raw_own_summary_preserved(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch(
                "node_vm_summary.birth_identity",
                side_effect=["a" * 64, "a" * 64, "b" * 64],
            ),
        ):
            child = SimpleNamespace(pid=123, poll=lambda: None)
            utility = self.vmmap_fixture(temporary)
            sampler = OwnedVmSampler(child, Path(temporary) / "vm")
            with patch(
                "node_vm_summary.bounded_command",
                return_value=("ok", 0, b"Process: node [123]\n"),
            ) as command:
                result = sampler.capture("hot", 123, 120)
                self.assertEqual(result["status"], "identity-changed")
                command.assert_called_once_with([str(utility), "-summary", "123"])
                self.assertEqual(
                    (sampler.directory / "hot.txt").read_bytes(),
                    b"Process: node [123]\n",
                )
                self.assertFalse(result["release_qualified"])

    def test_existing_destination_and_unregistered_points_refused(self):
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch("node_vm_summary.birth_identity", return_value="a" * 64),
        ):
            child = SimpleNamespace(pid=123, poll=lambda: None)
            self.vmmap_fixture(temporary)
            with self.assertRaises(ValueError):
                OwnedVmSampler(child, Path(temporary))
            sampler = OwnedVmSampler(child, Path(temporary) / "vm")
            with self.assertRaises(ValueError):
                sampler.capture("private-region-content", 123, 0)


if __name__ == "__main__":
    unittest.main()
