"""Real streamed bytes with controlled process metadata; no authority fixture."""
from __future__ import annotations

from contextlib import ExitStack
import os
from pathlib import Path
import tempfile
import time
from typing import Any
import unittest
from unittest import mock

import provider_inventory as inventory
import provider_lineage as lineage
import provider_process as subject


class JointLineageObservationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.first = self.root / "executable-a"
        self.second = self.root / "executable-b"
        self.first.write_bytes(b"owned executable bytes\n")
        self.second.write_bytes(b"other owned executable bytes\n")
        self.paths = {101: self.first, 102: self.first}
        self.births = {101: "child-original-birth", 102: "parent-original-birth"}
        self.argv = {101: ["owned-child"], 102: ["owned-parent"]}
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        births = self.births

        class Process:
            def birth(self, pid: int) -> str:
                return births[pid]

        class Clock:
            def sample(self) -> dict[str, int]:
                now = time.monotonic_ns()
                return {"monotonic_ns": now, "monotonic_end_ns": now, "boot_time_ns": now}

        self.clock_type = Clock
        self.stack.enter_context(mock.patch.object(subject, "ProcessObserver", Process))
        self.stack.enter_context(mock.patch.object(subject, "ClockObserver", Clock))
        self.stack.enter_context(mock.patch.object(subject, "executable", side_effect=lambda pid: self.paths[pid]))
        self.stack.enter_context(mock.patch.object(subject, "command", side_effect=lambda pid: list(self.argv[pid])))
        self.stack.enter_context(mock.patch.object(subject, "sysctl_name", return_value=b"12345678-1234-1234-1234-123456789abc"))
        self.original_hash = inventory.file_hash

    def observe(self, end: float | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        return subject.observe_pair(101, 102, original_deadline=end)

    def test_matching_pair_reads_once_but_every_call_is_fresh(self) -> None:
        with mock.patch.object(inventory, "file_hash", wraps=self.original_hash) as hashed:
            child, parent = self.observe()
            self.assertEqual(child["executable"], parent["executable"])
            self.assertIsNot(child["executable"], parent["executable"])
            self.assertEqual(hashed.call_count, 1)
            self.observe()
            self.assertEqual(hashed.call_count, 2)

    def test_distinct_paths_and_inodes_each_read_full_bytes(self) -> None:
        self.paths[102] = self.second
        with mock.patch.object(inventory, "file_hash", wraps=self.original_hash) as hashed:
            child, parent = self.observe()
            self.assertEqual(hashed.call_count, 2)
            self.assertNotEqual(child["executable"], parent["executable"])
            self.assertEqual(parent["executable"]["bytes"], self.second.stat().st_size)

    def test_distinct_canonical_hardlink_paths_do_not_share(self) -> None:
        alias = self.root / "hardlink"
        os.link(self.first, alias)
        self.paths[102] = alias
        with mock.patch.object(inventory, "file_hash", wraps=self.original_hash) as hashed:
            child, parent = self.observe()
            self.assertEqual(hashed.call_count, 2)
            self.assertEqual(child["executable"]["sha256"], parent["executable"]["sha256"])
            self.assertNotEqual(child["executable"]["path"], parent["executable"]["path"])

    def test_in_place_drift_after_streamed_read_is_refused(self) -> None:
        def changed(fd: int, maximum: int, end: float) -> tuple[int, str]:
            result = self.original_hash(fd, maximum, end)
            self.first.write_bytes(b"changed bytes after original read\n")
            return result
        with mock.patch.object(inventory, "file_hash", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "^ObservedExecutableReadDrift$"):
                self.observe()

    def test_parent_path_replacement_during_child_read_is_refused(self) -> None:
        self.paths[102] = self.second
        def changed(fd: int, maximum: int, end: float) -> tuple[int, str]:
            result = self.original_hash(fd, maximum, end)
            replacement = self.root / "replacement"
            replacement.write_bytes(b"replacement inode\n")
            os.replace(replacement, self.second)
            return result
        with mock.patch.object(inventory, "file_hash", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "^ObservedExecutable(?:Read|Path)Drift$"):
                self.observe()

    def test_parent_argv_drift_during_read_is_refused(self) -> None:
        def changed(fd: int, maximum: int, end: float) -> tuple[int, str]:
            result = self.original_hash(fd, maximum, end)
            self.argv[102] = ["different-parent-argv"]
            return result
        with mock.patch.object(inventory, "file_hash", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "^ProcessObservationDrift$"):
                self.observe()

    def test_parent_birth_drift_during_read_is_refused(self) -> None:
        def changed(fd: int, maximum: int, end: float) -> tuple[int, str]:
            result = self.original_hash(fd, maximum, end)
            self.births[102] = "reused-parent-pid"
            return result
        with mock.patch.object(inventory, "file_hash", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "^ProcessObservationDrift$"):
                self.observe()

    def test_child_rechecked_after_parent_clock_and_observation(self) -> None:
        calls = 0
        def sample() -> dict[str, int]:
            nonlocal calls
            calls += 1
            if calls == 2:
                self.births[101] = "child-changed-after-first-observation"
            now = time.monotonic_ns()
            return {"monotonic_ns": now, "monotonic_end_ns": now, "boot_time_ns": now}
        with mock.patch.object(self.clock_type, "sample", side_effect=sample):
            with self.assertRaisesRegex(ValueError, "^ProcessObservationDrift$"):
                self.observe()

    def test_exact_original_end_reaches_every_fresh_read(self) -> None:
        self.paths[102] = self.second
        end = time.monotonic() + 1
        with mock.patch.object(inventory, "file_hash", wraps=self.original_hash) as hashed:
            self.observe(end)
            self.assertEqual(hashed.call_count, 2)
            self.assertTrue(all(call.args[2] == end for call in hashed.call_args_list))

    def test_expired_end_refuses_before_any_executable_read(self) -> None:
        with mock.patch.object(inventory, "file_hash", wraps=self.original_hash) as hashed:
            with self.assertRaisesRegex(ValueError, "^InventoryDeadline$"):
                self.observe(time.monotonic() - 1)
            self.assertEqual(hashed.call_count, 0)

    def test_expiration_after_shared_read_refuses_without_new_window(self) -> None:
        end = time.monotonic() + 1
        def expired(fd: int, maximum: int, original_end: float) -> tuple[int, str]:
            self.assertEqual(original_end, end)
            result = self.original_hash(fd, maximum, original_end)
            self.stack.enter_context(mock.patch.object(time, "monotonic", return_value=end))
            return result
        with mock.patch.object(inventory, "file_hash", side_effect=expired) as hashed:
            with self.assertRaisesRegex(ValueError, "^InventoryDeadline$"):
                self.observe(end)
            self.assertEqual(hashed.call_count, 1)

    def test_expiration_at_parent_clock_refuses_final_joint_release(self) -> None:
        end = time.monotonic() + 1
        calls = 0
        def sample() -> dict[str, int]:
            nonlocal calls
            calls += 1
            if calls == 2:
                self.stack.enter_context(mock.patch.object(time, "monotonic", return_value=end))
            now = time.monotonic_ns()
            return {"monotonic_ns": now, "monotonic_end_ns": now, "boot_time_ns": now}
        with mock.patch.object(self.clock_type, "sample", side_effect=sample):
            with self.assertRaisesRegex(ValueError, "^InventoryDeadline$"):
                self.observe(end)
            self.assertEqual(calls, 2)

    def test_original_read_failure_preserved_and_both_fds_closed(self) -> None:
        failure = OSError("controlled-original-read-failure")
        original_close = os.close
        with mock.patch.object(inventory, "file_hash", side_effect=failure):
            with mock.patch.object(os, "close", wraps=original_close) as closed:
                with self.assertRaises(OSError) as raised:
                    self.observe()
                self.assertIs(raised.exception, failure)
                self.assertEqual(closed.call_count, 2)

    def test_actual_lineage_calls_one_joint_pair_and_checks_parent(self) -> None:
        with mock.patch.object(lineage, "parent_pid", return_value=102):
            with mock.patch.object(subject, "observe_pair", wraps=subject.observe_pair) as pair:
                result = lineage.observe_lineage(101, 102, original_deadline=time.monotonic()+1)
                self.assertEqual(pair.call_count, 1)
                self.assertEqual(result["kernel_parent_pid"], 102)
                self.assertEqual(result["child"]["birth"], self.births[101])
                self.assertFalse(result["acceptance_enabled"])


if __name__ == "__main__":
    unittest.main()
