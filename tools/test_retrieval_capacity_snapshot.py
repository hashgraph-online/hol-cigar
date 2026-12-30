"""Actual filesystem publication races and refusal controls, without children."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from retrieval_capacity_snapshot import CONTROL_PUBLICATIONS, cell_bytes


class CapacitySnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="cigar-capacity-snapshot-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.device = self.root.stat().st_dev

    def publish_during_stat(self, pending: Path, destination: Path, *, symlink: bool = False):
        original = Path.lstat
        def racing(path: Path):
            if path == pending and pending.exists():
                if symlink:
                    destination.symlink_to(self.root / "payload.json")
                else:
                    os.link(pending, destination)
                pending.unlink()
            return original(path)
        return patch.object(Path, "lstat", racing)

    def test_each_real_link_unlink_publication_remains_accounted(self) -> None:
        for temporary_name, final_name in CONTROL_PUBLICATIONS.items():
            with self.subTest(temporary_name=temporary_name):
                pending = self.root / temporary_name
                final = self.root / final_name
                pending.write_bytes(b'{"actual":"complete control"}\n')
                info = pending.stat()
                lower = max(info.st_size, info.st_blocks * 512)
                with self.publish_during_stat(pending, final):
                    observed = cell_bytes(self.root, self.device)
                self.assertGreaterEqual(observed, lower)
                self.assertFalse(pending.exists())
                self.assertTrue(final.is_file())

    def test_coexisting_publication_names_are_conservatively_counted(self) -> None:
        pending = self.root / "guardian-terminal.json.pending"
        pending.write_bytes(b"complete\n")
        os.link(pending, self.root / "guardian-terminal.json")
        info = pending.stat()
        self.assertEqual(cell_bytes(self.root, self.device),
                         2 * max(info.st_size, info.st_blocks * 512))

    def test_unrelated_disappearing_file_is_not_ignored(self) -> None:
        unrelated = self.root / "raw.json"
        unrelated.write_bytes(b"{}\n")
        original = Path.lstat
        def disappearing(path: Path):
            if path == unrelated and unrelated.exists():
                unrelated.unlink()
            return original(path)
        with patch.object(Path, "lstat", disappearing), self.assertRaises(FileNotFoundError):
            cell_bytes(self.root, self.device)

    def test_missing_final_control_is_not_zero_bytes(self) -> None:
        pending = self.root / "guardian-terminal.json.pending"
        pending.write_bytes(b"{}\n")
        original = Path.lstat
        def disappearing(path: Path):
            if path == pending and pending.exists():
                pending.unlink()
            return original(path)
        with patch.object(Path, "lstat", disappearing), self.assertRaises(FileNotFoundError):
            cell_bytes(self.root, self.device)

    def test_substituted_final_symlink_refuses(self) -> None:
        (self.root / "payload.json").write_bytes(b"{}\n")
        pending = self.root / "guardian-terminal.json.pending"
        pending.write_bytes(b"{}\n")
        with self.publish_during_stat(pending, self.root / "guardian-terminal.json", symlink=True):
            with self.assertRaisesRegex(ValueError, "CellFileTypeChanged"):
                cell_bytes(self.root, self.device)

    def test_wrong_device_and_unexpected_directory_refuse(self) -> None:
        with self.assertRaisesRegex(ValueError, "CellVolumeChanged"):
            cell_bytes(self.root, self.device + 1)
        (self.root / "unexpected").mkdir()
        with self.assertRaisesRegex(ValueError, "UnexpectedCellDirectory"):
            cell_bytes(self.root, self.device)

    def test_artifact_symlink_and_membership_bound_refuse(self) -> None:
        artifacts = self.root / "artifacts"
        artifacts.mkdir()
        (self.root / "payload.json").write_bytes(b"{}\n")
        (artifacts / "events.jsonl").symlink_to(self.root / "payload.json")
        with self.assertRaisesRegex(ValueError, "ArtifactTypeChanged"):
            cell_bytes(self.root, self.device)


if __name__ == "__main__":
    unittest.main()
