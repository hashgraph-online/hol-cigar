"""Real ordinary-receipt boundaries; no process or acceptance authority."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import time
from typing import Any
import unittest
from unittest.mock import patch

import durable_acceptance_controller as controller


class NativeOrdinaryReceiptBoundaryQualification(unittest.TestCase):
    def setUp(self) -> None:
        records = os.environ.get("CIGAR_PROVIDER_BRIDGE_RECORDS")
        if records:
            parent = Path(records).resolve(strict=True)
            self.root = Path(tempfile.mkdtemp(prefix=self._testMethodName + "-", dir=parent)).resolve(strict=True)
        else:
            temporary = tempfile.TemporaryDirectory(prefix="native-receipt-boundary-")
            self.addCleanup(temporary.cleanup)
            self.root = Path(temporary.name).resolve(strict=True)
        self.root.chmod(0o700)
        self.path = self.root / "ordinary.json"
        self.body = b'{"acceptance_authenticated":false,"numeric_acceptance":false,"release_qualified":false}\n'
        self.create(self.path, self.body)

    def create(self, path: Path, body: bytes, mode: int = 0o600) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "wb") as stream:
            stream.write(body)
        path.chmod(mode)

    def read(self) -> tuple[dict[str, Any], dict[str, Any]]:
        return controller.native_ordinary_receipt(self.path, time.monotonic() + 5)

    def positive(self, mode: int) -> None:
        self.path.chmod(mode)
        pin, value = self.read()
        self.assertEqual(pin, {"path": str(self.path), "bytes": len(self.body),
                               "sha256": hashlib.sha256(self.body).hexdigest()})
        self.assertEqual(value, {"acceptance_authenticated": False, "numeric_acceptance": False,
                                 "release_qualified": False})
        self.assertEqual(self.path.read_bytes(), self.body)

    def test_actual_private_600_receipt(self) -> None:
        self.positive(0o600)

    def test_actual_public_644_receipt(self) -> None:
        self.positive(0o644)

    def test_actual_oversized_file_refused_before_read(self) -> None:
        self.path.write_bytes(b"x" * (64 * 1024 + 1))
        calls = 0
        original = os.read

        def observed(fd: int, count: int) -> bytes:
            nonlocal calls
            calls += 1
            return original(fd, count)

        with patch.object(os, "read", observed):
            with self.assertRaisesRegex(ValueError, "^NativeOrdinaryReceiptRequired$"):
                self.read()
        self.assertEqual(calls, 0)

    def test_actual_file_symlink_refused(self) -> None:
        link = self.root / "link.json"
        link.symlink_to(self.path)
        with self.assertRaises(OSError):
            controller.native_ordinary_receipt(link, time.monotonic() + 5)
        self.assertEqual(self.path.read_bytes(), self.body)

    def test_actual_parent_symlink_refused(self) -> None:
        directory = self.root / "private"
        directory.mkdir(mode=0o700)
        self.create(directory / "receipt.json", self.body)
        link = self.root / "linked-parent"
        link.symlink_to(directory, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "^NativeReceiptPrivateParentRequired$"):
            controller.native_ordinary_receipt(link / "receipt.json", time.monotonic() + 5)

    def test_actual_writable_mode_refused(self) -> None:
        self.path.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "^NativeOrdinaryReceiptRequired$"):
            self.read()

    def test_actual_duplicate_fields_refused(self) -> None:
        self.path.write_bytes(b'{"value":1,"value":2}\n')
        with self.assertRaisesRegex(ValueError, "^DuplicateBindingField$"):
            self.read()

    def test_actual_nonfinite_json_refused(self) -> None:
        self.path.write_bytes(b'{"value":NaN}\n')
        with self.assertRaisesRegex(ValueError, "^NonfiniteBinding$"):
            self.read()

    def test_actual_expired_deadline_before_open(self) -> None:
        calls = 0
        original = os.open

        def observed(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
            nonlocal calls
            calls += 1
            return original(path, flags, mode, dir_fd=dir_fd)

        with patch.object(os, "open", observed):
            with self.assertRaisesRegex(ValueError, "^InventoryDeadline$"):
                controller.native_ordinary_receipt(self.path, time.monotonic() - 1)
        self.assertEqual(calls, 0)

    def test_actual_path_replaced_during_original_fd_read(self) -> None:
        replacement = self.root / "replacement.json"
        self.create(replacement, self.body)
        original = os.read
        changed = False

        def replace_after_read(fd: int, count: int) -> bytes:
            nonlocal changed
            chunk = original(fd, count)
            if not changed:
                changed = True
                os.replace(replacement, self.path)
            return chunk

        with patch.object(os, "read", replace_after_read):
            with self.assertRaisesRegex(ValueError, "^NativeReceiptReadDrift$"):
                self.read()
        self.assertTrue(changed)
        self.assertEqual(self.path.read_bytes(), self.body)

    def test_actual_growth_during_read_refused_at_bound(self) -> None:
        original = os.read
        changed = False
        observed_bytes = 0

        def grow_after_read(fd: int, count: int) -> bytes:
            nonlocal changed, observed_bytes
            chunk = original(fd, count)
            observed_bytes += len(chunk)
            if not changed:
                changed = True
                with self.path.open("ab") as stream:
                    stream.write(b"x" * (64 * 1024 + 1))
            return chunk

        with patch.object(os, "read", grow_after_read):
            with self.assertRaisesRegex(ValueError, "^NativeReceiptSizeBound$"):
                self.read()
        self.assertTrue(changed)
        self.assertEqual(observed_bytes, 64 * 1024 + 1)

    def test_actual_parent_mode_drift_during_read_refused(self) -> None:
        original = os.read
        changed = False

        def change_parent_after_read(fd: int, count: int) -> bytes:
            nonlocal changed
            chunk = original(fd, count)
            if not changed:
                changed = True
                self.root.chmod(0o755)
            return chunk

        try:
            with patch.object(os, "read", change_parent_after_read):
                with self.assertRaisesRegex(ValueError, "^NativeReceiptParentDrift$"):
                    self.read()
        finally:
            self.root.chmod(0o700)
        self.assertTrue(changed)


if __name__ == "__main__":
    unittest.main()
