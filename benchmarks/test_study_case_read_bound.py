"""Actual private-file case bound regression; no workload or authority effects."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any
import unittest
from unittest.mock import patch

import provider_study_ledger as pages
import provider_signed_bridge as bridge


class CaseReadBoundTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="cigar-case-read-bound-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(strict=True)
        self.root.chmod(0o700)

    def write(self, name: str, size: int) -> tuple[dict[str, Any], dict[str, Any]]:
        value = {"padding": "x" * (size - len(b'{"padding":""}'))}
        raw = json.dumps(value, separators=(",", ":")).encode("ascii")
        self.assertEqual(len(raw), size)
        path = self.root / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as output:
                self.assertEqual(output.write(raw), size)
        except BaseException:
            raise
        return {"path": str(path), "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest()}, value

    def test_actual_case_file_at_exact_bound_is_read(self) -> None:
        self.assertEqual(pages.CASE_CONFIG_LIMIT, 16 * 1024)
        pin, expected = self.write("case.json", pages.CASE_CONFIG_LIMIT)
        self.assertEqual(pages.read(pin, time.monotonic() + 5,
                                   maximum=pages.CASE_CONFIG_LIMIT, ordinary=True), expected)

    def test_oversize_case_refuses_before_any_open(self) -> None:
        pin, _ = self.write("oversize.json", pages.CASE_CONFIG_LIMIT + 1)
        with patch.object(os, "open") as opening:
            with self.assertRaisesRegex(ValueError, "^StudyPageInputBound$"):
                pages.read(pin, time.monotonic() + 5,
                           maximum=pages.CASE_CONFIG_LIMIT, ordinary=True)
            opening.assert_not_called()

    def test_legacy_limits_and_unsupported_profile_stay_closed(self) -> None:
        pin, expected = self.write("registration.json", bridge.LIMIT + 1)
        with self.assertRaisesRegex(ValueError, "^StudyPageInputBound$"):
            pages.read(pin, time.monotonic() + 5, ordinary=True)
        self.assertEqual(pages.read(pin, time.monotonic() + 5,
                                   maximum=pages.REGISTRATION_LIMIT, ordinary=True), expected)
        small, _ = self.write("small.json", 128)
        with patch.object(os, "open") as opening:
            with self.assertRaisesRegex(ValueError, "^StudyPageInputBound$"):
                pages.read(small, time.monotonic() + 5,
                           maximum=32 * 1024, ordinary=True)
            opening.assert_not_called()
