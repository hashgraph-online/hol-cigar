"""Closed study ending metadata tests; no crypto/process qualification claim."""
from __future__ import annotations
import unittest
from typing import Any
from durable_acceptance_resources import STUDY_CLOSING_PROFILE, validate_protocol_ending


class StudyProtocolClosingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.item: dict[str, Any] = {"pid": 123, "birth_id": "a" * 64}
        self.row: dict[str, Any] = {"pid": 123, "role": "protocol-0", "birth_id": "a" * 64,
            "completion_profile": STUDY_CLOSING_PROFILE, "cleanup_deadline_ns": "6000000000"}

    def test_exact_original_birth_and_bounded_end(self) -> None:
        self.assertEqual(validate_protocol_ending(self.row, "protocol-0", self.item, 1000000000), self.row)

    def test_foreign_birth_or_pid_or_extra_field_refused(self) -> None:
        changes: tuple[dict[str, Any], ...] = ({"birth_id": "b" * 64}, {"pid": 124}, {"terminal": True})
        for change in changes:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "ProtocolClosingIdentityMismatch"):
                validate_protocol_ending({**self.row, **change}, "protocol-0", self.item, 1000000000)

    def test_expired_or_renewed_or_non_scalar_end_refused(self) -> None:
        for end in ("1000000000", "6000000001", 6000000000, "NaN"):
            with self.subTest(end=end), self.assertRaisesRegex(ValueError, "StudyProtocolClosingOriginalDeadline"):
                validate_protocol_ending({**self.row, "cleanup_deadline_ns": end}, "protocol-0", self.item, 1000000000)

    def test_legacy_and_compact_shapes_unchanged_unknown_profile_refused(self) -> None:
        ordinary = {"pid": 123, "role": "protocol-0"}
        compact = {**ordinary, "birth_id": "a" * 64, "completion_profile": "compact-copy-maintenance-resume.v4"}
        for row in (ordinary, compact):
            self.assertEqual(validate_protocol_ending(row, "protocol-0", self.item, 1000000000), row)
        with self.assertRaisesRegex(ValueError, "ProtocolClosingIdentityMismatch"):
            validate_protocol_ending({**compact, "completion_profile": "unknown"}, "protocol-0", self.item, 1000000000)
