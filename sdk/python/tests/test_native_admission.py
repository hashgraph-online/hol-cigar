"""Ordinary metadata regressions; no native worker or admission authority."""
from __future__ import annotations

import unittest

import cigar_sdk.native_admission as admission


class NativeAdmissionMetadataTests(unittest.TestCase):
    def test_unicode_ascii_canonical_value_roundtrip(self) -> None:
        value = {"z": "/tmp/路径", "a": "café 🦀"}
        expected = b'{"a":"caf\\u00e9 \\ud83e\\udd80","z":"/tmp/\\u8def\\u5f84"}\n'
        self.assertEqual(admission.canonical(value), expected)
        self.assertEqual(admission.decode(expected), value)

    def test_duplicate_and_nonfinite_native_wire_refused(self) -> None:
        for body in (b'{"pid":1,"pid":2}\n', b'{"pid":NaN}\n'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                admission.decode_wire(body)
