"""Exact identity JSON transport; no SDK or live SQLite owner."""

import copy
import json
import subprocess
import unittest

from durable_update_snapshot import transport_record
from test_durable_update_snapshot import SnapshotTests
from benchmark_test_executables import node_executable


class TransportTests(unittest.TestCase):
    def roundtrip(self, record):
        result = subprocess.run(
            [node_executable(), "-e", "let s='';process.stdin.on('data',c=>s+=c);process.stdin.on('end',()=>process.stdout.write(JSON.stringify(JSON.parse(s))));"],
            input=json.dumps(record).encode(), capture_output=True, timeout=5, check=True,
        )
        return json.loads(result.stdout)

    def test_large_nested_identity_roundtrip_preserves_other_fields(self):
        original = {"source_before": {"device": 2**54 + 1, "inode": 2**60 + 3,
                    "mtime_ns": 1791298499534928400, "ctime_ns": 1791298499534928401,
                    "size": 28672}, "decoder": {"inputs": [{"inode": 2**60 + 9}],
                    "sequence": 40, "anchor_sequence": 37, "journal_records": 3,
                    "state": {"text": "Unicode Ω\r\n", "provenance": {"revision": "38"}}}}
        preserved = copy.deepcopy(original)
        encoded = transport_record(original)
        self.assertEqual(original, preserved)
        self.assertEqual(self.roundtrip(encoded), encoded)
        self.assertEqual(encoded["source_before"]["mtime_ns"], "1791298499534928400")
        self.assertEqual(encoded["source_before"]["size"], 28672)
        self.assertEqual(encoded["decoder"]["sequence"], 40)
        self.assertEqual(encoded["decoder"]["state"], original["decoder"]["state"])

    def test_identity_non_integer_refused(self):
        for name in ("device", "inode", "mtime_ns", "ctime_ns"):
            for value in (True, False, 1.5, "01", "1", None):
                with self.subTest(name=name, value=value):
                    with self.assertRaisesRegex(ValueError, "IdentityIntegerRequired"):
                        transport_record({"nested": [{name: value}]})

    def test_actual_closed_snapshot_saved_returned_and_node_values_equal(self):
        fixture = SnapshotTests("test_closed_copy_and_exact_expectation_both_codecs")
        fixture.setUp()
        try:
            from test_store_state_evidence import create
            from durable_update_snapshot import snapshot
            create(fixture.database, fixture.state)
            config = fixture.config()
            returned = snapshot(config)
            saved = json.loads((fixture.root / "one/result.json").read_text())
            self.assertEqual(returned["status"], "verified-development-evidence")
            self.assertEqual(saved, returned)
            self.assertEqual(self.roundtrip(saved), returned)
            self.assertEqual(returned["identity_integer_encoding"], "decimal-string.v1")
            self.assertIs(type(returned["source_before"]["database"]["mtime_ns"]), str)
            self.assertIs(type(returned["decoder"]["sequence"]), int)
            self.assertTrue(returned["decoder"]["expected_state_matches"])
        finally:
            fixture.doCleanups()


if __name__ == "__main__":
    unittest.main()
