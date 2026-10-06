"""Independent parser semantics and refusal checks, without SDK imports."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("reader", ROOT / "tools/installed_prov_reader.py")
assert spec and spec.loader
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)


class ReaderTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.actual = Path(self.temporary.name).resolve() / "actual.json"
        self.expected = ROOT / "sdk/fixtures/prov-v1-expected.json"
        self.actual.write_bytes(self.expected.read_bytes())

    def tearDown(self):
        self.temporary.cleanup()

    def test_full_shared_corpus_preserves_named_records_and_all_relation_classes(self):
        result = reader.evaluate(self.actual, self.expected)
        self.assertTrue(result["passed"])
        self.assertFalse(result["release_qualified"])
        self.assertGreater(result["cases"]["host_full"]["wasDerivedFrom"], 0)
        self.assertGreater(result["cases"]["context"]["used"], 0)
        self.assertGreater(result["cases"]["context"]["rdf_triples"], 0)

    def test_unknown_case_cannot_be_ignored(self):
        value = json.loads(self.actual.read_bytes())
        value["unreviewed"] = value["context"]
        self.actual.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "InvalidMappingCorpus"):
            reader.evaluate(self.actual, self.expected)

    def test_changed_rdf_literal_fails_the_exact_reviewed_mapping(self):
        value = json.loads(self.actual.read_bytes())
        value["context"]["turtle"] += '\n<urn:unexpected> <urn:property> "different" .\n'
        self.actual.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "GoldenSerializationMismatch"):
            reader.evaluate(self.actual, self.expected)

    def test_missing_rdf_relation_is_detected_without_golden_comparison(self):
        item = json.loads(self.actual.read_bytes())["context"]
        item["turtle"] = "\n".join(line for line in item["turtle"].splitlines() if "prov:used" not in line)
        with self.assertRaisesRegex(ValueError, "MissingRdfRelation"):
            reader.parse_case(item)

    def test_duplicate_keys_refused(self):
        with self.assertRaisesRegex(ValueError, "DuplicateKey"):
            reader.decode('{"context":{},"context":{}}')

    def test_nonfinite_values_refused(self):
        with self.assertRaisesRegex(ValueError, "NonfiniteValue"):
            reader.decode('{"value":NaN}')

    def test_symlink_input_refused(self):
        alias = self.actual.parent / "alias.json"
        alias.symlink_to(self.actual)
        with self.assertRaisesRegex(ValueError, "NoncanonicalInput"):
            reader.evaluate(alias, self.expected)


if __name__ == "__main__":
    unittest.main()
