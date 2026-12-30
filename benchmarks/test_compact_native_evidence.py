"""Synthetic native-frame comparisons; no executed worker or VACUUM claims."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import compact_copy_evidence as subject
import store_state_evidence as store
import test_compact_copy_evidence as fixture
import test_store_state_evidence as state_fixture


def prepared_native(directory, version=1):
    """Derive synthetic frames from literal independent fixture proofs."""
    request = fixture.prepared(directory, version)
    cli = request["inputs"].pop("cli_report")
    result = json.loads(Path(cli["path"]).read_bytes())["result"]
    report = directory / "compact-native.json"
    fixture.private_write(report, fixture.wire({"ok": True, "result": result}))
    request.update(schema="cigar.compact-copy-native-evidence-request.v2",
                   input_profile="owned-closed-native-copies.v2")
    request["inputs"]["native_report"] = {"path": str(report), "identity": fixture.identity(report)}
    return request


def replace_report(request, frame):
    """Reseal only a synthetic outer container, never a decoded SQL proof."""
    descriptor = request["inputs"]["native_report"]
    path = Path(descriptor["path"])
    path.write_bytes(fixture.wire(frame))
    descriptor["identity"] = fixture.identity(path)


class NativeCompactEvidenceTests(unittest.TestCase):
    def test_both_codecs_compare_raw_native_frames_without_operation_claims(self):
        for version in (1, 3):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                request = prepared_native(Path(directory).resolve(), version)
                result = subject.verify(request)
                self.assertEqual(result["schema"], "cigar.compact-copy-native-evidence.v2")
                self.assertEqual(result["source"]["typed_cells"], result["output"]["typed_cells"])
                self.assertEqual(set(result["inputs"]),
                                 {"source", "output", "expected", "manifest", "native_report"})
                for field in ("compaction_performed_verified", "historical_source_unchanged_verified",
                              "worker_stopped_is_os_proof", "native_runtime_parity_qualified",
                              "quiescence_authenticated", "publisher_authenticated",
                              "physical_io_verified", "acceptance_qualified", "release_qualified"):
                    self.assertIs(result[field], False)

    def test_mixed_request_versions_refuse_before_content_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            request = prepared_native(Path(directory).resolve())
            for field, value in (("schema", "cigar.compact-copy-evidence-request.v1"),
                                 ("input_profile", "owned-closed-copies.v1")):
                changed = deepcopy(request)
                changed[field] = value
                with self.subTest(field=field), patch.object(
                        subject, "read_bound", side_effect=AssertionError("no content reads")):
                    with self.assertRaisesRegex(store.InvalidEvidence, "EvidenceRequestProfile"):
                        subject.verify(changed)

    def test_cli_wrapper_cannot_be_relabelled_as_native_frame(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            request = prepared_native(root)
            replace_report(request, json.loads((root / "compact-cli.json").read_bytes()))
            with patch.object(subject, "database", side_effect=AssertionError("no SQL reads")):
                with self.assertRaises(store.InvalidEvidence):
                    subject.verify(request)

    def test_native_frame_cannot_be_relabelled_as_legacy_cli_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            request = fixture.prepared(root)
            descriptor = request["inputs"]["cli_report"]
            path = Path(descriptor["path"])
            result = json.loads(path.read_bytes())["result"]
            path.write_bytes(fixture.wire({"ok": True, "result": result}))
            descriptor["identity"] = fixture.identity(path)
            with patch.object(subject, "database", side_effect=AssertionError("no SQL reads")):
                with self.assertRaises(store.InvalidEvidence):
                    subject.verify(request)

    def test_native_envelope_has_no_truthiness_or_error_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            request = prepared_native(Path(directory).resolve())
            original = json.loads(Path(request["inputs"]["native_report"]["path"]).read_bytes())
            bad_frames = [{**original, "ok": 1}, {**original, "ok": "true"},
                          {**original, "ok": False}, {**original, "error": "Unavailable"},
                          {"ok": False, "error": "Persistence", "source_modified": False,
                           "output_state": "unverified_possible", "retry": "reconcile_output"}]
            for index, frame in enumerate(bad_frames):
                with self.subTest(index=index):
                    replace_report(request, frame)
                    with patch.object(subject, "database", side_effect=AssertionError("no SQL reads")):
                        with self.assertRaises(store.InvalidEvidence):
                            subject.verify(request)

    def test_native_inner_proof_still_requires_closed_plain_typed_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            request = prepared_native(Path(directory).resolve())
            original = json.loads(Path(request["inputs"]["native_report"]["path"]).read_bytes())
            for field, value in (("cell_count", True), ("page_size", 4096.0),
                                 ("source_modified", True), ("activation", "automatic"),
                                 ("output_freelist_count", 1), ("extra", "ignored")):
                with self.subTest(field=field):
                    frame = deepcopy(original)
                    frame["result"][field] = value
                    replace_report(request, frame)
                    with self.assertRaises(store.InvalidEvidence):
                        subject.verify(request)

    def test_resealed_native_proof_cannot_hide_false_cells_or_page_statistics(self):
        for version in (1, 3):
            for field in ("full_cells_sha256", "source_page_count"):
                with self.subTest(version=version, field=field), tempfile.TemporaryDirectory() as directory:
                    request = prepared_native(Path(directory).resolve(), version)
                    frame = json.loads(Path(request["inputs"]["native_report"]["path"]).read_bytes())
                    if field == "full_cells_sha256":
                        frame["result"][field] = "f" * 64
                        code = "ReportedTypedCellProof"
                    else:
                        frame["result"][field] += 1
                        frame["result"]["source_file_bytes"] += 4096
                        code = "ReportedPageStatistics"
                    replace_report(request, frame)
                    with self.assertRaisesRegex(store.InvalidEvidence, code):
                        subject.verify(request)

    def test_normalized_equivalence_does_not_hide_changed_raw_capture_clock(self):
        for version in (1, 3):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                request = prepared_native(Path(directory).resolve(), version)
                descriptor = request["inputs"]["output"]
                output = Path(descriptor["path"])
                output.unlink()
                state = state_fixture.fixture()
                state["captured_at_ms"] += 1
                state_fixture.create(output, state, version)
                output.chmod(0o600)
                descriptor["identity"] = fixture.identity(output)
                frame = json.loads(Path(request["inputs"]["native_report"]["path"]).read_bytes())
                frame["result"]["output_database_sha256"] = descriptor["identity"]["sha256"]
                replace_report(request, frame)
                manifest = request["inputs"]["manifest"]
                path = Path(manifest["path"])
                value = json.loads(path.read_bytes())
                value["database_sha256"] = descriptor["identity"]["sha256"]
                path.write_bytes(fixture.wire(value))
                manifest["identity"] = fixture.identity(path)
                with self.assertRaisesRegex(store.InvalidEvidence, "UnnormalizedTypedCellMismatch"):
                    subject.verify(request)

    def test_same_bytes_new_native_report_inode_refuses_before_content_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            request = prepared_native(root)
            report = Path(request["inputs"]["native_report"]["path"])
            replacement = root / "replacement.json"
            fixture.private_write(replacement, report.read_bytes())
            replacement.replace(report)
            with patch.object(subject, "read_bound", side_effect=AssertionError("no content reads")):
                with self.assertRaisesRegex(store.InvalidEvidence, "VisibleRegisteredIdentityMismatch"):
                    subject.verify(request)

    def test_native_cli_publishes_private_result_once_and_preserves_original(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            request = prepared_native(root, 3)
            path, result = root / "compact-request.json", root / "comparison.json"
            fixture.private_write(path, fixture.wire(request))
            with patch.object(subject.sys, "argv", ["compact_copy_evidence.py", str(path), str(result)]):
                self.assertEqual(subject.main(), 0)
                original = result.read_bytes()
                self.assertEqual(json.loads(original)["schema"], "cigar.compact-copy-native-evidence.v2")
                self.assertEqual(result.stat().st_mode & 0o777, 0o600)
                self.assertEqual(subject.main(), 1)
                self.assertEqual(result.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
