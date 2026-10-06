"""Synthetic operation seam: verified copies cannot authorize a changed live output.

Native invocation/admission are mocked; closed SQLite comparison is real.
These cases provide no executed-worker, VACUUM or numerical acceptance evidence.
"""
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import compact_copy_evidence as comparison
import durable_acceptance_compaction as subject
import test_compact_copy_evidence as fixture


class ActivationEvidenceTests(unittest.TestCase):
    def scenario(self, root, version, mutate=None):
        """Keep original and retained roles separate through the actual verifier."""
        seed = root / "fixture"
        seed.mkdir(mode=0o700)
        prepared = fixture.prepared(seed, version)
        source = Path(prepared["inputs"]["source"]["path"]).parent
        destination, retained = root / "new-store", root / "retained"
        report = json.loads(Path(prepared["inputs"]["cli_report"]["path"]).read_bytes())["result"]
        marker = Path(prepared["inputs"]["manifest"]["path"]).read_bytes()
        specification = {"worker": {"path": "synthetic-unexecuted-worker"},
                         "timeout_seconds": 30, "max_checkpoint_bytes": 1024**2,
                         "max_cells": 100000, "max_proof_bytes": 1024**2,
                         "preflight_flag": "--broker-compact-capabilities-gated",
                         "copy_flag": "--broker-compact-copy-gated",
                         "completion_protocol": "owned-fd-release-byte.v1"}
        expected = json.loads(Path(prepared["inputs"]["expected"]["path"]).read_bytes())
        invoked, verified = [], []

        def fake_native(worker, flag, frame, directory, resources, **kwargs):
            # No executable, subprocess, gate or resource identity is manufactured.
            invoked.append(flag)
            directory.mkdir(mode=0o700)
            if flag == specification["preflight_flag"]:
                value = {"schema": "cigar.storage-compact-capabilities.v1",
                         "capability": "storage.compact-copy.v1", "supported": True}
            else:
                self.assertEqual(flag, specification["copy_flag"])
                request = json.loads(frame)
                self.assertEqual(request["source"]["directory"], str(source))
                self.assertEqual(request["destination"]["directory"], str(destination))
                self.assertIs(request["source"]["create_directory"], False)
                self.assertIs(request["destination"]["create_directory"], True)
                destination.mkdir(mode=0o700)
                shutil.copyfile(source / "broker.sqlite3", destination / "broker.sqlite3")
                (destination / "broker.sqlite3").chmod(0o600)
                fixture.private_write(destination / "manifest.json", marker)
                value = {"ok": True, "result": report}
            fixture.private_write(directory / "stdout", fixture.wire(value) + b"\n")
            return {"status": "mocked-native-seam", "native_execution_performed": False}

        def verify_copies(request, proof_directory):
            verified.append(request)
            result = comparison.verify(request)
            self.assertEqual(result["status"], "verified-closed-copy-evidence")
            if mutate is not None:
                mutate(source, destination)
            return result

        with patch.object(subject, "admit_compactor", return_value=specification), patch.object(
                subject, "invoke_native", side_effect=fake_native):
            try:
                result = subject.compact_closed(specification, source, destination, retained,
                                                expected, "fixture", prepared["mode"], 1024**2,
                                                object(), verify_copies)
            finally:
                self.assertEqual(invoked, [specification["preflight_flag"], specification["copy_flag"]])
                self.assertEqual(len(verified), 1)
        return result, retained

    def test_unchanged_originals_pass_both_codecs_without_implicit_activation(self):
        for version in (1, 3):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                result, retained = self.scenario(Path(directory).resolve(), version)
                self.assertEqual(result["status"], "verified-closed-before-activation")
                self.assertIs(result["activated"], False)
                self.assertEqual(json.loads((retained / "action.json").read_bytes())["status"],
                                 "verified-closed-before-activation")

    def test_original_target_database_drift_after_copy_verification_refuses(self):
        def mutate(source, destination):
            path = destination / "broker.sqlite3"
            path.write_bytes(path.read_bytes() + b"late original target drift")
        self.check_drift(mutate)

    def test_original_source_drift_after_copy_verification_refuses(self):
        def mutate(source, destination):
            path = source / "broker.sqlite3"
            path.write_bytes(path.read_bytes() + b"late original source drift")
        self.check_drift(mutate)

    def test_original_manifest_drift_after_copy_verification_refuses(self):
        def mutate(source, destination):
            path = destination / "manifest.json"
            value = json.loads(path.read_bytes())
            value["domain"] = "changed-after-verification"
            path.write_bytes(fixture.wire(value))
        self.check_drift(mutate)

    def test_same_bytes_replacement_inode_after_copy_verification_refuses(self):
        def mutate(source, destination):
            path = destination / "broker.sqlite3"
            replacement = destination / "replacement.sqlite3"
            fixture.private_write(replacement, path.read_bytes())
            replacement.replace(path)
        self.check_drift(mutate)

    def test_original_source_sidecar_created_during_verification_refuses(self):
        def mutate(source, destination):
            fixture.private_write(source / "broker.sqlite3-wal", b"late sidecar")
        self.check_drift(mutate)

    def test_original_target_sidecar_created_during_verification_refuses(self):
        def mutate(source, destination):
            fixture.private_write(destination / "broker.sqlite3-wal", b"late sidecar")
        self.check_drift(mutate)

    def check_drift(self, mutate):
        for version in (1, 3):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                with self.assertRaises(ValueError) as refusal:
                    self.scenario(root, version, mutate)
                witness = refusal.exception.compaction_witness
                self.assertEqual(witness["status"], "error")
                self.assertIs(witness["activated"], False)
                retained = json.loads((root / "retained/action.json").read_bytes())
                self.assertEqual(retained["status"], "error")
                self.assertIs(retained["activated"], False)


if __name__ == "__main__":
    unittest.main()
