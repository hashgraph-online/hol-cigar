"""Refuse ambiguous offline maintenance proofs without running native processes."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

from store_maintenance_fixture import (
    inventory,
    request,
    validate_manifest,
    validate_reply,
)
from store_state_evidence import InvalidEvidence, sha


def receipt(result):
    return {"returncode": 0, "family_gone": True, "watchdog_error": None, "raw": result}


def success():
    return receipt(
        {
            "ok": True,
            "result": {
                "schema": "cigar.storage-maintenance.v1",
                "mode": "sqlite-rows.v1",
                "verified": True,
                "evidence_sha256": "a" * 64,
                "source_modified": False,
            },
        }
    )


class MaintenanceTests(unittest.TestCase):
    def test_success_requires_exact_mode_evidence_and_boolean_attestations(self):
        self.assertEqual(
            validate_reply(success(), None, "sqlite-rows.v1")["evidence_sha256"],
            "a" * 64,
        )
        for field, value in (
            ("mode", "sqlite-checkpoint.v1"),
            ("verified", 1),
            ("source_modified", 0),
            ("evidence_sha256", "A" * 64),
            ("evidence_sha256", "short"),
        ):
            proof = success()
            proof["raw"]["result"][field] = value
            with (
                self.subTest(field=field, value=value),
                self.assertRaises(InvalidEvidence),
            ):
                validate_reply(proof, None, "sqlite-rows.v1")

    def test_interrupted_or_retained_process_is_never_success(self):
        for field, value in (
            ("family_gone", False),
            ("family_gone", 1),
            ("watchdog_error", "deadline"),
            ("returncode", 1),
        ):
            proof = success()
            proof[field] = value
            with self.subTest(field=field), self.assertRaises(InvalidEvidence):
                validate_reply(proof, None, "sqlite-rows.v1")

    def test_refusal_requires_specific_code_and_no_automatic_retry(self):
        proof = receipt(
            {
                "ok": False,
                "error": "Integrity",
                "source_modified": False,
                "output_state": "unverified_possible",
                "retry": "reconcile_output",
            }
        )
        self.assertIsNone(validate_reply(proof, "Integrity", "sqlite-rows.v1"))
        for field, value in (
            ("error", "Unavailable"),
            ("ok", 0),
            ("source_modified", 0),
            ("retry", "retry"),
            ("output_state", "absent"),
        ):
            altered = copy.deepcopy(proof)
            altered["raw"][field] = value
            with self.subTest(field=field), self.assertRaises(InvalidEvidence):
                validate_reply(altered, "Integrity", "sqlite-rows.v1")

    def test_copy_requires_explicit_activation_and_retention_of_failures(self):
        proof = success()
        proof["raw"]["result"].update(
            activation="explicit",
            failed_output_policy="retain and reject until verified",
        )
        validate_reply(proof, None, "sqlite-rows.v1")
        for field in ("activation", "failed_output_policy"):
            altered = copy.deepcopy(proof)
            altered["raw"]["result"][field] = "automatic"
            with self.assertRaises(InvalidEvidence):
                validate_reply(altered, None, "sqlite-rows.v1")

    def test_manifest_detects_database_changes_wrong_domain_and_capability(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            database = directory / "broker.sqlite3"
            database.write_bytes(b"synthetic database byte witness")
            manifest = {
                "schema": "cigar.storage-backup.v1",
                "mode": "sqlite-rows.v1",
                "domain": "synthetic",
                "database_sha256": sha(database.read_bytes()),
                "evidence_sha256": "a" * 64,
                "required_capabilities": ["storage.sqlite-rows.v1"],
            }
            marker = directory / "manifest.json"
            marker.write_text(json.dumps(manifest))
            validate_manifest(directory, "sqlite-rows.v1", "synthetic", "a" * 64)
            for field, value in (
                ("domain", "wrong"),
                ("required_capabilities", []),
                ("evidence_sha256", "b" * 64),
                ("mode", "sqlite-checkpoint.v1"),
            ):
                marker.write_text(json.dumps({**manifest, field: value}))
                with self.subTest(field=field), self.assertRaises(InvalidEvidence):
                    validate_manifest(
                        directory, "sqlite-rows.v1", "synthetic", "a" * 64
                    )
            marker.write_text(json.dumps(manifest))
            database.write_bytes(b"changed")
            with self.assertRaises(InvalidEvidence):
                validate_manifest(directory, "sqlite-rows.v1", "synthetic", "a" * 64)

    def test_inventory_binds_empty_journal_and_refuses_aliases(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            (directory / "broker.sqlite3").write_bytes(b"synthetic")
            (directory / "broker.sqlite3-journal").write_bytes(b"")
            self.assertEqual(
                set(inventory(directory)), {"broker.sqlite3", "broker.sqlite3-journal"}
            )
            (directory / "alias").symlink_to(directory / "broker.sqlite3")
            with self.assertRaises(InvalidEvidence):
                inventory(directory)

    def test_requests_never_create_source_or_activate_destination(self):
        value = request(
            "backup",
            "synthetic",
            "sqlite-rows.v1",
            Path("/synthetic/source"),
            Path("/synthetic/destination"),
        )
        self.assertIs(value["source"]["create_directory"], False)
        self.assertIs(value["destination"]["create_directory"], True)
        self.assertNotIn("activation", value)
        self.assertIsNone(
            request("verify", "synthetic", "sqlite-rows.v1", Path("/synthetic/source"))[
                "destination"
            ]
        )


if __name__ == "__main__":
    unittest.main()
