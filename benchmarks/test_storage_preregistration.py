"""Storage compatibility metadata boundary; no native/SDK launch or authority."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import durable_acceptance_controller as controller
from durable_acceptance_storage_budget import (
    ORIGINAL_DATABASE_OVERHEAD_BYTES,
    ORIGINAL_DEFAULT_CHECKPOINT_BYTES,
    validate_original_storage_budget,
)


class StoragePreregistrationTests(unittest.TestCase):
    def test_exact_native_minimum_and_one_byte_below(self) -> None:
        minimum = 2 * ORIGINAL_DEFAULT_CHECKPOINT_BYTES + ORIGINAL_DATABASE_OVERHEAD_BYTES
        with self.assertRaisesRegex(ValueError, "^OriginalCheckpointDatabaseCompatibilityRequired$"):
            validate_original_storage_budget(minimum - 1, ORIGINAL_DEFAULT_CHECKPOINT_BYTES)
        validate_original_storage_budget(minimum, ORIGINAL_DEFAULT_CHECKPOINT_BYTES)

    def test_invalid_scalar_and_study_upper_bound_refused(self) -> None:
        for value in (True, 4095, 1024 ** 3 + 1):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "^BoundedStudyDatabaseRequired$"):
                    validate_original_storage_budget(value, ORIGINAL_DEFAULT_CHECKPOINT_BYTES)

    def test_unregistered_smaller_checkpoint_cannot_hide_incompatible_call(self) -> None:
        for value in (True, 1024, ORIGINAL_DEFAULT_CHECKPOINT_BYTES - 1,
                      ORIGINAL_DEFAULT_CHECKPOINT_BYTES + 1):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "^OriginalNativeDefaultCheckpointRequired$"):
                    validate_original_storage_budget(1024 ** 3, value)

    def test_actual_specification_refused_before_dependency_reads_or_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            specification = root / "specification.json"
            # Deliberately nonexistent downstream inputs prove the budget guard
            # runs first, without mocking constructors or granting any actor.
            value: dict[str, object] = {"mode": "development", "prepared": None, "bindings": None,
                     "host_evidence": None, "artifact_evidence": None, "observer": None,
                     "pressure": None, "artifact_volume": None, "store_max_database_bytes": 1024 * 1024,
                     "environment": {}}
            body = (json.dumps(value, sort_keys=True) + "\n").encode()
            specification.write_bytes(body)
            before = hashlib.sha256(body).hexdigest()
            output = root / "never-created-registration"
            with self.assertRaisesRegex(ValueError, "^OriginalCheckpointDatabaseCompatibilityRequired$"):
                controller.prepare_execution(specification, output,
                                             original_checkpoint_bytes=ORIGINAL_DEFAULT_CHECKPOINT_BYTES)
            self.assertFalse(output.exists())
            self.assertEqual(hashlib.sha256(specification.read_bytes()).hexdigest(), before)
            self.assertEqual(sorted(path.name for path in root.iterdir()), ["specification.json"])


if __name__ == "__main__":
    unittest.main()
