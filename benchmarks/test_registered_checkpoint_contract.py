"""File-backed contract boundaries, not native workload qualification."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import subprocess
from pathlib import Path
import tempfile
from typing import Any
import unittest

from durable_acceptance import binding, write
import durable_acceptance_controller as controller
import durable_acceptance_rules as rules
from durable_acceptance_checkpoint_contract import (
    CHECKPOINT_EXECUTION_SCHEMA, CHECKPOINT_SPECIFICATION_SCHEMA,
    manifest_storage_contract, storage_contract, storage_options,
)
from durable_acceptance_fixture import encoded
from durable_update_evidence import DURABILITY, first_variant, schedule


class RegisteredCheckpointContractTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def test_actual_v6_bootstrap_requires_bound_helper_before_contract(self) -> None:
        from benchmark_test_executables import kernel_python_executable, node_executable
        from durable_acceptance import MAX_RUNTIME_FILE
        from test_durable_acceptance_rules import ProspectiveRuleTests

        fixture = ProspectiveRuleTests()
        fixture.setUp()
        try:
            peer = Path(__file__).resolve().parent
            names = ("durable_acceptance_actor.mjs", "durable_acceptance_protocol.py",
                     "durable_acceptance_controller.py", "durable_acceptance_resources.py",
                     "durable_acceptance_rules.py", "durable_acceptance_checkpoint_contract.mjs")
            sources = [binding(peer / name) for name in names]
            runtime: dict[str, dict[str, dict[str, Any]]] = {
                "python": {"resolved": binding(Path(kernel_python_executable()), maximum=MAX_RUNTIME_FILE)},
                "node": {"resolved": binding(Path(node_executable()).resolve(), maximum=MAX_RUNTIME_FILE)},
            }
            fixture.prepared["sdk_runtime_inventory"] = {"variants": {}, "runtimes": runtime}
            prepared = write(fixture.root / "v6-prepared.json", fixture.prepared)
            manifest = fixture.execution()
            manifest.update(schema=CHECKPOINT_EXECUTION_SCHEMA, prepared=prepared, sources=sources,
                            inventory=fixture.prepared["sdk_runtime_inventory"],
                            store_max_database_bytes=67584, store_max_checkpoint_bytes=1024)
            contract = storage_contract(67584, 1024)
            manifest["analysis_rules"], manifest["analysis_rules_identity"] = rules.emit_rules(
                fixture.root / "v6-rules.json", prepared, fixture.prepared, sources,
                registered_storage=contract)
            good = write(fixture.root / "v6-registration.json", manifest)
            missing = {**manifest, "sources": sources[:-1]}
            missing["analysis_rules"], missing["analysis_rules_identity"] = rules.emit_rules(
                fixture.root / "v6-missing-rules.json", prepared, fixture.prepared, sources[:-1],
                registered_storage=contract)
            # Invalid storage too: helper-source refusal must precede helper evaluation.
            missing["store_max_checkpoint_bytes"] = 0
            missing_pin = write(fixture.root / "v6-missing-registration.json", missing)
            python = runtime["python"]["resolved"]
            envelope = {
                "schema": "cigar.acceptance-actor-envelope.v2", "execution_registration": good,
                "registered_case": fixture.prepared["cases"][0]["config"]["path"],
                "registered_case_binding": fixture.prepared["cases"][0]["config"],
                "output": str(fixture.root / "never-created-v6-actor"),
                "protocol_sha256": sources[1]["sha256"], "snapshot_python": python["path"],
            }
            data = {"envelope": envelope, "missing": missing_pin,
                    "args": ["--snapshot-bootstrap", python["path"], python["sha256"], str(python["bytes"])]}
            script = """import {validateBootstrap} from ACTOR;
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const data=JSON.parse(readFileSync(0,'utf8'));
assert.equal(validateBootstrap(data.envelope,data.args),data.envelope.snapshot_python);
assert.throws(()=>validateBootstrap({...data.envelope,execution_registration:data.missing},data.args),/ExecutingBootstrapSourceUnbound/);
console.log('registered-v6-bootstrap: ok');
""".replace("ACTOR", json.dumps((peer / "durable_acceptance_actor.mjs").as_uri()))
            result = subprocess.run([node_executable(), "--input-type=module", "-e", script],
                                    input=encoded(data), capture_output=True, timeout=15, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(result.stdout, b"registered-v6-bootstrap: ok\n")
            self.assertFalse(Path(envelope["output"]).exists())
        finally:
            fixture.doCleanups()

    def test_exact_native_minimum_and_scalar_bounds(self) -> None:
        for checkpoint in (1024, 1024**2, 512 * 1024**2 - 32768):
            minimum = 2 * checkpoint + 65536
            self.assertEqual(storage_contract(minimum, checkpoint)["max_checkpoint_bytes"], checkpoint)
            with self.assertRaisesRegex(ValueError, "RegisteredCheckpointDatabaseCompatibilityRequired"):
                storage_contract(minimum - 1, checkpoint)
        for value in (True, 1023, 512 * 1024**2 + 1, "1024", None):
            with self.assertRaisesRegex(ValueError, "RegisteredNativeCheckpointBoundRequired"):
                storage_contract(1024**3, value)
        for value in (True, 4095, 1024**3 + 1, "100000", None):
            with self.assertRaisesRegex(ValueError, "RegisteredNativeDatabaseBoundRequired"):
                storage_contract(value, 1024)

    def test_legacy_options_unchanged_and_mixed_override_refused(self) -> None:
        for schema in (rules.EXECUTION_SCHEMA, rules.STDIO_COMPACT_EXECUTION_SCHEMA):
            legacy = {"schema": schema, "store_max_database_bytes": 4096}
            self.assertIsNone(manifest_storage_contract(legacy))
            self.assertEqual(storage_options(legacy), {"max_database_bytes": 4096})
            with self.assertRaisesRegex(ValueError, "LegacyCheckpointOverrideRefused"):
                storage_options({**legacy, "store_max_checkpoint_bytes": 1024})
        value = {"schema": CHECKPOINT_EXECUTION_SCHEMA, "store_max_database_bytes": 67584,
                 "store_max_checkpoint_bytes": 1024}
        self.assertEqual(storage_options(value), {"max_database_bytes": 67584, "max_checkpoint_bytes": 1024})
        with self.assertRaisesRegex(ValueError, "RegisteredNativeCheckpointBoundRequired"):
            storage_options({"schema": CHECKPOINT_EXECUTION_SCHEMA, "store_max_database_bytes": 67584})

    def test_file_backed_full_order_rules_bind_both_bounds(self) -> None:
        source = self.root / "synthetic-source.py"
        source.write_bytes(b"# never executed\n")
        sources = [binding(source)]
        plan: dict[str, Any] = {
            "schema": "cigar.durable-update-plan.v1", "id": "checkpoint-contract",
            "purpose": "acceptance", "seed": 1501, "cohorts": 8,
            "document_counts": [100, 1000, 5000, 10000], "runtimes": ["python", "node"],
            "workloads": ["small-source", "one-percent"], "updates_per_phase": 12,
            "warmup_updates": 2, "min_reads_per_phase": 32, "durability": dict(DURABILITY),
            "environment_sha256": "f" * 64,
            "variants": {variant: {"worker_sha256": str(index) * 64,
                         "sdk_sha256": {"python": "a" * 64, "node": "b" * 64},
                         "store_mode": "sqlite-checkpoint.v1" if variant == "reference" else "sqlite-rows.v1"}
                         for index, variant in enumerate(("reference", "candidate"), 1)},
            "fixtures": {str(count): "c" * 64 for count in (100, 1000, 5000, 10000)},
        }
        cases = []
        for position, cell in enumerate(schedule(plan)):
            count, runtime, workload, cohort = cell
            first = first_variant(plan, cell)
            for variant in (first, "candidate" if first == "reference" else "reference"):
                name = f"{position:03d}-{count}-{runtime}-{workload}-{cohort}-{variant}"
                record = write(self.root / (name + ".json"), {"synthetic_case": name})
                cases.append({"name": name, "pair_position": position, "variant": variant, "config": record})
        prepared = {"reducer_plan": plan, "cases": cases, "sdk_runtime_inventory": {"variants": {}, "runtimes": {}}}
        prepared_pin = write(self.root / "prepared.json", prepared)
        contract = storage_contract(67584, 1024)
        legacy = rules.rule_body(prepared_pin, prepared, sources)
        registered = rules.rule_body(prepared_pin, prepared, sources, registered_storage=contract)
        self.assertEqual(registered["ordered_cases"], legacy["ordered_cases"])
        self.assertEqual(registered["rules"], legacy["rules"])
        self.assertEqual(registered["storage_contract"], contract)
        record, identity = rules.emit_rules(self.root / "rules.json", prepared_pin, prepared, sources,
                                            registered_storage=contract)
        manifest: dict[str, Any] = {"schema": CHECKPOINT_EXECUTION_SCHEMA, "prepared": prepared_pin, "sources": sources,
                    "store_max_database_bytes": 67584, "store_max_checkpoint_bytes": 1024,
                    "analysis_rules": record, "analysis_rules_identity": identity}
        self.assertEqual(rules.validate_rules(manifest, prepared), registered)
        for field in ("store_max_checkpoint_bytes", "store_max_database_bytes"):
            changed = deepcopy(manifest)
            changed[field] += 1
            expected = "RegisteredCheckpointDatabaseCompatibilityRequired" if field == "store_max_checkpoint_bytes" else "ProspectiveRulesContentMismatch"
            with self.assertRaisesRegex(ValueError, expected):
                rules.validate_rules(changed, prepared)
        tampered = deepcopy(registered)
        tampered["storage_contract"]["max_checkpoint_bytes"] = 2048
        path = Path(record["path"])
        path.write_bytes(encoded(tampered))
        manifest["analysis_rules"] = binding(path)
        manifest["analysis_rules_identity"] = rules.rule_identity(path)
        with self.assertRaisesRegex(ValueError, "ProspectiveRulesContentMismatch"):
            rules.validate_rules(manifest, prepared)

    def test_impossible_spec_refused_before_dependencies_or_output(self) -> None:
        spec: dict[str, Any] = {"schema": CHECKPOINT_SPECIFICATION_SCHEMA, "mode": "development",
            "prepared": {}, "bindings": {}, "host_evidence": {}, "artifact_evidence": {},
            "observer": {}, "pressure": {}, "artifact_volume": {}, "environment": {},
            "store_max_database_bytes": 67583, "store_max_checkpoint_bytes": 1024}
        path = self.root / "spec.json"
        path.write_bytes(encoded(spec))
        original = hashlib.sha256(path.read_bytes()).hexdigest()
        output = self.root / "not-created"
        with self.assertRaisesRegex(ValueError, "RegisteredCheckpointDatabaseCompatibilityRequired"):
            controller.prepare_execution(path, output)
        self.assertFalse(output.exists())
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), original)
        for replacement in ({"unexpected": 1}, {"store_max_checkpoint_bytes": True}):
            path.write_bytes(encoded({**spec, **replacement}))
            with self.assertRaises(ValueError):
                controller.prepare_execution(path, output)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
