"""Real-file versioned metadata/bootstrap gates; no native or storage-cap qualification."""
from __future__ import annotations
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import time
from typing import Any
import unittest

from benchmark_test_executables import kernel_python_executable, node_executable
from durable_acceptance import MAX_RUNTIME_FILE, binding, write
import durable_acceptance_controller as controller
import durable_acceptance_rules as rules
from durable_acceptance_compaction import compact_closed
from durable_acceptance_checkpoint_contract import (
    CHECKPOINT_SPECIFICATION_SCHEMA, COMBINED_EXECUTION_SCHEMA, COMBINED_SPECIFICATION_SCHEMA,
    manifest_storage_contract, storage_contract, storage_options,
)
from durable_acceptance_fixture import encoded
from durable_acceptance_reduce import historical_registration
from provider_study_ledger import derive_plan
from test_durable_acceptance_rules import ProspectiveRuleTests

CP = 2 * 1024**2
DB = 6 * 1024**2


class CombinedCheckpointCompactionTests(unittest.TestCase):
    def setUp(self) -> None:
        fixture = ProspectiveRuleTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.root = fixture.root
        peer = Path(__file__).resolve().parent
        names = ("durable_acceptance_actor.mjs", "durable_acceptance_protocol.py", "durable_acceptance_controller.py",
                 "durable_acceptance_resources.py", "durable_acceptance_rules.py", "durable_acceptance_checkpoint_contract.mjs",
                 "durable_acceptance_checkpoint_contract.py", "durable_acceptance_compaction.py")
        self.sources: list[dict[str, Any]] = [binding(peer / name) for name in names]
        self.python = binding(Path(kernel_python_executable()), maximum=MAX_RUNTIME_FILE)
        self.node = binding(Path(node_executable()).resolve(), maximum=MAX_RUNTIME_FILE)
        self.compactor: dict[str, Any] = {"worker": self.python, "timeout_seconds": 5, "max_checkpoint_bytes": CP,
            "max_cells": 4000000, "max_proof_bytes": 64*1024**2,
            "preflight_flag": "--broker-compact-capabilities-stdio-v2", "copy_flag": "--broker-compact-copy-stdio-v2",
            "completion_protocol": "owned-stdio-release-byte.v2"}
        # This is a real-file metadata fixture; interpreter pin is never launched as a compactor.
        fixture.prepared["sdk_runtime_inventory"] = {"variants": {variant: {"worker": self.python} for variant in ("reference", "candidate")},
            "runtimes": {"python": {"resolved": self.python}, "node": {"resolved": self.node}}}
        for index, item in enumerate(fixture.prepared["cases"]):
            fields = item["name"].split("-")
            item["config"] = write(self.root / f"combined-case-{index:03d}.json", {"runtime": fields[2], "synthetic_case": item["name"]})
        self.prepared_pin = write(self.root / "combined-prepared.json", fixture.prepared)
        self.manifest: dict[str, Any] = fixture.execution()
        self.manifest.update(schema=COMBINED_EXECUTION_SCHEMA, schedule_profile=rules.STDIO_COMPACT_PROFILE,
            prepared=self.prepared_pin, inventory=fixture.prepared["sdk_runtime_inventory"], sources=self.sources,
            compactor=self.compactor, store_max_checkpoint_bytes=CP, store_max_database_bytes=DB)
        for index, case in enumerate(self.manifest["cases"]):
            case["compacted_store_directory"] = str(self.root / f"compacted-{index:03d}")
        self.manifest["analysis_rules"], self.manifest["analysis_rules_identity"] = rules.emit_rules(
            self.root / "combined-rules.json", self.prepared_pin, fixture.prepared, self.sources,
            profile=rules.STDIO_COMPACT_PROFILE, compactor=self.compactor, registered_storage=storage_contract(DB, CP))

    def test_combined_pair_join_and_legacy_defaults_remain_exact(self) -> None:
        self.assertEqual(storage_options(self.manifest), {"max_checkpoint_bytes": CP, "max_database_bytes": DB})
        for checkpoint in (True, CP-1, str(CP), None):
            bad = {**self.manifest, "compactor": {**self.compactor, "max_checkpoint_bytes": checkpoint}}
            with self.assertRaisesRegex(ValueError, "RegisteredCompactorCheckpointJoinRequired"):
                manifest_storage_contract(bad)
        for schema in (rules.EXECUTION_SCHEMA, rules.STDIO_COMPACT_EXECUTION_SCHEMA):
            legacy = {"schema": schema, "store_max_database_bytes": DB}
            self.assertEqual(storage_options(legacy), {"max_database_bytes": DB})
            with self.assertRaisesRegex(ValueError, "LegacyCheckpointOverrideRefused"):
                storage_options({**legacy, "store_max_checkpoint_bytes": CP})

    def test_spec_v2_still_refuses_compaction_and_v3_requires_it_before_effects(self) -> None:
        specification = {key: self.manifest[key] for key in ("mode", "prepared", "bindings", "host_evidence", "artifact_evidence",
            "observer", "pressure", "artifact_volume", "store_max_database_bytes", "environment", "schedule_profile", "compactor", "store_max_checkpoint_bytes")}
        specification["schema"] = CHECKPOINT_SPECIFICATION_SCHEMA
        path = self.root / "mixed-v2-spec.json"
        write(path, specification)
        output = self.root / "no-v2-registration"
        with self.assertRaisesRegex(ValueError, "CheckpointContractCompactionNotYetSupported"):
            controller.prepare_execution(path, output)
        self.assertFalse(output.exists())
        specification["schema"] = COMBINED_SPECIFICATION_SCHEMA
        specification.pop("schedule_profile")
        specification.pop("compactor")
        path = self.root / "ordinary-v3-spec.json"
        write(path, specification)
        with self.assertRaisesRegex(ValueError, "CombinedCheckpointCompactionProfileRequired"):
            controller.prepare_execution(path, output)
        self.assertFalse(output.exists())

    def test_full256_rules_history_paging_and_growth_keep_original_order(self) -> None:
        body = rules.validate_rules(self.manifest, self.fixture.prepared)
        self.assertEqual(body["schema"], "cigar.prospective-analysis-registration.v5")
        self.assertEqual(body["execution_schema"], COMBINED_EXECUTION_SCHEMA)
        self.assertEqual(body["matched_compactor"], self.compactor)
        self.assertEqual(body["storage_contract"], storage_contract(DB, CP))
        self.assertEqual(body["ordered_cases"], self.fixture.prepared["cases"])
        pin = write(self.root / "combined-registration.json", self.manifest)
        historical = historical_registration(pin, self.manifest["cases"][0]["prepared_config"])
        self.assertFalse(historical["authenticated"])
        plan = derive_plan(pin, self.manifest, time.monotonic()+5)
        self.assertEqual(plan["maximum_windows"], 18688)
        self.assertEqual([item["index"] for item in plan["cases"]], list(range(256)))
        self.assertEqual({item["protocol_count"] for item in plan["cases"]}, {45,87})
        growth = controller.required_growth(rules.STDIO_COMPACT_PROFILE, DB)
        auxiliary = 43*(16*1024**2+128*1024+16*1024)+36*1024**2
        self.assertEqual(growth, {"live":256*DB*5,"artifacts":256*(45*DB+auxiliary),
                                "database_copies_per_case":45,"auxiliary_bytes_per_case":auxiliary})

    def test_coherently_repinned_compactor_mismatch_refuses_before_admission(self) -> None:
        bad = deepcopy(self.manifest)
        bad["compactor"]["max_checkpoint_bytes"] = CP-1
        raw = rules.rule_body(self.prepared_pin, self.fixture.prepared, self.sources,
                             profile=rules.STDIO_COMPACT_PROFILE, compactor=self.compactor, registered_storage=storage_contract(DB,CP))
        raw["matched_compactor"] = bad["compactor"]
        bad["analysis_rules"] = write(self.root / "bad-combined-rules.json", raw)
        bad["analysis_rules_identity"] = rules.rule_identity(Path(bad["analysis_rules"]["path"]))
        pin = write(self.root / "bad-combined-registration.json", bad)
        with self.assertRaisesRegex(ValueError, "RegisteredCompactorCheckpointJoinRequired"):
            controller.admit_execution(Path(pin["path"]))
        with self.assertRaisesRegex(ValueError, "RegisteredCompactorCheckpointJoinRequired"):
            rules.validate_rules(bad, self.fixture.prepared)
        self.assertFalse((self.root / "case-000").exists())

    def test_rebound_source_tamper_is_still_refused(self) -> None:
        bad = deepcopy(self.manifest)
        bad["sources"][-1]["sha256"] = "0"*64
        bad["analysis_rules"], bad["analysis_rules_identity"] = rules.emit_rules(
            self.root / "source-tamper-rules.json", self.prepared_pin, self.fixture.prepared, bad["sources"],
            profile=rules.STDIO_COMPACT_PROFILE, compactor=self.compactor, registered_storage=storage_contract(DB,CP))
        with self.assertRaisesRegex(ValueError, "ProspectiveSourceBindingChanged"):
            rules.validate_rules(bad, self.fixture.prepared)

    def test_copy_mismatch_guard_precedes_paths_and_native_spawn(self) -> None:
        source = self.root / "absent-source"
        destination = self.root / "absent-destination"
        retained = self.root / "absent-retention"
        def independent(request: dict[str, Any], directory: Path) -> dict[str, Any]:
            raise AssertionError("IndependentVerifierMustNotRun")
        with self.assertRaisesRegex(ValueError, "RegisteredCompactorCheckpointJoinRequired"):
            compact_closed({**self.compactor,"max_checkpoint_bytes":CP-1},source,destination,retained,{},
                           "synthetic-combined", "sqlite-rows.v1", DB, None, independent, registered_checkpoint_bytes=CP)
        self.assertFalse(source.exists())
        self.assertFalse(destination.exists())
        self.assertFalse(retained.exists())

    def test_actual_node_bootstrap_v7_positive_source_and_storage_refusals(self) -> None:
        good = write(self.root / "node-combined-registration.json",self.manifest)
        missing = deepcopy(self.manifest)
        missing["sources"] = [item for item in self.sources if not item["path"].endswith("durable_acceptance_checkpoint_contract.mjs")]
        missing["analysis_rules"], missing["analysis_rules_identity"] = rules.emit_rules(
            self.root / "node-missing-rules.json",self.prepared_pin,self.fixture.prepared,missing["sources"],
            profile=rules.STDIO_COMPACT_PROFILE,compactor=self.compactor,registered_storage=storage_contract(DB,CP))
        missing["store_max_checkpoint_bytes"] = 0
        missing_pin = write(self.root / "node-missing-registration.json",missing)
        bad = deepcopy(self.manifest)
        bad["compactor"]["max_checkpoint_bytes"] = CP-1
        rule = rules.rule_body(self.prepared_pin,self.fixture.prepared,self.sources,profile=rules.STDIO_COMPACT_PROFILE,
                              compactor=self.compactor,registered_storage=storage_contract(DB,CP))
        rule["matched_compactor"] = bad["compactor"]
        bad["analysis_rules"] = write(self.root / "node-storage-rules.json",rule)
        bad["analysis_rules_identity"] = rules.rule_identity(Path(bad["analysis_rules"]["path"]))
        bad_pin = write(self.root / "node-storage-registration.json",bad)
        envelope = {"schema":"cigar.acceptance-actor-envelope.v2","execution_registration":good,
            "registered_case":self.fixture.prepared["cases"][0]["config"]["path"],
            "registered_case_binding":self.fixture.prepared["cases"][0]["config"],"output":str(self.root / "never-node-actor"),
            "protocol_sha256":self.sources[1]["sha256"],"snapshot_python":self.python["path"]}
        data = {"envelope":envelope,"missing":missing_pin,"bad":bad_pin,
                "args":["--snapshot-bootstrap",self.python["path"],self.python["sha256"],str(self.python["bytes"])]}
        actor = Path(__file__).resolve().with_name("durable_acceptance_actor.mjs").as_uri()
        script = """import {validateBootstrap} from ACTOR;
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
const data=JSON.parse(readFileSync(0,'utf8'));
assert.equal(validateBootstrap(data.envelope,data.args),data.envelope.snapshot_python);
assert.throws(()=>validateBootstrap({...data.envelope,execution_registration:data.missing},data.args),/ExecutingBootstrapSourceUnbound/);
assert.throws(()=>validateBootstrap({...data.envelope,execution_registration:data.bad},data.args),/RegisteredCompactorCheckpointJoinRequired/);
console.log('combined-v7-bootstrap: ok');
""".replace("ACTOR",json.dumps(actor))
        result = subprocess.run([node_executable(),"--input-type=module","-e",script],input=encoded(data),
                                capture_output=True,timeout=15,check=False)
        self.assertEqual(result.returncode,0,result.stderr.decode())
        self.assertEqual(result.stdout,b"combined-v7-bootstrap: ok\n")
        self.assertFalse(Path(envelope["output"]).exists())
