"""Real Node parent/monitor capsule lifetimes; no SDK or signed authority claims."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any
import unittest
import provider_study_protocol_client as subject
from durable_acceptance_resources import publish
from durable_acceptance import binding, write
from durable_acceptance_controller import runtime_sources
import durable_acceptance_rules as rules
from durable_update_evidence import DURABILITY, schedule, first_variant


def pin(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class StudyNodeProtocolClosingLifetimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="cigar-node-protocol-close-")).resolve()
        self.python = pin(Path(sys.executable).resolve())
        value = os.environ.get("CIGAR_BENCHMARK_TEST_NODE")
        if value is None:
            raise ValueError("OriginalBenchmarkNodeRequired")
        self.node = pin(Path(value).resolve())
        self.helper = self.root / "provider_study_protocol_client.py"
        self.helper.write_bytes(Path(subject.__file__).read_bytes())
        self.helper.chmod(0o600)
        self.helper_pin = pin(self.helper)
        self.children: list[subprocess.Popen[bytes]] = []

    def tearDown(self) -> None:
        errors: list[str] = []
        for child in self.children:
            try:
                if child.returncode is None:
                    child.kill()
                    child.wait(timeout=5)
            except BaseException as error:
                errors.append(type(error).__name__)
        publish(self.root / "node-owned-component-terminals.json", {"children": [{"pid": item.pid, "returncode": item.returncode} for item in self.children], "nested_original_result": pin(self.root / "node-component-result.json") if (self.root / "node-component-result.json").exists() else None, "cleanup_errors": errors, "release_qualified": False}, private=True)
        self.assertEqual(errors, [])

    def monitor_registration(self) -> dict[str, Any]:
        # The production Node ResourceBridge always supplies a registration;
        # its actual monitor validates full rules and executing-source closure.
        # This is retained synthetic metadata, never admitted SDK/native work.
        root = self.root / "synthetic-rules"
        root.mkdir(mode=0o700)
        plan: dict[str, Any] = {"schema": "cigar.durable-update-plan.v1", "id": "node-closing-component", "purpose": "acceptance", "seed": 1501,
            "cohorts": 8, "document_counts": [100, 1000, 5000, 10000], "runtimes": ["python", "node"], "workloads": ["small-source", "one-percent"],
            "updates_per_phase": 12, "warmup_updates": 2, "min_reads_per_phase": 32, "durability": dict(DURABILITY), "environment_sha256": "f"*64,
            "variants": {variant: {"worker_sha256": str(index)*64, "sdk_sha256": {"python": "a"*64, "node": "b"*64}, "store_mode": "sqlite-checkpoint.v1" if variant == "reference" else "sqlite-rows.v1"} for index, variant in enumerate(("reference", "candidate"), 1)},
            "fixtures": {str(count): "c"*64 for count in (100, 1000, 5000, 10000)}}
        cases: list[dict[str, Any]] = []
        for position, cell in enumerate(schedule(plan)):
            count, runtime, workload, cohort = cell
            first = first_variant(plan, cell)
            for variant in (first, "candidate" if first == "reference" else "reference"):
                name = f"{position:03d}-{count}-{runtime}-{workload}-{cohort}-{variant}"
                case = write(root / (name + ".json"), {"synthetic_case": name})
                cases.append({"name": name, "pair_position": position, "variant": variant, "config": case})
        self.assertEqual(len(cases), 256)
        prepared: dict[str, Any] = {"reducer_plan": plan, "cases": cases, "sdk_runtime_inventory": {"variants": {}, "runtimes": {}}}
        prepared_pin = write(root / "prepared.json", prepared)
        sources = [binding(path) for path in runtime_sources()]
        record, identity = rules.emit_rules(root / "analysis-rules.json", prepared_pin, prepared, sources)
        manifest = {"schema": rules.EXECUTION_SCHEMA, "prepared": prepared_pin, "sources": sources, "analysis_rules": record, "analysis_rules_identity": identity}
        registration = write(root / "registration.json", manifest)
        self.assertEqual(len(rules.validate_execution_rules(registration)["ordered_cases"]), 256)
        return registration

    def run_component(self, mode: str, body: str = "pass") -> dict[str, Any]:
        pressure = self.root / "pressure-fixture"
        pressure.mkdir(mode=0o700)
        marker = pressure / ".cigar-owned-volume.json"
        publish(marker, {"schema": "cigar.owned-pressure-volume.v1", "exclusive": True, "purpose": "durable-acceptance"}, private=True)
        stats = os.statvfs(pressure)
        capacity = stats.f_blocks * stats.f_frsize
        pressure_specification = {"root": str(pressure), "device": pressure.stat().st_dev, "marker": pin(marker), "capacity_min_bytes": capacity, "capacity_max_bytes": capacity, "reserve_bytes": 4096, "remaining_growth_bytes": 4096, "allocation_bytes": 16384, "chunk_bytes": 4096, "max_files": 1, "timeout_ns": 1000000000, "available_min_bytes": 1, "available_max_bytes": capacity, "max_samples": 100}
        source = self.root / "tiny-protocol.py"
        source.write_text("import sys,os\nfrom pathlib import Path\nsys.path.insert(0," + repr(str(Path(subject.__file__).parent)) + ")\ndef main():\n " + body + "\n", encoding="ascii")
        source.chmod(0o600)
        registration = self.monitor_registration()
        import time
        command = subject.registered_command(self.python, pin(source), "--observe", str(time.monotonic_ns() + 5000000000), closing_source=self.helper_pin)
        self.assertEqual(len(command), 11)
        self.assertEqual(command[-2:], [self.helper_pin["path"], self.helper_pin["sha256"]])
        self.assertEqual(len(subject.registered_command(self.python, pin(source), "--observe", command[8])), 9)
        config = {"root": str(self.root), "mode": mode, "python": self.python, "node": self.node, "source": pin(source), "helper": self.helper_pin, "command": command, "pressure": pressure_specification, "execution_registration": registration}
        publish(self.root / "component-config.json", config, private=True)
        script = Path(__file__).with_name("study_node_protocol_closing_component.mjs")
        stdout = (self.root / "parent.stdout").open("xb")
        stderr = (self.root / "parent.stderr").open("xb")
        try:
            child = subprocess.Popen([self.node["path"], str(script), str(self.root / "component-config.json")], stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
            self.children.append(child)
            self.assertEqual(child.wait(timeout=25), 0, (self.root / "parent.stderr").read_text())
        finally:
            stdout.close()
            stderr.close()
        value: object = json.loads((self.root / "node-component-result.json").read_bytes())
        if not isinstance(value, dict):
            raise ValueError("OriginalNodeComponentResultRequired")
        self.assertFalse(value["release_qualified"])
        self.assertEqual(set(pressure.iterdir()), {marker})
        self.assertFalse((self.root / "pressure-output").exists())
        return value

    def assert_closing_order(self, result: dict[str, Any], returncode: int) -> None:
        rows = [json.loads(line) for line in (self.root / "resources/samples.jsonl").read_text().splitlines()]
        selected = [row for row in rows if row.get("role") == "protocol-0"]
        self.assertGreaterEqual(len(selected), 3)
        self.assertEqual([selected[0]["kind"], selected[1]["kind"], selected[-1]["kind"]], ["start", "closing", "terminal"])
        self.assertIs(selected[1]["terminal"], False)
        self.assertEqual(selected[-1]["returncode"], returncode)
        self.assertEqual(selected[0]["birth_id"], selected[-1]["birth_id"])
        first, last = int(selected[1]["monotonic_ns"]), int(selected[-1]["monotonic_ns"])
        previous = first
        for grace in selected[2:-1]:
            self.assertEqual(grace["kind"], "closing-missing-observation")
            self.assertIs(grace["terminal"], False)
            if "birth_id" in grace:
                self.assertEqual(grace["birth_id"], selected[0]["birth_id"])
            observed = int(grace["monotonic_ns"])
            self.assertLessEqual(previous, observed)
            self.assertLessEqual(observed, min(last, first + 5000000000))
            previous = observed
        self.assertLessEqual(first, last)
        self.assertIsNone(result["cleanup_error_class"])

    def assert_private_controls(self) -> None:
        directory = self.root / "resources"
        specification = json.loads((directory / "monitor-config.json").read_bytes())
        self.assertEqual(specification["private_control_profile"], "cigar.development-private-resource-controls.v1")
        controls = [directory / "monitor-config.json", directory / "ready.json", directory / "protocol-0.ending-observed.json", directory / "monitor.stdout", directory / "monitor.stderr"]
        requests = sorted(directory.glob("request-*.json"))
        responses = sorted(directory.glob("response-*.json"))
        self.assertGreaterEqual(len(requests), 3)
        self.assertEqual(len(requests), len(responses))
        for path in controls + requests + responses:
            metadata = path.stat()
            self.assertEqual(metadata.st_mode & 0o777, 0o600, str(path))
            self.assertEqual(metadata.st_uid, os.getuid())

    def test_actual_node_parent_monitor_ack_before_original_terminal(self) -> None:
        result = self.run_component("positive")
        self.assertEqual(result["private_flag_refusals"], [{"label": label, "error": "ExplicitPrivateResourceControlsRequired", "output_created": False} for label in ["null", "number", "string"]])
        self.assert_private_controls()
        self.assertIsNone(result["primary"])
        self.assertEqual(result["children"][0]["terminal"], {"code": 0, "signal": None})
        self.assert_closing_order(result, 0)

    def test_actual_refused_child_closing_before_owned_kill(self) -> None:
        result = self.run_component("refused-before-input")
        self.assertFalse(result["input_delivered"])
        self.assertEqual(result["children"][0]["terminal"], {"code": None, "signal": "SIGKILL"})
        self.assert_closing_order(result, -9)

    def test_actual_ack_loss_preserves_child_primary_and_finite_deadline(self) -> None:
        result = self.run_component("ack-loss", "raise ValueError('OriginalComponentPrimary')")
        self.assertTrue(result["monitor_killed_before_input"])
        self.assertEqual(result["children"][0]["terminal"], {"code": 1, "signal": None})
        self.assertIn("OriginalComponentPrimary", (self.root / "protocol.stderr").read_text())
        ending = json.loads((self.root / "resources/protocol-0.ending.json").read_bytes())
        self.assertLessEqual(int(ending["cleanup_deadline_ns"]), int(result["finished_ns"]))
        self.assertFalse((self.root / "resources/protocol-0.ending-observed.json").exists())
        self.assertIsNotNone(result["cleanup_error_class"])

    def test_actual_stale_birth_refused_no_closing_ack(self) -> None:
        result = self.run_component("stale-birth")
        self.assertEqual(result["children"][0]["terminal"], {"code": 1, "signal": None})
        self.assertIn("StudyProtocolOriginalClosingBirthRequired", (self.root / "protocol.stderr").read_text())
        self.assertFalse((self.root / "resources/protocol-0.ending.json").exists())
        self.assertIsNotNone(result["primary"])

    def test_actual_early_exit_retains_original_nonzero_terminal(self) -> None:
        result = self.run_component("early-exit", "os._exit(7)")
        self.assertEqual(result["children"][0]["terminal"], {"code": 7, "signal": None})
        self.assertIsNotNone(result["primary"])
        self.assertFalse((self.root / "resources/protocol-0.ending.json").exists())

    def test_source_tamper_refused_before_any_spawn_or_main(self) -> None:
        result = self.run_component("source-tamper", "Path(__file__).with_name('main-effect').write_text('bad')")
        self.assertEqual(result["children"], [])
        self.assertIsNone(result["monitor"])
        self.assertEqual(result["primary"], "StudyMonitorSourceDrift")
        self.assertFalse((self.root / "main-effect").exists())

    def test_delivered_helper_immutable_after_capture(self) -> None:
        result = self.run_component("late-helper-mutation")
        self.assert_private_controls()
        self.assertEqual(result["children"][0]["terminal"], {"code": 0, "signal": None})
        self.assertNotIn("LateHelperMustNotExecute", (self.root / "protocol.stderr").read_text())
        self.assert_closing_order(result, 0)
