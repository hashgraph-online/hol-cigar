"""Offline resource/phase regressions; no native SDK or acceptance samples."""
from __future__ import annotations

import json
import hashlib
import os
import subprocess
import sys
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from durable_acceptance import binding
from durable_acceptance_fixture import encoded, recipe
from durable_acceptance_controller import execution_environment, execution_summary, join_resource_terminals
from durable_acceptance_phases import PressureVolume, SCHEDULE, checkpoint_maintenance, sequence
from durable_acceptance_resources import ExecutableObserver, ResourceJournal, publish
from durable_update_ownership import control_encoded
from benchmark_test_executables import kernel_python_executable, node_executable


class FakeObserver:
    def __init__(self) -> None:
        self.birth = "birth-one"
        self.failure: Exception | None = None
        self.observer = self

    def identify(self, pid: int, executable: dict) -> dict:
        return {"pid": pid, "birth_id": self.birth, "rss_bytes": 123, "executable": executable}

    def sample(self, pid: int) -> dict:
        if self.failure is not None:
            raise self.failure
        return {"pid": pid, "birth_id": self.birth, "rss_bytes": 321}


class ResourcePhaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name).resolve()
        self.observer = FakeObserver()
        self.now = 10_000_000

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def journal(self, **bounds) -> ResourceJournal:
        return ResourceJournal(self.directory / "samples.jsonl", self.observer,
                               interval_ns=1_000_000, max_gap_ns=5_000_000,
                               max_records=bounds.get("max_records", 100),
                               max_bytes=4096, clock=lambda: self.now)

    def test_jsonl_and_short_lived_initial_rss_are_retained(self) -> None:
        journal = self.journal()
        journal.register("native-initial", 101, {}, spawn_owned=True)
        journal.terminal("native-initial", 101, "birth-one", 0, owned_handle_terminal=True)
        result = journal.close()
        lines = (self.directory / "samples.jsonl").read_bytes().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(json.loads(line) for line in lines))
        self.assertEqual(result["sampled_peak_rss_bytes"]["native-initial"], 123)
        self.assertTrue(result["complete"])

    def test_terminal_identity_remains_reserved_against_role_reuse(self) -> None:
        journal = self.journal()
        journal.register("native-initial", 101, {}, spawn_owned=True)
        journal.terminal("native-initial", 101, "birth-one", 0, owned_handle_terminal=True)
        with self.assertRaisesRegex(ValueError, "ResourceIdentityReused"):
            journal.register("native-maintenance", 101, {}, spawn_owned=True)
        with self.assertRaisesRegex(ValueError, "ResourceCaseTerminal"):
            journal.register("native-final", 102, {}, spawn_owned=True)
        self.assertFalse(journal.close()["complete"])

    def test_live_birth_change_is_terminal(self) -> None:
        journal = self.journal()
        journal.register("native-initial", 101, {}, spawn_owned=True)
        self.observer.birth = "another-birth"
        with self.assertRaisesRegex(ValueError, "ResourcePidReused"):
            journal.sample()
        with self.assertRaisesRegex(ValueError, "ResourceCaseTerminal"):
            journal.sample()
        self.assertFalse(journal.close()["complete"])

    def test_observer_failure_wins_over_diagnostic_journal_overflow(self) -> None:
        journal = self.journal(max_records=1)
        journal.register("native-initial", 101, {}, spawn_owned=True)
        self.observer.failure = OSError("private detail never serialized")
        with self.assertRaises(OSError):
            journal.sample()
        result = journal.close()
        self.assertEqual(result["failure"], "OSError")
        self.assertEqual(result["journal_failure"], "ResourceJournalBound")
        self.assertNotIn("private detail", (self.directory / "samples.jsonl").read_text())

    def test_bool_terminal_refused_and_latched(self) -> None:
        journal = self.journal()
        journal.register("native-initial", 101, {}, spawn_owned=True)
        with self.assertRaisesRegex(ValueError, "OwnedTerminalIdentityRequired"):
            journal.terminal("native-initial", 101, "birth-one", False, owned_handle_terminal=True)
        self.assertFalse(journal.close()["complete"])

    def test_missing_closing_observation_is_bounded_not_terminal(self) -> None:
        journal = self.journal()
        journal.register("native-initial", 101, {}, spawn_owned=True)
        journal.begin_terminal("native-initial", 101)
        self.observer.failure = ProcessLookupError()
        self.assertEqual(journal.sample(), {})
        self.now += 3_000_000
        self.assertEqual(journal.sample(), {})
        self.now += 2_000_001
        with self.assertRaisesRegex(ValueError, "ClosingTerminalObservationGap"):
            journal.sample()
        self.assertFalse(journal.close()["complete"])

    def test_atomic_control_refuses_existing_destination_without_overwrite(self) -> None:
        path = self.directory / "ready.json"
        publish(path, {"status": "ok", "value": 1})
        original = path.read_bytes()
        with self.assertRaises(FileExistsError):
            publish(path, {"status": "ok", "value": 2})
        self.assertEqual(path.read_bytes(), original)

    def test_versioned_schedule_preserves_old_and_adds_real_resume(self) -> None:
        self.assertEqual(sequence(38, "restored-closed", "original.v1"), 45)
        self.assertEqual(sequence(14, "maintenance-before", SCHEDULE), 20)
        self.assertEqual(sequence(14, "maintenance-after", SCHEDULE), 21)
        self.assertEqual(sequence(15, "ack-15", SCHEDULE), 22)
        self.assertEqual(sequence(38, "restored-closed", SCHEDULE), 46)
        with self.assertRaisesRegex(ValueError, "PhaseScheduleIndexRequired"):
            sequence(True, "ack-01", SCHEDULE)

    def test_maintenance_known_close_and_reopen_survive_authority_failure(self) -> None:
        calls = []
        old = SimpleNamespace(close=lambda: calls.append("old-close"))
        fresh = SimpleNamespace(close=lambda: calls.append("fresh-close"))
        witness = {}
        def authority(_old, _fresh):
            raise LookupError("not exported")
        with self.assertRaises(LookupError):
            checkpoint_maintenance(old, lambda: fresh, before=lambda _owner: {},
                                   after=lambda _owner: {}, authority=authority,
                                   witness=witness, clock=lambda: 123)
        self.assertEqual(calls, ["old-close", "fresh-close"])
        self.assertEqual(witness["close_outcome"], "ok")
        self.assertEqual(witness["reopen_outcome"], "ok")
        self.assertEqual(witness["error_class"], "LookupError")
        self.assertNotIn("not exported", json.dumps(witness))

    def pressure_spec(self) -> dict:
        marker = self.directory / ".cigar-owned-volume.json"
        marker.write_bytes(encoded({"schema": "cigar.owned-pressure-volume.v1", "exclusive": True, "purpose": "durable-acceptance"}))
        stats = os.statvfs(self.directory)
        capacity = stats.f_blocks * stats.f_frsize
        return {"root": str(self.directory), "device": self.directory.stat().st_dev,
                "marker": binding(marker), "capacity_min_bytes": capacity,
                "capacity_max_bytes": capacity, "reserve_bytes": 4096,
                "remaining_growth_bytes": 4096, "allocation_bytes": 16384,
                "chunk_bytes": 4096, "max_files": 1, "timeout_ns": 1_000_000_000,
                "available_min_bytes": 1, "available_max_bytes": capacity,
                "max_samples": 100}

    def test_tiny_synthetic_allocation_is_written_nonsparse_and_owned_cleaned(self) -> None:
        volume = PressureVolume(self.pressure_spec(), self.directory / "owned", synthetic=True)
        action = volume.activate()
        path = self.directory / "owned" / "reserved-blocks.bin"
        self.assertEqual(path.read_bytes(), bytes([0xA7]) * 16384)
        self.assertGreaterEqual(action["observation"]["allocated_bytes"], 16384)
        self.assertIsNone(action["physical_write_bytes"])
        self.assertGreaterEqual(volume.checkpoint()["allocated_bytes"], 16384)
        cleanup = volume.close()
        self.assertTrue(cleanup["cleanup_complete"])
        self.assertFalse(path.exists())
        self.assertEqual(volume.close(), cleanup)

    def test_general_filesystem_cannot_be_pressure_acceptance_volume(self) -> None:
        with self.assertRaisesRegex(ValueError, "DedicatedPressureMountRequired"):
            PressureVolume(self.pressure_spec(), self.directory / "owned")
        self.assertFalse((self.directory / "owned").exists())

    def test_pressure_rejects_boolean_and_unrepresentable_transport_bounds(self) -> None:
        specification = self.pressure_spec()
        for invalid in (True, 4096.0, 2**53):
            with self.subTest(invalid=invalid):
                altered = {**specification, "reserve_bytes": invalid}
                with self.assertRaisesRegex(ValueError, "PlainPressureBoundsRequired"):
                    PressureVolume(altered, self.directory / "owned", synthetic=True)

    def test_pressure_checkpoint_failure_is_terminal_without_reallocation(self) -> None:
        volume = PressureVolume(self.pressure_spec(), self.directory / "owned", synthetic=True)
        volume.activate()
        volume.specification["available_min_bytes"] = volume.specification["capacity_max_bytes"]
        with self.assertRaisesRegex(ValueError, "RegisteredPressureThresholdNotMet"):
            volume.checkpoint()
        with self.assertRaisesRegex(ValueError, "SustainedPressureRequired"):
            volume.checkpoint()
        with self.assertRaisesRegex(ValueError, "PressureAllocationNotRetryable"):
            volume.activate()
        self.assertTrue(volume.close()["cleanup_complete"])

    def terminal_fixture(self) -> tuple[dict, dict, dict]:
        resource_directory = self.directory / "resources"
        resource_directory.mkdir()
        executable = {"path": "/synthetic/registered-python", "bytes": 1, "sha256": "a" * 64}
        def identity(pid: int) -> dict:
            return {"pid": pid, "birth_id": f"actual-fixture-{pid}", "rss_bytes": 123,
                    "executable": executable, "observation_started_ns": "10", "observation_finished_ns": "11"}
        actor_identity, monitor_identity = identity(101), identity(102)
        command = ["/synthetic/registered-python", "actor.py"]
        guardian = {"schema": "cigar.durable-guardian-birth.v1", "supervisor_pid": 100,
                    "actor_pid": 101, "launch_group": 100, "actor_private_session": False,
                    "command_sha256": hashlib.sha256(control_encoded({"command": command})).hexdigest()}
        (self.directory / "guardian-birth.json").write_bytes(control_encoded(guardian))
        samples = b"".join(encoded({"sequence": index, "kind": "start", "role": role,
                                    "monotonic_ns": str(12 + index), **item})
                           for index, (role, item) in enumerate((("actor", actor_identity), ("resource-monitor", monitor_identity))))
        (resource_directory / "samples.jsonl").write_bytes(samples)
        (resource_directory / "monitor-result.json").write_bytes(encoded({"complete": True, "failure": None,
            "primary_error_class": None, "journal_sha256": hashlib.sha256(samples).hexdigest()}))
        actor = {"resources": {"observations_complete": True, "ready": {"actor": actor_identity, "monitor": monitor_identity},
                               "monitor_terminal": {"pid": 102, "returncode": 0}}}
        owned = {"command": command, "supervisor_pid": 100, "actor_pid": 101, "actor_returncode": 0, "cleanup_complete": True}
        return actor, owned, executable

    def test_resource_terminal_join_requires_original_actor_and_monitor(self) -> None:
        actor, owned, executable = self.terminal_fixture()
        self.assertTrue(join_resource_terminals(self.directory, actor, owned, executable)["complete"])
        actor["resources"]["monitor_terminal"]["returncode"] = False
        with self.assertRaisesRegex(ValueError, "ResourceTerminalProofIncomplete"):
            join_resource_terminals(self.directory, actor, owned, executable)

    def test_resource_terminal_join_refuses_tampered_saved_journal(self) -> None:
        actor, owned, executable = self.terminal_fixture()
        with (self.directory / "resources" / "samples.jsonl").open("ab") as stream:
            stream.write(encoded({"sequence": 2, "kind": "fabricated"}))
        with self.assertRaisesRegex(ValueError, "ResourceJournalDigestMismatch"):
            join_resource_terminals(self.directory, actor, owned, executable)

    def test_one_original_owned_python_child_has_real_executable_birth_and_rss(self) -> None:
        executable = binding(Path(kernel_python_executable()), maximum=512 * 1024 * 1024)
        child = subprocess.Popen([executable["path"], "-I", "-B", "-c", "import time; time.sleep(2)"],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
        observer = ExecutableObserver()
        identity = None
        primary_class = None
        try:
            identity = observer.identify(child.pid, executable)
            self.assertEqual(identity["pid"], child.pid)
            self.assertIs(type(identity["rss_bytes"]), int)
            self.assertGreater(identity["rss_bytes"], 0)
            self.assertRegex(identity["birth_id"], r"^[0-9a-f]{64}$")
            self.assertEqual(identity["executable"], executable)
        except BaseException as error:
            primary_class = type(error).__name__
            raise
        finally:
            # Original unreaped handle only: no scan, group guessing, or retry.
            if child.returncode is None:
                child.terminate()
            terminal = child.wait(timeout=5)
            print(json.dumps({"schema": "cigar.synthetic-owned-observation.v1", "identity": identity,
                              "actual_terminal_returncode": terminal, "original_handle_pid": child.pid,
                              "primary_error_class": primary_class}, sort_keys=True), flush=True)
        self.assertIs(type(terminal), int)
        self.assertEqual(child.returncode, terminal)

    def test_actual_python_maintenance_retains_reopen_before_authority_refusal(self) -> None:
        from durable_acceptance_controller import python_maintenance
        calls = []
        connection = SimpleNamespace(export=lambda: {"port": 1})
        def grant(view, *, limits):
            self.assertEqual(limits, {"max_proposal_documents": 8})
            calls.append(view["id"])
            return connection
        revision = {"version": "18", "epoch": "old"}
        old = SimpleNamespace(source_revision=lambda _source: revision, grant=grant,
                              close=lambda: calls.append("old-close"))
        fresh = SimpleNamespace(source_revision=lambda _source: revision,
                                close=lambda: calls.append("fresh-close"))
        client = SimpleNamespace(compile=lambda _request: {"ticket": "private"})
        sdk = SimpleNamespace(LocalContextClient=lambda *_args, **_kwargs: client,
                              LocalContextBroker=lambda *_args, **_kwargs: fresh)
        def capture(*_args):
            return {}
        capture.admitted = {"config": {"variant": "reference"}}
        witness = {}
        with self.assertRaisesRegex(ValueError, "MaintenanceFreshEqualVersionEpochRequired"):
            python_maintenance(old, sdk, "domain", {}, {"target_source": "small", "documents": 100}, capture, witness)
        self.assertEqual(witness["close_outcome"], "ok")
        self.assertEqual(witness["reopen_outcome"], "ok")
        self.assertIn("fresh-close", calls)

    def test_actual_node_maintenance_checks_grant_contract_and_retains_reopen(self) -> None:
        node = node_executable()
        module = (Path(__file__).parent / "durable_acceptance_actor.mjs").resolve().as_uri()
        program = """
import assert from 'node:assert/strict';
const {checkpointMaintenance}=await import(process.argv[1]);
const calls=[], revision={version:'18',epoch:'old'};
const old={sourceRevision:async()=>revision,grant:async(view,options)=>{
 assert.deepEqual(options,{limits:{max_proposal_documents:8}});calls.push(view.id);
 return {export:()=>({port:1})};},close:async()=>calls.push('old-close')};
const fresh={sourceRevision:async()=>revision,close:async()=>calls.push('fresh-close')};
class Client {async compile(){return {ticket:'private'}} async close(){calls.push('client-close')}}
const sdk={LocalContextClient:Client,LocalContextBroker:{create:async()=>fresh}};
const backend={capture:async()=>({}),admitted:{config:{variant:'reference'}}}, witness={};
await assert.rejects(checkpointMaintenance(old,sdk,'domain',{}, {target_source:'small',documents:100},backend,witness),/MaintenanceFreshEqualVersionEpochRequired/);
assert.equal(witness.close_outcome,'ok');assert.equal(witness.reopen_outcome,'ok');
assert.ok(calls.includes('fresh-close'));console.log('actual-node-maintenance-contract-ok');
"""
        result = subprocess.run([node, "--input-type=module", "-e", program, module],
                                capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "actual-node-maintenance-contract-ok")

    def summary_fixture(self) -> dict:
        updates = [{"index": index, "phase": "warmup" if index < 2 else "steady" if index < 14 else "maintenance" if index < 26 else "pressure",
                    "outcome": "ok", "started_ns": "10", "finished_ns": "20"} for index in range(38)]
        reads = [{"update_index": index, "status": "ok", "started_ns": "11", "finished_ns": "19",
                  "overlaps_primary": True, "sampling_class": "measured-overlap"}
                 for index in range(2, 38) for _reader in range(4)]
        return {"status": "ok", "updates": updates, "reads": reads, "snapshots": [{} for _ in range(40)]}

    def test_reduction_inclusion_uses_actual_compile_write_overlap(self) -> None:
        actor = self.summary_fixture()
        summary = execution_summary(actor)
        self.assertEqual(summary["overlapping_reads"], {"steady": 48, "maintenance": 48, "pressure": 48})
        self.assertFalse(summary["reducer_rows_available"])
        actor["reads"][0]["started_ns"] = "30"
        actor["reads"][0]["finished_ns"] = "31"
        with self.assertRaisesRegex(ValueError, "ReadInclusionWitnessMismatch"):
            execution_summary(actor)

    def test_started_reader_failure_and_insufficient_phase_overlap_refuse(self) -> None:
        actor = self.summary_fixture()
        actor["reads"][0]["status"] = "error"
        with self.assertRaisesRegex(ValueError, "EveryStartedReaderMustSucceed"):
            execution_summary(actor)
        actor = self.summary_fixture()
        for item in actor["reads"][:17]:
            item.update(started_ns="30", finished_ns="31", overlaps_primary=False, sampling_class="nonoverlap-supplemental")
        with self.assertRaisesRegex(ValueError, "PhaseOverlappingReadMinimumRequired"):
            execution_summary(actor)

    def test_environment_requires_private_paths_and_no_cache_writes(self) -> None:
        for name in ("home", "temporary"):
            (self.directory / name).mkdir()
        environment = {"HOME": str(self.directory / "home"), "TMPDIR": str(self.directory / "temporary"),
                       "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C", "LC_ALL": "C",
                       "PYTHONHASHSEED": "0", "PYTHONCOERCECLOCALE": "0", "PYTHONUTF8": "1"}
        execution_environment(environment, self.directory, actual=False)
        with self.assertRaisesRegex(ValueError, "RegisteredDeterministicEnvironmentRequired"):
            execution_environment({**environment, "PYTHONDONTWRITEBYTECODE": "0"}, self.directory, actual=False)
        with self.assertRaisesRegex(ValueError, "PrivateExecutionEnvironmentDirectoryRequired"):
            execution_environment({**environment, "HOME": str(self.directory.parent)}, self.directory, actual=False)

    def test_node_bootstrap_refuses_unbound_executing_peer_before_launch(self) -> None:
        root = Path(__file__).parent.resolve()
        runtime = self.directory / "runtime"
        runtime.write_bytes(b"must never execute")
        sources = [binding(root / name) for name in ("durable_acceptance_actor.mjs", "durable_acceptance_protocol.py", "durable_acceptance_resources.py", "durable_acceptance_phases.py")]
        registration = self.directory / "registration.json"
        from durable_acceptance import write
        from durable_acceptance_rules import EXECUTION_SCHEMA, PROFILE, RULES_SHA256, emit_rules, validate_rules
        from durable_update_evidence import DURABILITY, first_variant, schedule
        # Real prospective validators, synthetic files only; no acceptance authority.
        plan = {"schema": "cigar.durable-update-plan.v1", "id": "bootstrap-source-refusal",
                "purpose": "acceptance", "seed": 1501, "cohorts": 8,
                "document_counts": [100, 1000, 5000, 10000], "runtimes": ["python", "node"],
                "workloads": ["small-source", "one-percent"], "updates_per_phase": 12,
                "warmup_updates": 2, "min_reads_per_phase": 32, "durability": dict(DURABILITY),
                "environment_sha256": "f" * 64,
                "variants": {variant: {"worker_sha256": str(index) * 64,
                    "sdk_sha256": {"python": "a" * 64, "node": "b" * 64},
                    "store_mode": "sqlite-checkpoint.v1" if variant == "reference" else "sqlite-rows.v1"}
                    for index, variant in enumerate(("reference", "candidate"), 1)},
                "fixtures": {str(count): "c" * 64 for count in (100, 1000, 5000, 10000)}}
        cases = []
        for position, cell in enumerate(schedule(plan)):
            count, case_runtime, workload, cohort = cell
            first = first_variant(plan, cell)
            for variant in (first, "candidate" if first == "reference" else "reference"):
                name = f"{position:03d}-{count}-{case_runtime}-{workload}-{cohort}-{variant}"
                config = write(self.directory / (name + ".json"), {"synthetic_case": name})
                cases.append({"name": name, "pair_position": position, "variant": variant, "config": config})
        prepared = {"reducer_plan": plan, "cases": cases}
        prepared_binding = write(self.directory / "prepared.json", prepared)
        rules_binding, rules_identity = emit_rules(self.directory / "analysis-rules.json", prepared_binding, prepared, sources)
        prospective = {"schema": EXECUTION_SCHEMA, "schedule_profile": PROFILE, "sources": sources,
                       "prepared": prepared_binding, "analysis_rules": rules_binding,
                       "analysis_rules_identity": rules_identity,
                       "cases": [{"prepared_config": item["config"]} for item in cases],
                       "inventory": {"runtimes": {name: {"resolved": binding(runtime)} for name in ("python", "node")}}}
        verified_rules = validate_rules(prospective, prepared)
        self.assertEqual(len(verified_rules["ordered_cases"]), 256)
        self.assertEqual(verified_rules["rules_sha256"], RULES_SHA256)
        self.assertNotIn(str(root / "durable_acceptance_controller.py"), {item["path"] for item in sources})
        registration.write_bytes(encoded(prospective))
        envelope = {"schema": "cigar.acceptance-actor-envelope.v2", "execution_registration": binding(registration),
                    "snapshot_python": str(runtime), "output": str(self.directory / "output"), "registered_case": "unused",
                    "registered_case_binding": {}, "protocol_sha256": sources[1]["sha256"]}
        program = """
import assert from 'node:assert/strict';
const {validateBootstrap}=await import(process.argv[1]);
const envelope=JSON.parse(process.argv[2]),runtime=JSON.parse(process.argv[3]);
assert.throws(()=>validateBootstrap(envelope,['--snapshot-bootstrap',runtime.path,runtime.sha256,String(runtime.bytes)]),/ExecutingBootstrapSourceUnbound/);
console.log('bootstrap-before-launch-refusal-ok');
"""
        result = subprocess.run([node_executable(), "--input-type=module", "-e", program,
                                 (root / "durable_acceptance_actor.mjs").as_uri(), json.dumps(envelope), json.dumps(binding(runtime))],
                                capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "bootstrap-before-launch-refusal-ok")
        self.assertFalse((self.directory / "output").exists())
        self.assertEqual(runtime.read_bytes(), b"must never execute")
        self.assertEqual(binding(registration)["sha256"], envelope["execution_registration"]["sha256"])

    def test_actual_python_maintenance_success_returns_owner_and_continuous_capture(self) -> None:
        from durable_acceptance_actor import Capture, maintenance_readers
        from durable_acceptance_controller import python_maintenance
        calls = []
        class Refusal(Exception):
            def __init__(self, code, dispatched):
                self.code, self.dispatched = code, dispatched
        class Client:
            def __init__(self, connection, **_options):
                self.connection = connection
            def compile(self, _request):
                if self.connection == "retired":
                    raise Refusal("Transport", False)
                return {"ticket": "private"}
            def explain(self, _ticket):
                raise Refusal("AccessDenied", True)
        old_revision = {"version": "18", "epoch": "old"}
        def grant(view, *, limits):
            self.assertEqual(limits, {"max_proposal_documents": 8})
            calls.append(view)
            return SimpleNamespace(export=lambda: {"port": 1})
        def conflict(*_args):
            raise Refusal("Conflict", True)
        old = SimpleNamespace(source_revision=lambda _source: old_revision, grant=grant, close=lambda: calls.append("old-close"))
        fresh = SimpleNamespace(source_revision=lambda _source: {**old_revision, "epoch": "fresh"}, grant=grant,
                                capabilities=lambda: {"port": 2}, replace_source=conflict, close=lambda: calls.append("fresh-close"))
        sdk = SimpleNamespace(LocalContextClient=Client, LocalBrokerError=Refusal,
                              LocalBrokerConnection=SimpleNamespace(from_config=lambda _private: "retired"),
                              LocalContextBroker=lambda *_args, **_kwargs: fresh)
        admitted = {"schedule_profile": SCHEDULE, "registered_case": "synthetic", "registered_case_binding": {},
                    "output": str(self.directory), "snapshot_python": sys.executable, "config": {"variant": "reference"}}
        class SyntheticCapture(Capture):
            def run_protocol(inner, body, stdout, _stderr, _prefix):
                request = json.loads(body)
                label = request["label"]
                saved = {"synthetic_closed_fixture": True, "sequence": sequence(request["applied"], label, SCHEDULE)}
                destination = self.directory / ("snapshot-" + label)
                destination.mkdir()
                (destination / "result.json").write_bytes(encoded(saved))
                stdout.write(encoded({"snapshot": saved, "label": label}))
                return SimpleNamespace(returncode=0)
        capture = SyntheticCapture(admitted)
        capture.next_applied = 15
        witness = {}
        handoff = python_maintenance(old, sdk, "durable-acceptance-contract", {}, recipe(100, "small-source"), capture, witness)
        self.assertIs(handoff.owner, fresh)
        self.assertFalse(hasattr(Client("retired"), "close"))
        self.assertNotIn("authority_cleanup_errors", witness)
        self.assertNotIn("old_client_cleanup_error_class", witness)
        self.assertEqual(witness["before"]["snapshot"]["sequence"], 20)
        self.assertEqual(witness["after"]["snapshot"]["sequence"], 21)
        self.assertEqual(witness["authority"]["old_grant"], {"code": "Transport", "dispatched": False})
        self.assertEqual(len(maintenance_readers(fresh, sdk, [{"source": source} for source in ("small", "corpus", "small", "corpus")])), 4)
        self.assertEqual([view["allowed_sources"] for view in calls if type(view) is dict and view["id"].startswith("maintenance-reader-")], [["small"], ["corpus"], ["small"], ["corpus"]])
        for index in range(15, 39):
            record = capture(fresh, f"ack-{index:02d}", index, None)
            self.assertEqual(record["snapshot"]["sequence"], index + 7)
        self.assertEqual(capture(fresh, "restored-closed", 38, None)["snapshot"]["sequence"], 46)

    def test_actor_maintenance_replaces_no_close_readers_and_closes_fresh_owner(self) -> None:
        import durable_acceptance_actor as actor
        import durable_acceptance_controller as controller
        created = []
        closed = []
        handoffs = []
        state = {"index": 0}
        class AfterMaintenance(Exception):
            pass
        class Client:
            def __init__(self, connection, **_options):
                self.connection = connection
                created.append(self)
        class Owner:
            def __init__(self, name):
                self.name = name
            def source_revision(self, _source):
                if self.name == "fresh":
                    raise AfterMaintenance("controlled stop after reader replacement")
                return {"version": str(state["index"]), "epoch": "old"}
            def grant(self, view, *, limits):
                self_outer.assertEqual(limits, {"max_proposal_documents": 8})
                return {"owner": self.name, "view": view}
            def close(self):
                closed.append(self.name)
        self_outer = self
        old, fresh = Owner("old"), Owner("fresh")
        sdk = SimpleNamespace(LocalContextBroker=lambda *_args, **_options: old, LocalContextClient=Client)
        documents = [{"id": f"doc-{index:05d}", "source": "small" if index < 20 else "corpus"} for index in range(21)]
        admitted = {"config": {"domain": "controlled", "worker": {"path": "/synthetic/worker"},
                    "documents": 100, "variant": "reference"}, "recipe": {"target_source": "small"},
                    "output": str(self.directory), "execution": {"schema": "cigar.durable-acceptance-execution.v2", "store_max_database_bytes": 3 * 1024**2}}
        def planned(_value, _domain, index):
            state["index"] = index
            phase = "steady" if index < 14 else "maintenance" if index < 26 else "pressure"
            return {"intent": {"index": index, "phase": phase, "source": "small", "before": index}}
        def mutate(_owner, _variant, plan, raw, **_options):
            row = {"index": plan["intent"]["index"], "outcome": "ok", "started_ns": "10", "finished_ns": "20"}
            raw["updates"].append(row)
            return row
        def read_client(_client, _document, **options):
            return {"status": "ok", "started_ns": "0", "finished_ns": "30", "reader_index": options["reader_index"]}
        def maintenance(owner, _sdk, _domain, _options, _value, _capture, witness):
            self.assertIs(owner, old)
            handoffs.append(owner)
            owner.close()
            action = {"phase": "maintenance", "status": "verified", "controlled_fixture": True}
            witness.update(action)
            return SimpleNamespace(owner=fresh, action=action)
        hooks = {"phase": lambda phase, _owner: {"phase": phase, "status": "verified"},
                 "process_observation": lambda _owner: {"controlled_fixture": True}}
        with patch.object(actor, "seed"), patch.object(actor, "corpus", return_value=documents), \
             patch.object(actor, "mutation", side_effect=planned), patch.object(actor, "mutate", side_effect=mutate), \
             patch.object(actor, "read", side_effect=read_client), patch.object(controller, "python_maintenance", side_effect=maintenance):
            raw = actor.run_case(admitted, sdk, lambda _owner, label, _applied, _counter: {"label": label}, hooks)
        self.assertEqual(raw["failed_stage"], "mutation-14")
        self.assertEqual(raw["error_class"], "AfterMaintenance")
        self.assertEqual((len(raw["updates"]), len(raw["reads"]), len(raw["snapshots"])), (14, 48, 15))
        self.assertEqual(handoffs, [old])
        self.assertEqual(closed, ["old", "fresh"])
        self.assertEqual(len(created), 8)
        self.assertTrue(all(not hasattr(client, "close") for client in created))
        self.assertEqual([client.connection["owner"] for client in created], ["old"] * 4 + ["fresh"] * 4)
        self.assertEqual([client.connection["view"]["id"] for client in created[4:]],
                         [f"maintenance-reader-{index}" for index in range(4)])
        self.assertNotIn("cleanup_error_class", raw)

    def test_actual_node_maintenance_success_returns_owner_and_continuous_capture(self) -> None:
        module = (Path(__file__).parent / "durable_acceptance_actor.mjs").resolve().as_uri()
        program = """
import assert from 'node:assert/strict';import {mkdirSync,writeFileSync} from 'node:fs';import {join} from 'node:path';
const {checkpointMaintenance,maintenanceReaders,ControlledFileBackend}=await import(process.argv[1]);
const output=process.argv[2],calls=[],oldRevision={version:'18',epoch:'old'};
class Refusal extends Error {constructor(code,dispatched){super('private');this.code=code;this.dispatched=dispatched;}}
const grant=async(view,options)=>{assert.deepEqual(options,{limits:{max_proposal_documents:8}});calls.push(view);return {export:()=>({port:1})};};
const old={sourceRevision:async()=>oldRevision,grant,close:async()=>{}};
const fresh={sourceRevision:async()=>({...oldRevision,epoch:'fresh'}),grant,capabilities:async()=>({port:2}),replaceSource:async()=>{throw new Refusal('Conflict',true)},close:async()=>{}};
class Client {constructor(connection){this.connection=connection;}async compile(){if(this.connection==='retired')throw new Refusal('Transport',false);return {ticket:'private'}}async explain(){throw new Refusal('AccessDenied',true)}async close(){}}
const sdk={LocalContextClient:Client,LocalBrokerError:Refusal,LocalBrokerConnection:{fromConfig:()=> 'retired'},LocalContextBroker:{create:async()=>fresh}};
const admitted={output,store_directory:join(output,'synthetic-store'),registered_case:'synthetic',registered_case_binding:{},config:{variant:'reference'},execution:{execution_registration:{}}};
class Backend extends ControlledFileBackend {
 async call(_mode,request){const seq=request.label==='maintenance-before'?20:request.label==='maintenance-after'?21:request.label==='restored-closed'?46:request.applied+7;
 const snapshot={synthetic_closed_fixture:true,sequence:seq},directory=join(output,'snapshot-'+request.label);mkdirSync(directory);writeFileSync(join(directory,'result.json'),JSON.stringify(snapshot),{flag:'wx'});return {value:{snapshot,label:request.label},elapsed:'1'};}
 async mutation(){return {replacement:[],provenance:{}};}
}
const backend=new Backend(admitted,'unused',{},()=>{throw new Error('must not spawn')}),witness={};backend.nextApplied=15;
const handoff=await checkpointMaintenance(old,sdk,'domain',{}, {target_source:'small',documents:100},backend,witness);
assert.equal(handoff.owner,fresh);assert.equal(witness.before.snapshot.sequence,20);assert.equal(witness.after.snapshot.sequence,21);
assert.deepEqual(witness.authority.old_grant,{code:'Transport',dispatched:false});
assert.equal((await maintenanceReaders(fresh,sdk,['small','corpus','small','corpus'].map(source=>({source})))).length,4);
assert.deepEqual(calls.filter(view=>view.id.startsWith('maintenance-reader-')).map(view=>view.allowed_sources),[['small'],['corpus'],['small'],['corpus']]);
for(let index=15;index<=38;index++)assert.equal((await backend.capture('ack-'+String(index).padStart(2,'0'),index,null)).snapshot.sequence,index+7);
assert.equal((await backend.capture('restored-closed',38,null)).snapshot.sequence,46);console.log('paired-node-maintenance-continuity-ok');
"""
        result = subprocess.run([node_executable(), "--input-type=module", "-e", program, module, str(self.directory)],
                                capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "paired-node-maintenance-continuity-ok")


if __name__ == "__main__":
    unittest.main()
