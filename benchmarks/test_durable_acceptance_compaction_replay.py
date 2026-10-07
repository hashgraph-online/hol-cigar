"""Closed SQLite replay with explicitly SYNTHETIC native/process histories.

No subprocess, SDK, native compactor, OS observer, or acceptance sample is used.
The SQL comparison is real; a plain copy does not establish compaction execution.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import compact_copy_evidence as evidence
import durable_acceptance_reduce as subject
from durable_acceptance import binding, encoded
from durable_acceptance_rules import COMPACT_PROFILE, STDIO_COMPACT_PROFILE, analysis_policy
from test_compact_copy_evidence import identity, prepared, private_write
from test_durable_acceptance_reduce import resource_fixture


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    private_write(path, encoded(value))


def replace(path, value):
    path.write_bytes(encoded(value))


def replay_fixture(root, runtime, version, profile=COMPACT_PROFILE):
    """Build every consumed original record directly, without invocation mocks."""
    if profile not in (COMPACT_PROFILE, STDIO_COMPACT_PROFILE):
        raise ValueError("synthetic fixture profile")
    stdio = profile == STDIO_COMPACT_PROFILE
    case = root / "case"
    comparison = case / "compaction/comparison"
    comparison.mkdir(parents=True)
    request = prepared(comparison, version)
    inner = json.loads(Path(request["inputs"]["cli_report"]["path"]).read_bytes())["result"]
    native_report = comparison / "compact-native.json"
    write(native_report, {"ok": True, "result": inner})
    request["schema"] = "cigar.compact-copy-native-evidence-request.v2"
    request["input_profile"] = "owned-closed-native-copies.v2"
    del request["inputs"]["cli_report"]
    request["inputs"]["native_report"] = {"path": str(native_report), "identity": identity(native_report)}
    write(comparison / "compact-request.json", request)
    verified = evidence.verify(request)
    original_dirs = {"source": root / "original-source", "output": root / "original-output"}
    originals = {}
    for role in ("source", "output", "manifest"):
        directory = original_dirs["source" if role == "source" else "output"]
        directory.mkdir(exist_ok=True)
        target = directory / ("manifest.json" if role == "manifest" else "broker.sqlite3")
        shutil.copyfile(Path(request["inputs"][role]["path"]), target)
        target.chmod(0o600)
        originals[role] = {"path": str(target), "identity": identity(target)}
    worker = root / "SYNTHETIC-worker-not-executed"
    private_write(worker, b"not an executable; synthetic descriptor only\n")
    worker_binding = binding(worker)
    spec = {"worker": worker_binding, "max_cells": 100000, "max_proof_bytes": 1024**2,
            "timeout_seconds": 30, "max_checkpoint_bytes": 1024**2,
            "preflight_flag": "--broker-compact-capabilities-stdio-v2" if stdio else "--broker-compact-capabilities-gated",
            "copy_flag": "--broker-compact-copy-stdio-v2" if stdio else "--broker-compact-copy-gated",
            "completion_protocol": "owned-stdio-release-byte.v2" if stdio else "owned-fd-release-byte.v1"}
    manifest = {"schedule_profile": profile, "compactor": spec, "store_max_database_bytes": 1024**2}
    registered = {"store_directory": str(original_dirs["source"]),
                  "compacted_store_directory": str(original_dirs["output"]),
                  "prepared_config": {"synthetic": "case-binding"}}
    execution = {"synthetic": "execution-binding"}
    config = {"runtime": runtime, "variant": "candidate" if version == 3 else "reference",
              "domain": "fixture", "documents": 100}
    resources = {"births": {}, "compactor_starts": {}, "compactor_terminals": {},
                 "compactor_closing": {}, "protocol_starts": {}, "protocol_terminals": {},
                 "protocol_closing": {}}
    journal = []
    attempts = []
    for index, name in enumerate(("preflight", "copy")):
        role = "compactor-" + name
        start_ns = 11 + 30 * index
        birth = str(index + 1) * 64
        pid = 100 + index
        start = {"pid": pid, "birth_id": birth, "executable": worker_binding,
                 "monotonic_ns": str(start_ns)}
        terminal = {**start, "returncode": 0, "monotonic_ns": str(start_ns + 14)}
        resources["births"][role] = birth
        resources["compactor_starts"][role] = start
        resources["compactor_terminals"][role] = terminal
        resources["compactor_closing"][role] = start_ns + 9
        sample = {role: {"pid": pid, "birth_id": birth, "rss_bytes": 4096}}
        response = {"status": "ok", "observation": sample}
        write(case / f"resources/request-{index:04d}.json", {"operation": "sample", "role": role, "pid": pid})
        write(case / f"resources/response-{index:04d}.json", response)
        journal.append({"kind": "sample", "monotonic_ns": str(start_ns + 4), "processes": sample})
        storage = {"max_database_bytes": 1024**2, "max_checkpoint_bytes": 1024**2, "max_journal_records": 3}
        stdin = (b"\n" if stdio else b"") if index == 0 else encoded({"schema": "cigar.storage-compact-request.v1",
            "required_capability": "storage.compact-copy.v1", "domain": "fixture", "mode": request["mode"],
            "source": {"directory": registered["store_directory"], "create_directory": False, **storage},
            "destination": {"directory": registered["compacted_store_directory"], "create_directory": True, **storage},
            "graph": {"max_documents": 101}, "timeout_seconds": 30, "max_cells": 100000, "max_proof_bytes": 1024**2})
        folder = case / "compaction" / name
        folder.mkdir()
        private_write(folder / "stdin.json", stdin)
        stdout = encoded({"schema": "cigar.storage-compact-capabilities.v1", "capability": "storage.compact-copy.v1", "supported": True}) if index == 0 else native_report.read_bytes()
        private_write(folder / "stdout", stdout)
        argv = [str(worker), spec["preflight_flag" if index == 0 else "copy_flag"], *(["owned-stdio-release-byte.v2"] if stdio else ["pipe", "3"])]
        write(folder / "command.json", {"argv": argv, "worker": worker_binding, "stdin_sha256": hashlib.sha256(stdin).hexdigest(), **({"completion_protocol": "owned-stdio-release-byte.v2"} if stdio else {})})
        attempt = {"argv": argv, "role": role, "status": "ok", "cleanup_complete": True,
                   "identity": {"birth_id": birth, "executable": worker_binding}, "pid": pid,
                   "started_ns": str(start_ns - 1), "finished_ns": str(start_ns + 19),
                   "returncode": 0, "completion_sample": response}
        write(folder / "terminal.json", attempt)
        attempts.append(attempt)
    saved = {"profile": profile, "status": "verified-closed-before-activation", "activated": False,
             "comparison": verified, "source_pre_operation": {**originals["source"], "observed_ns": "1"},
             "source_post_operation": {**originals["source"], "observed_ns": "70"},
             "retained_files": {role: {"original": value} for role, value in originals.items()},
             "native_attempts": attempts, "verification_finished_ns": "80",
             "originals_before_activation": {role: {**value, "observed_ns": "90"} for role, value in originals.items()}}
    action = {"profile": profile, "status": "verified", "outcome": "ok", "activated": True,
              "closed_ns": "2", "source_closed_finished_ns": "3", "compacted_closed_finished_ns": "100",
              "reopened_ns": "130", "compaction": saved}
    activation = {"activated": False, "originals": deepcopy(saved["originals_before_activation"]), "checked_ns": "115"}
    action["activation_check"] = activation
    write(case / "compaction/action.json", saved)
    write(case / "compaction/activation-check.json", activation)
    for label, role in (("source-closed", "source"), ("compacted-closed", "output")):
        write(case / f"snapshot-{label}/result.json", {"decoder": {"inputs": {"database": verified["inputs"][role]}}})
    controls = [("activation-check", case / "compaction/protocol-activation", activation)]
    if runtime == "python":
        controls.append(("verification", comparison / "protocol-verification", verified))
    else:
        prepared_body = {"synthetic": "original prepare witness"}
        write(case / "compaction/prepared.json", prepared_body)
        controls += [("prepare", case / "protocol-1-compact-prepare", prepared_body),
                     ("finish", case / "protocol-2-compact-finish", saved)]
    for index, (operation, prefix, output) in enumerate(controls):
        role, pid, birth = f"protocol-{index + 1}", 200 + index, str(index + 4) * 64
        start_ns = {"activation-check": 110, "prepare": 4, "finish": 65, "verification": 75}[operation]
        end_ns = {"activation-check": 120, "prepare": 6, "finish": 95, "verification": 85}[operation]
        start = {"pid": pid, "birth_id": birth, "monotonic_ns": str(start_ns)}
        resources["protocol_starts"][role] = start
        resources["protocol_terminals"][role] = {**start, "returncode": 0, "monotonic_ns": str(end_ns)}
        resources["protocol_closing"][role] = end_ns - 1
        request_body = {"schema": "cigar.acceptance-compact-verification.v1" if operation == "verification" else "cigar.acceptance-compact-control.v1",
                        "registered_case": "synthetic", "registered_case_binding": registered["prepared_config"], "execution_registration": execution}
        request_body["verification_request" if operation == "verification" else "operation"] = request if operation == "verification" else operation
        write(Path(str(prefix) + ".request.json"), request_body)
        write(Path(str(prefix) + ".stdout"), output)
        write(Path(str(prefix) + ".spawn-gate.json"), {"pid": pid, "parent_pid": 999, "role": role,
              "identity": {"birth_id": birth}, "monitor_directory": str(case / "resources"), "completion_profile": profile})
        ending = {"pid": pid, "role": role, "birth_id": birth, "completion_profile": profile}
        write(case / f"resources/{role}.ending.json", ending)
        write(case / f"resources/{role}.ending-observed.json", {**ending, "closing_recorded": True})
    private_write(case / "resources/samples.jsonl", b"".join(encoded(item) for item in journal))
    return case, config, manifest, registered, action, resources, execution


def replay(values):
    case, config, manifest, registered, action, resources, execution = values
    return subject.replay_compaction(case, config, manifest, registered, action, resources, execution_binding=execution)


class CompactionReplayTests(unittest.TestCase):
    def test_new_stdio_four_runtime_codec_full_closed_sql_replays(self):
        for runtime in ("python", "node"):
            for version in (1, 3):
                with self.subTest(runtime=runtime, version=version), tempfile.TemporaryDirectory() as temporary:
                    values = replay_fixture(Path(temporary).resolve(), runtime, version, STDIO_COMPACT_PROFILE)
                    result = replay(values)
                    self.assertEqual(values[2]["schedule_profile"], STDIO_COMPACT_PROFILE)
                    self.assertFalse(result["comparison"]["native_runtime_parity_qualified"])
                    self.assertFalse(result["origin_authenticated"])

    def test_new_profile_resource_parser_retains_protocol_closing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / "case"
            root.mkdir()
            raw, owned, host, worker = resource_fixture(root)
            journal_path = root / "resources/samples.jsonl"
            records = [json.loads(line) for line in journal_path.read_bytes().splitlines()]
            insertion = next(index for index, record in enumerate(records) if record["kind"] == "coverage-ended")
            additions = []
            for offset, role in enumerate(("compactor-preflight", "compactor-copy")):
                pid = 20 + offset
                birth = f"{pid:064x}"
                additions.extend([
                    {"kind": "start", "role": role, "pid": pid, "birth_id": birth,
                     "rss_bytes": 10, "executable": worker,
                     "observation_started_ns": "90", "observation_finished_ns": "91"},
                    {"kind": "closing", "role": role, "pid": pid, "terminal": False},
                    {"kind": "terminal", "role": role, "pid": pid, "birth_id": birth, "returncode": 0},
                ])
            records[insertion:insertion] = additions
            for index, record in enumerate(records):
                record["sequence"] = index
                record["monotonic_ns"] = str(101 + index)
            body = b"".join(encoded(record) for record in records)
            journal_path.write_bytes(body)
            result_path = root / "resources/monitor-result.json"
            result = json.loads(result_path.read_bytes())
            result["journal_sha256"] = hashlib.sha256(body).hexdigest()
            result["records"] = len(records)
            result["sampled_peak_rss_bytes"].update({"compactor-preflight": 10, "compactor-copy": 10})
            replace(result_path, result)
            _, proof = subject.resource_evidence(root, raw, owned, host, worker, host, 100, worker)
            expected = next(int(record["monotonic_ns"]) for record in records if record["kind"] == "closing" and record["role"] == "protocol-0")
            self.assertEqual(proof.get("protocol_closing"), {"protocol-0": expected})

    def test_four_runtime_codec_positive_closed_sql_replays(self):
        for runtime in ("python", "node"):
            for version in (1, 3):
                with self.subTest(runtime=runtime, version=version), tempfile.TemporaryDirectory() as temporary:
                    result = replay(replay_fixture(Path(temporary).resolve(), runtime, version))
                    self.assertIs(result["origin_authenticated"], False)
                    self.assertIsNone(result["physical_write_bytes"])

    def test_closed_action_status_profile_and_plain_activation_required(self):
        for field, value in (("status", "failed"), ("profile", "checkpoint-maintenance-resume.v2"), ("activated", 0), ("activated", True)):
            with self.subTest(field=field, value=value), tempfile.TemporaryDirectory() as temporary:
                values = replay_fixture(Path(temporary).resolve(), "python", 1)
                values[4]["compaction"][field] = value
                replace(values[0] / "compaction/action.json", values[4]["compaction"])
                with self.assertRaisesRegex(ValueError, "ClosedCompactionActionRequired"):
                    replay(values)

    def test_phase_profile_status_outcome_and_plain_activation_required(self):
        for field, value in (("status", "failed"), ("profile", "checkpoint-maintenance-resume.v2"), ("outcome", "unknown"), ("activated", 1), ("activated", False)):
            with self.subTest(field=field, value=value), tempfile.TemporaryDirectory() as temporary:
                values = replay_fixture(Path(temporary).resolve(), "node", 3)
                values[4][field] = value
                with self.assertRaisesRegex(ValueError, "VerifiedCompactionPhaseRequired"):
                    replay(values)

    def test_missing_or_wrong_birth_ending_ack_refused(self):
        for corruption in ("missing", "birth", "boolean"):
            with self.subTest(corruption=corruption), tempfile.TemporaryDirectory() as temporary:
                values = replay_fixture(Path(temporary).resolve(), "python", 3)
                path = values[0] / "resources/protocol-1.ending-observed.json"
                if corruption == "missing":
                    path.unlink()
                else:
                    body = json.loads(path.read_bytes())
                    body["birth_id" if corruption == "birth" else "closing_recorded"] = "f" * 64 if corruption == "birth" else 1
                    replace(path, body)
                with self.assertRaisesRegex(ValueError, "OriginalCompactionProtocolClosingJoin"):
                    replay(values)

    def test_missing_or_late_original_protocol_closing_refused(self):
        for late in (False, True):
            with self.subTest(late=late), tempfile.TemporaryDirectory() as temporary:
                values = replay_fixture(Path(temporary).resolve(), "node", 1)
                if late:
                    values[5]["protocol_closing"]["protocol-1"] = 121
                else:
                    del values[5]["protocol_closing"]["protocol-1"]
                with self.assertRaisesRegex(ValueError, "OriginalCompactionProtocolClosingJoin"):
                    replay(values)

    def test_metric_only_profile_hash_never_claims_raw_compaction(self):
        metrics = {name: 1.0 for name in ("ack_median_ms", "steady_ack_median_ms", "application_bytes_per_update", "steady_read_p99_ms", "maintenance_read_p99_ms", "pressure_read_p99_ms", "restore_ms")}
        values = [deepcopy(metrics) for _ in range(8)]
        result = subject.score_pairs(values, values, seed=0, benefit_required=False, profile=COMPACT_PROFILE)
        self.assertEqual(result["rules_sha256"], analysis_policy(COMPACT_PROFILE)[1])
        self.assertIs(result["compaction_covered"], False)
        self.assertIs(result["release_qualified"], False)
