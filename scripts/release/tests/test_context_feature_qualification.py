"""Real source-pinned synthetic raw replays, never release evidence."""

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import context_feature_qualification as feature
import context_release_assessment as assessment
from release_lib import ReleaseError


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SOURCE_ROOT = Path(feature.__file__).resolve().parents[2]
memory = load("fixture_memory", SOURCE_ROOT / "benchmarks/endurance_evidence.py")
durable = load("fixture_durable", SOURCE_ROOT / "benchmarks/durable_update_evidence.py")
retrieval = None


def processes(worker=0, growth=0):
    return {
        role: {
            "pid": index + 1 + (worker * 100 if role == "worker" else 0),
            "birth_id": hashlib.sha256(
                f"{role}-{worker if role == 'worker' else 0}".encode()
            ).hexdigest(),
            "rss_bytes": 20 * memory.MIB + (growth if role == "node-0" else 0),
        }
        for index, role in enumerate(memory.ROLES)
    }


def memory_rows(study="uninterrupted", dedicated=True):
    duration = 72 * 3600 if study == "uninterrupted" else 24 * 3600
    yield {
        "kind": "start",
        "elapsed_seconds": 0,
        "processes": processes(),
        "dedicated_host": dedicated,
        "forced_gc": False,
    }
    worker = 0
    periods = dict(memory.PERIODS)
    if study == "recovery":
        periods["restart"] = 3600
    # Five-second samples test the registered maximum gap boundary. Full
    # duration is synthetic evidence in a validator unit test, never a soak.
    for tick in range(5, duration, 5):
        yield {
            "kind": "sample",
            "elapsed_seconds": tick,
            "processes": processes(worker),
        }
        offset = 0
        for phase, period in periods.items():
            if tick % period == 0:
                offset += 0.02
                yield {
                    "kind": "maintenance-start",
                    "elapsed_seconds": tick + offset,
                    "phase": phase,
                    "number": tick // period,
                }
                if phase == "restart":
                    worker += 1
                yield {
                    "kind": "maintenance-end",
                    "elapsed_seconds": tick + offset + 0.01,
                    "phase": phase,
                    "number": tick // period,
                    "processes": processes(worker),
                }
    yield {"kind": "complete", "elapsed_seconds": duration}
    yield {"kind": "final-verification", "elapsed_seconds": duration + 1}


def sha(value):
    return hashlib.sha256(str(value).encode()).hexdigest()


def durable_plan(counts=(5000,), cohorts=8, purpose="development"):
    return {
        "schema": "cigar.durable-update-plan.v1",
        "id": "synthetic-boundary-tests",
        "purpose": purpose,
        "seed": 42,
        "cohorts": cohorts,
        "document_counts": list(counts),
        "runtimes": list(durable.RUNTIMES),
        "workloads": list(durable.WORKLOADS),
        "updates_per_phase": 12,
        "warmup_updates": 2,
        "min_reads_per_phase": 32,
        "variants": {
            name: {
                "worker_sha256": sha(name),
                "sdk_sha256": {
                    runtime: sha(name + runtime) for runtime in durable.RUNTIMES
                },
                "store_mode": "sqlite-checkpoint.v1"
                if name == "reference"
                else "sqlite-rows.v1",
            }
            for name in durable.VARIANTS
        },
        "fixtures": {str(n): sha(n) for n in counts},
        "durability": dict(durable.DURABILITY),
        "environment_sha256": sha("test-only"),
    }


def durable_rows(registration):
    result = []
    for count, runtime, workload, cohort in durable.schedule(registration):
        first = durable.first_variant(registration, (count, runtime, workload, cohort))
        for variant in (first, next(v for v in durable.VARIANTS if v != first)):
            artifact = registration["variants"][variant]
            updates = []
            for index in range(38):
                phase = "warmup" if index < 2 else durable.PHASES[(index - 2) // 12]
                updates.append(
                    {
                        "index": index,
                        "phase": phase,
                        "intent_sha256": sha((count, workload, index)),
                        "status": "ok",
                        "ack_ms": 10 if variant == "reference" else 4,
                        "started_ns": index * 100_000_000,
                        "finished_ns": index * 100_000_000
                        + (10_000_000 if variant == "reference" else 4_000_000),
                        "application_bytes": 10000 if variant == "reference" else 1000,
                        "physical_write_bytes": None,
                        "logical_byte_method": "native-logical"
                        if variant == "candidate"
                        else "independent-logical-trace",
                        "evidence_sha256": sha((count, workload, index, "state")),
                        "phase_us": dict.fromkeys(
                            (
                                "mutation_and_index",
                                "encode_and_hash",
                                "sqlite_statements",
                                "durable_commit",
                                "unattributed",
                            )
                        ),
                    }
                )
            result.append(
                {
                    "schema": "cigar.durable-update-cohort.v1",
                    "documents": count,
                    "runtime": runtime,
                    "workload": workload,
                    "cohort": cohort,
                    "variant": variant,
                    "launch_ordinal": 0
                    if variant
                    == durable.first_variant(
                        registration, (count, runtime, workload, cohort)
                    )
                    else 1,
                    "process_identity": f"synthetic-{count}-{runtime}-{workload}-{cohort}-{variant}",
                    "worker_sha256": artifact["worker_sha256"],
                    "sdk_sha256": artifact["sdk_sha256"][runtime],
                    "store_mode": artifact["store_mode"],
                    "durability": dict(durable.DURABILITY),
                    "fixture_sha256": sha(count),
                    "environment_sha256": sha("test-only"),
                    "status": "ok",
                    "error_code": None,
                    "updates": updates,
                    "reads": [
                        {
                            "phase": phase,
                            "status": "ok",
                            "duration_ms": 2,
                            "started_ns": (2 + phase_index * 12) * 100_000_000 + 1000,
                            "finished_ns": (2 + phase_index * 12) * 100_000_000
                            + 2_001_000,
                        }
                        for phase_index, phase in enumerate(durable.PHASES)
                        for _ in range(32)
                    ],
                    "restore": {
                        "status": "ok",
                        "duration_ms": 10,
                        "evidence_sha256": updates[-1]["evidence_sha256"],
                        "fresh_authority": True,
                        "old_grant_refused": True,
                        "old_ticket_refused": True,
                    },
                    "peak_rss_bytes": 100000,
                    "proof_sha256": sha(
                        (count, runtime, workload, cohort, variant, "raw")
                    ),
                }
            )
    return result


def retrieval_plan():
    return {
        "schema": "cigar.retrieval-plan.v1",
        "id": "unit-test-only",
        "purpose": "development",
        "seed": 150015,
        "domains": list(retrieval.DOMAINS),
        "budgets": list(retrieval.BUDGETS),
        "methods": list(retrieval.METHODS),
        "bootstrap_samples": retrieval.BOOTSTRAP_SAMPLES,
        "minimum_clusters": retrieval.MIN_CLUSTERS,
        "split_protocol_sha256": "a" * 64,
    }


def inventory(clusters=1):
    tasks = []
    for domain in retrieval.DOMAINS:
        for index in range(clusters):
            prefix = f"{domain}-{index}"
            tasks.append(
                {
                    "id": prefix,
                    "domain": domain,
                    "cluster": prefix,
                    "expectation": "answerable",
                    "authorized_ids": [prefix + "-a", prefix + "-b"],
                    "support_ids": [prefix + "-a"],
                    "contradiction_ids": [prefix + "-b"],
                    "mandatory_ids": [],
                }
            )
    return {
        "schema": "cigar.retrieval-tasks.v1",
        "tuning_document_ids": [],
        "tasks": tasks,
    }


def predictions(tasks):
    for task in tasks.values():
        for budget in retrieval.BUDGETS:
            for method in retrieval.METHODS:
                yield {
                    "task": task["id"],
                    "budget": budget,
                    "method": method,
                    "status": "ok",
                    "selected_ids": [task["id"] + "-a"]
                    if method == retrieval.BASELINE
                    else [task["id"] + "-a", task["id"] + "-b"],
                    "rendered_tokens": 100,
                    "error_code": None,
                }


def retrieval_bundle(root):
    """Synthetic bytes exercise the artifact verifier, never installed releases."""
    tasks = retrieval.validate_tasks(inventory(clusters=8))
    protocol = b"synthetic verifier fixture; independence not established\n"
    registration = retrieval_plan()
    registration["split_protocol_sha256"] = hashlib.sha256(protocol).hexdigest()
    files = {
        "plan": ("plan", json.dumps(registration).encode()),
        "tasks": ("tasks", json.dumps(inventory(clusters=8)).encode()),
        "observations": (
            "observations",
            b"".join((json.dumps(row) + "\n").encode() for row in predictions(tasks)),
        ),
        "evaluator": ("evaluator", Path(retrieval.__file__).read_bytes()),
        "evaluator_base": (
            "evaluator",
            (retrieval.BASE / "evaluation.py").read_bytes(),
        ),
        "split_protocol": ("oracle", protocol),
        "baseline_package": ("package", b"baseline synthetic archive placeholder"),
        "candidate_package": ("package", b"candidate synthetic archive placeholder"),
        "baseline_worker": ("worker", b"baseline synthetic worker placeholder"),
        "candidate_worker": ("worker", b"candidate synthetic worker placeholder"),
    }
    artifacts, bindings = [], {}
    for name, (role, payload) in files.items():
        path = name.replace("_", "-") + ".fixture"
        (root / path).write_bytes(payload)
        binding = name.replace("_", "-")
        artifacts.append(
            {
                "id": binding,
                "role": role,
                "path": path,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "bytes": len(payload),
            }
        )
        bindings[name] = binding
    manifest = {
        "schema": "cigar.retrieval-manifest.v1",
        **bindings,
        "artifacts": artifacts,
    }
    (root / "manifest.json").write_text(json.dumps(manifest))
    return manifest


def clock_fixture():
    plan = {
        "schema": "cigar.broker-endurance-plan.v1",
        "platform": "aarch64-apple-darwin",
        "host_clock": {
            "schema": "cigar.host-clock.v2",
            "continuous_source": "mach_continuous_time",
            "timebase_numer": 125,
            "timebase_denom": 3,
            "monotonic_implementation": "synthetic-mach-clock",
        },
        "configuration": {
            "purpose": "diagnostic",
            "study": "uninterrupted",
            "seconds": 60,
            "max_unexplained_gap_seconds": 5,
            "max_maintenance_seconds": 30,
        },
    }
    events = [
        ("start", 0),
        ("cycle", 0.01),
        ("cycle", 1),
        ("maintenance-start", 2),
        ("maintenance-end", 2.5),
        ("cycle", 2.6),
        ("cycle", 3.5),
        ("duration-complete", 60),
        ("final-verification", 60.2),
    ]
    actors = list(range(101, 113))
    processes = {"host": {"pid": 10}, "worker": {"pid": 100}}
    for index, pid in enumerate(actors):
        processes[("node" if index % 2 else "python") + "-" + str(index // 2)] = {
            "pid": pid
        }
    primary, projected = [], []
    for kind, elapsed in events:
        mono = 10**12 + round(elapsed * 10**9)
        row = {
            "sequence": len(primary),
            "kind": kind,
            "elapsed_seconds": elapsed,
            "host_clock": {
                "monotonic_ns": mono,
                "monotonic_end_ns": mono + 1000,
                "wall_time_ns": 10**18 + mono + 500,
                "boot_time_ns": mono + 10**9 + 500,
            },
        }
        if kind == "start":
            row.update(actor_pids=actors, worker_pid=100)
        elif kind == "cycle":
            row["worker_pid"] = 100
        if kind.startswith("maintenance-"):
            row.update(phase="mutation", number=1)
        primary.append(row)
        if elapsed in (0.01, 2.6):
            continue
        other = {
            "sequence": len(projected),
            "kind": "sample"
            if kind == "cycle"
            else "complete"
            if kind == "duration-complete"
            else kind,
            "elapsed_seconds": elapsed,
        }
        if kind.startswith("maintenance-"):
            other.update(phase="mutation", number=1)
        if kind in ("start", "cycle", "maintenance-end"):
            other["processes"] = copy.deepcopy(processes)
        projected.append(other)
    return plan, primary, projected


class FeatureReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name).resolve()
        cls.sources = {
            name: feature.digest(SOURCE_ROOT / name) for name in feature.DEPENDENCIES
        }
        global retrieval
        retrieval = feature.load_sources(SOURCE_ROOT, cls.sources)["retrieval"]
        cls.identities = {}
        for name, commit in (("candidate", "b" * 40), ("control", "a" * 40)):
            artifacts = {}
            for role in sorted(feature.ARTIFACTS):
                path = cls.root / (name + "-" + role)
                path.write_bytes((name + role).encode())
                artifacts[role] = path.name
            cls.identities[name] = {
                "source_commit": commit,
                "platform": "x86_64-unknown-linux-gnu",
                "artifacts": artifacts,
            }
        c = {
            k: feature.digest(cls.root / v)
            for k, v in cls.identities["candidate"]["artifacts"].items()
        }
        b = {
            k: feature.digest(cls.root / v)
            for k, v in cls.identities["control"]["artifacts"].items()
        }
        directory = cls.root / "memory"
        directory.mkdir()
        artifacts = {k: sha(k) for k in memory.ARTIFACTS}
        artifacts.update(c)
        artifacts["reducer"] = cls.sources[feature.DEPENDENCIES[1]]
        (directory / "memory-plan.json").write_text(
            json.dumps(
                memory.configuration(
                    "uninterrupted",
                    "acceptance",
                    "x86_64-unknown-linux-gnu",
                    "b" * 40,
                    artifacts,
                )
            )
        )
        with (directory / "process-observations.jsonl").open("w") as stream:
            for seq, row in enumerate(memory_rows()):
                row["sequence"] = seq
                stream.write(json.dumps(row) + "\n")
        directory = cls.root / "durable"
        directory.mkdir()
        plan = durable_plan(counts=durable.COUNTS, cohorts=8, purpose="acceptance")
        for name, values in (("candidate", c), ("reference", b)):
            plan["variants"][name]["worker_sha256"] = values["worker"]
            plan["variants"][name]["sdk_sha256"] = {
                r: values[r + "_archive"] for r in durable.RUNTIMES
            }
        (directory / "plan.json").write_text(json.dumps(plan))
        with (directory / "observations.jsonl").open("w") as stream:
            for row in durable_rows(plan):
                stream.write(json.dumps(row) + "\n")
        for runtime in ("python", "node"):
            directory = cls.root / ("retrieval-" + runtime)
            directory.mkdir()
            manifest = retrieval_bundle(directory)
            mapping = {
                "candidate-worker": ("candidate", "worker"),
                "baseline-worker": ("control", "worker"),
                "candidate-package": ("candidate", runtime + "_archive"),
                "baseline-package": ("control", runtime + "_archive"),
            }
            for artifact in manifest["artifacts"]:
                if artifact["id"] in mapping:
                    name, role = mapping[artifact["id"]]
                    body = (
                        cls.root / cls.identities[name]["artifacts"][role]
                    ).read_bytes()
                    (directory / artifact["path"]).write_bytes(body)
                    artifact.update(
                        sha256=hashlib.sha256(body).hexdigest(), bytes=len(body)
                    )
            (directory / "manifest.json").write_text(json.dumps(manifest))
        directory = cls.root / "clock"
        directory.mkdir()
        plan, primary, projected = clock_fixture()
        for name in ("candidate", "control"):
            cls.identities[name + "-mac"] = copy.deepcopy(cls.identities[name])
            cls.identities[name + "-mac"]["platform"] = "aarch64-apple-darwin"
        memory_artifacts = {k: sha(k) for k in memory.ARTIFACTS}
        memory_artifacts.update(c)
        memory_artifacts["reducer"] = cls.sources[feature.DEPENDENCIES[1]]
        memory_plan = memory.configuration(
            "uninterrupted",
            "diagnostic",
            "aarch64-apple-darwin",
            "b" * 40,
            memory_artifacts,
        )
        (directory / "memory-plan.json").write_text(json.dumps(memory_plan))
        plan.update(
            sdk_commit="b" * 40,
            inputs={
                "worker": c["worker"],
                "python.whl": c["python_archive"],
                "node.tgz": c["node_archive"],
            },
            python_executable_sha256=c["python_executable"],
            node_executable_sha256=c["node_executable"],
            memory_plan_sha256=feature.digest(directory / "memory-plan.json"),
        )
        (directory / "plan.json").write_text(json.dumps(plan))
        for name, rows in (
            ("observations.jsonl", primary),
            ("process-observations.jsonl", projected),
        ):
            (directory / name).write_text(
                "".join(json.dumps(row) + "\n" for row in rows)
            )
        cls.files = {
            p.relative_to(cls.root).as_posix(): feature.digest(p)
            for p in cls.root.rglob("*")
            if p.is_file()
        }
        cls.registration = {
            "schema": "cigar.feature-replay-registration.v1",
            "candidate_commit": "b" * 40,
            "sources": cls.sources,
            "files": cls.files,
            "identities": cls.identities,
            "studies": [],
        }

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def register(self, kinds=()):
        value = copy.deepcopy(self.registration)
        value["studies"] = [
            {
                "id": kind,
                "cell": "linux-uninterrupted" if kind == "memory" else "linux-durable",
                "kind": kind,
                "directory": kind,
                "runtime": "mixed",
                "candidate": "candidate",
                "control": "control",
            }
            for kind in kinds
        ]
        return value

    def assess(self, value):
        path = self.root / "registration.json"
        path.write_text(json.dumps(value))
        return feature.assess(self.root, feature.digest(path), SOURCE_ROOT)

    def test_real_memory_plateau_and_full_durable_numeric_replay_remain_partial(self):
        result = self.assess(self.register(("memory", "durable")))
        self.assertTrue(result["studies"][0]["reducer_result"]["memory_plateau_passed"])
        self.assertTrue(result["studies"][1]["reducer_result"]["numeric_gates_passed"])
        self.assertFalse(result["release_qualified"])
        self.assertFalse(
            result["studies"][1]["reducer_result"]["independent_trace_verification"]
        )

    def test_real_two_runtime_retrieval_bundles_are_separate(self):
        value = self.register()
        value["studies"] = [
            {
                "id": "retrieval-" + r,
                "cell": "linux-retrieval",
                "kind": "retrieval",
                "directory": "retrieval-" + r,
                "runtime": r,
                "candidate": "candidate",
                "control": "control",
            }
            for r in ("python", "node")
        ]
        result = self.assess(value)
        self.assertEqual([s["runtime"] for s in result["studies"]], ["python", "node"])
        self.assertTrue(
            all(
                s["reducer_result"]["numerical_gates_passed"] for s in result["studies"]
            )
        )
        self.assertTrue(
            all(
                s["reducer_result"][
                    "independent_input_runtime_and_power_review_required"
                ]
                for s in result["studies"]
            )
        )

    def test_real_clock_replay_and_memory_plan_join(self):
        value = self.register()
        value["studies"] = [
            {
                "id": "clock",
                "cell": "mac-diagnostic",
                "kind": "clock",
                "directory": "clock",
                "runtime": "mixed",
                "candidate": "candidate-mac",
                "control": "control-mac",
            }
        ]
        result = self.assess(value)["studies"][0]["reducer_result"]
        self.assertTrue(result["clock_consistency_passed"])
        self.assertFalse(result["host_suspend_audit_qualified"])

    def test_durable_numeric_failure_is_recomputed_after_rehash(self):
        path = self.root / "durable/observations.jsonl"
        body = path.read_bytes()
        try:
            rows = [json.loads(line) for line in body.splitlines()]
            for row in rows:
                if row["variant"] == "candidate":
                    for update in row["updates"]:
                        update["application_bytes"] = 10000
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            value = self.register(("durable",))
            value["files"]["durable/observations.jsonl"] = feature.digest(path)
            self.assertFalse(
                self.assess(value)["studies"][0]["reducer_result"][
                    "numeric_gates_passed"
                ]
            )
        finally:
            path.write_bytes(body)

    def test_clock_rehashed_foreign_memory_plan(self):
        path = self.root / "clock/memory-plan.json"
        body = path.read_bytes()
        try:
            plan = json.loads(body)
            plan["source_commit"] = "c" * 40
            path.write_text(json.dumps(plan))
            value = self.register()
            value["files"]["clock/memory-plan.json"] = feature.digest(path)
            value["studies"] = [
                {
                    "id": "clock",
                    "cell": "mac-diagnostic",
                    "kind": "clock",
                    "directory": "clock",
                    "runtime": "mixed",
                    "candidate": "candidate-mac",
                    "control": "control-mac",
                }
            ]
            with self.assertRaises(feature.FeatureEvidenceError):
                self.assess(value)
        finally:
            path.write_bytes(body)

    def test_wrong_registration_digest(self):
        self.assess(self.register())
        with self.assertRaises(feature.FeatureEvidenceError):
            feature.assess(self.root, "0" * 64, SOURCE_ROOT)

    def test_unknown_summary_passed_is_not_evidence(self):
        value = self.register()
        value["passed"] = True
        with self.assertRaises(feature.FeatureEvidenceError):
            self.assess(value)

    def test_foreign_candidate_commit(self):
        value = self.register(("memory",))
        value["candidate_commit"] = "c" * 40
        with self.assertRaises(feature.FeatureEvidenceError):
            self.assess(value)

    def test_rehashed_foreign_worker_plan(self):
        path = self.root / "memory/memory-plan.json"
        body = path.read_bytes()
        try:
            plan = json.loads(body)
            plan["artifacts"]["worker"] = "f" * 64
            path.write_text(json.dumps(plan))
            value = self.register(("memory",))
            value["files"]["memory/memory-plan.json"] = feature.digest(path)
            with self.assertRaises(feature.FeatureEvidenceError):
                self.assess(value)
        finally:
            path.write_bytes(body)

    def test_duplicate_cell(self):
        value = self.register(("durable",))
        second = copy.deepcopy(value["studies"][0])
        second["id"] = "other"
        value["studies"].append(second)
        with self.assertRaises(feature.FeatureEvidenceError):
            self.assess(value)

    def test_source_byte_loader_never_consults_cached_loader(self):
        from unittest.mock import patch

        with patch(
            "importlib.machinery.SourceFileLoader.get_code",
            side_effect=AssertionError("cached loader"),
        ):
            modules = feature.load_sources(SOURCE_ROOT, self.sources)
        self.assertTrue(callable(modules["memory"].replay))

    def test_source_dependency_omission(self):
        value = self.register()
        del value["sources"][feature.DEPENDENCIES[5]]
        with self.assertRaises(feature.FeatureEvidenceError):
            self.assess(value)

    def test_windows_loader_uses_pinned_modules_and_restores_imports(self):
        with self.assertRaises(feature.FeatureEvidenceError):
            feature.load_sources(SOURCE_ROOT, self.sources, {"windows"})
        pins = {
            **self.sources,
            **{
                k: feature.digest(SOURCE_ROOT / k) for k in feature.WINDOWS_DEPENDENCIES
            },
        }
        names = (
            "endurance_clock_evidence",
            "endurance_evidence",
            "store_state_evidence",
            "qualification_artifacts",
        )
        previous = [sys.modules.get(name) for name in names]
        modules = feature.load_sources(SOURCE_ROOT, pins, {"windows"})
        self.assertIs(modules["windows"].memory, modules["memory"])
        self.assertIs(modules["windows"].clocks, modules["clock"])
        self.assertIs(
            modules["windows"].store_state_evidence, modules["store_state_evidence"]
        )
        self.assertIs(
            modules["windows"].endurance_inputs,
            modules["qualification_artifacts"].endurance_inputs,
        )
        self.assertEqual(previous, [sys.modules.get(name) for name in names])
        pins["benchmarks/windows_endurance_replay.py"] = "0" * 64
        with self.assertRaisesRegex(
            feature.FeatureEvidenceError, "FeatureInventoryMismatch"
        ):
            feature.load_sources(SOURCE_ROOT, pins, {"windows"})

    def test_windows_registration_rejects_an_unverified_descriptor(self):
        value = self.register(("broker",))
        study = value["studies"][0]
        study["kind"] = "windows"
        for identity in value["identities"].values():
            identity["platform"] = memory.WINDOWS
        value["identities"]["control"]["source_commit"] = assessment.CONTROL_COMMIT
        value["files"][study["directory"] + "/mixed/candidate.json"] = "a" * 64
        comparison = {
            "source_commit": value["candidate_commit"],
            "candidate_receipts_sha256": {"first": "b" * 64, "second": "c" * 64},
        }
        with self.assertRaisesRegex(ReleaseError, "verified candidate descriptor"):
            assessment.bind_registration(value, comparison)

    def test_telemetry_archive_retains_original_pins_and_cannot_read_outside(self):
        pins = {
            **self.sources,
            **{
                k: feature.digest(SOURCE_ROOT / k)
                for k in feature.TELEMETRY_DEPENDENCIES + feature.WINDOWS_DEPENDENCIES
            },
        }
        modules = feature.load_sources(SOURCE_ROOT, pins, {"windows", "telemetry"})
        reader = modules["telemetry"]
        self.assertIs(reader.numeric, modules["telemetry_overhead_reduce"])
        self.assertIs(
            reader.distribution, modules["qualification_artifacts"].distribution
        )
        with tempfile.TemporaryDirectory() as temp:
            mirror = Path(temp).resolve()
            archived = mirror / "study.json"
            archived.write_bytes(b"{}")
            path = reader.observed_path("/study.json", mirror)
            pin = {
                "path": "/study.json",
                "bytes": 2,
                "sha256": feature.digest(archived),
            }
            self.assertEqual(reader.pinned(pin, path, mirror=mirror), {})
            self.assertEqual(reader.pinned({**pin, "path": str(path)}, path), {})
            with self.assertRaisesRegex(ValueError, "binding"):
                reader.pinned({**pin, "path": str(path)}, path, mirror=mirror)
            for name in (
                "../study.json",
                "//study.json",
                "/../study.json",
                "/a/./b",
                "/a:b",
                "/a\\b",
            ):
                with (
                    self.subTest(name=name),
                    self.assertRaisesRegex(ValueError, "noncanonical"),
                ):
                    reader.observed_path(name, mirror)
            (mirror / "alias").symlink_to(archived)
            with self.assertRaisesRegex(ValueError, "linked"):
                reader.observed_path("/alias", mirror)
            archived.write_bytes(b"[]")
            with self.assertRaisesRegex(ValueError, "binding"):
                reader.pinned(pin, path, mirror=mirror)

    def test_source_digest_drift(self):
        value = self.register()
        value["sources"][feature.DEPENDENCIES[3]] = "0" * 64
        with self.assertRaises(feature.FeatureEvidenceError):
            self.assess(value)

    def test_traversal_and_symlink(self):
        with self.assertRaises(feature.FeatureEvidenceError):
            feature.secure(self.root, "../outside")
        with self.assertRaises(feature.FeatureEvidenceError):
            feature.secure(self.root, "C:/outside")
        link = self.root / "alias"
        link.symlink_to(self.root / "candidate-worker")
        try:
            with self.assertRaises(feature.FeatureEvidenceError):
                feature.secure(self.root, "alias")
        finally:
            link.unlink()

    def test_enrollment_and_matrix_bounds(self):
        value = self.register()
        value["studies"] = [{}] * 33
        with self.assertRaises(feature.FeatureEvidenceError):
            self.assess(value)

    def test_windows_endurance_requires_exact_platform_host_schedule_and_producers(
        self,
    ):
        candidate = {"platform": memory.WINDOWS, "source_commit": "a" * 40}
        plan = {
            "platform": memory.WINDOWS,
            "worker_commit": "a" * 40,
            "dedicated_host": True,
            "installation": {"worker": "fixture"},
            "configuration": {
                "study": "windows-mixed",
                "purpose": "acceptance",
                "cadence_seconds": 1,
                "storage": "sqlite",
                "storage_mode": "sqlite-checkpoint.v1",
                "seconds": 86400,
                "periods_seconds": dict(memory.PERIODS),
            },
            "inputs": {
                "harness/" + Path(name).name: value
                for name, value in self.sources.items()
                if name.startswith("benchmarks/")
            },
        }
        plan["inputs"]["harness/plan.md"] = self.sources[
            "docs/proposals/context-sdk-0.15.0-release-plan.md"
        ]
        feature.check_endurance_plan(plan, candidate, self.sources, memory)
        for field, value in (
            ("dedicated_host", 1),
            ("installation", {}),
            ("worker_commit", "b" * 40),
            ("platform", "aarch64-apple-darwin"),
        ):
            with (
                self.subTest(field=field),
                self.assertRaises(feature.FeatureEvidenceError),
            ):
                feature.check_endurance_plan(
                    {**plan, field: value}, candidate, self.sources, memory
                )
        for field, value in (
            ("seconds", 86399),
            ("cadence_seconds", True),
            ("periods_seconds", {}),
        ):
            bad = copy.deepcopy(plan)
            bad["configuration"][field] = value
            with (
                self.subTest(field=field),
                self.assertRaises(feature.FeatureEvidenceError),
            ):
                feature.check_endurance_plan(bad, candidate, self.sources, memory)
        plan["inputs"]["harness/process_observer.py"] = "0" * 64
        with self.assertRaisesRegex(
            feature.FeatureEvidenceError, "FeatureEnduranceProducer"
        ):
            feature.check_endurance_plan(plan, candidate, self.sources, memory)

    def test_zero_studies_actionable_pending(self):
        result = self.assess(self.register())
        self.assertGreater(len(result["pending_required_checks"]), 10)
        self.assertFalse(result["release_qualified"])

    def test_release_binds_raw_inputs_before_replay(self):
        value = self.register(("durable",))
        value["identities"]["control"]["source_commit"] = assessment.CONTROL_COMMIT
        inputs = value["identities"]["candidate"]["artifacts"]
        target = {
            name: value["files"][inputs[role]]
            for name, role in (
                ("native/linux-x64-gnu/cigar-context-worker", "worker"),
                ("fixture.whl", "python_archive"),
                ("fixture.tgz", "node_archive"),
            )
        }
        comparison = {
            "source_commit": "b" * 40,
            "tree": "c" * 40,
            "candidate_receipts_sha256": {},
            "platform_artifacts": {"linux-x64-gnu": target},
        }
        path = self.root / "registration.json"
        path.write_text(json.dumps(value))
        pin = feature.digest(path)
        result = assessment.assessment(comparison, None, self.root, pin)
        self.assertEqual(result["numerical_studies"], {"durable": True})
        self.assertFalse(result["release_qualified"])
        with self.assertRaisesRegex(
            feature.FeatureEvidenceError, "FeatureRegistrationBinding"
        ):
            assessment.registered_studies(self.root, "f" * 64, comparison)
        with self.assertRaisesRegex(ReleaseError, "another commit"):
            assessment.registered_studies(
                self.root, pin, {**comparison, "source_commit": "a" * 40}
            )
        for name in target:
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(ReleaseError, "differs from the installed"),
            ):
                assessment.registered_studies(
                    self.root,
                    pin,
                    {
                        **comparison,
                        "platform_artifacts": {
                            "linux-x64-gnu": {**target, name: "f" * 64}
                        },
                    },
                )
        value["identities"]["control"]["source_commit"] = "3" * 40
        path.write_text(json.dumps(value))
        with self.assertRaisesRegex(ReleaseError, "control"):
            assessment.registered_studies(self.root, feature.digest(path), comparison)


if __name__ == "__main__":
    unittest.main()
