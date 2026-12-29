"""Source-bound raw feature replay; partial dimensions never authorize release."""

from __future__ import annotations
import argparse
import hashlib
from importlib.abc import ExecutionLoader
import types
import threading
import os
import json
import re
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEPENDENCIES = (
    "scripts/release/context_feature_qualification.py",
    "benchmarks/endurance_evidence.py",
    "benchmarks/endurance_clock_evidence.py",
    "benchmarks/retrieval_evidence.py",
    "benchmarks/durable_update_evidence.py",
    "benches/context-evaluation/evaluation.py",
    "docs/proposals/context-sdk-0.15.0-release-plan.md",
    "benchmarks/reference_app_evidence.py",
    "benchmarks/task_outcome_evidence.py",
    "benchmarks/shared_views.py",
    "benchmarks/broker_storage.py",
    "benchmarks/broker_load.py",
    "benchmarks/broker_faults.py",
    "benchmarks/broker_soak.py",
    "benchmarks/broker_load.v1.json",
    "benchmarks/broker_endurance.py",
    "benchmarks/broker_load_actor.py",
    "benchmarks/broker_load_actor.mjs",
    "benchmarks/node_resources.mjs",
    "benchmarks/process_observer.py",
    "benchmarks/mixed_memory_resources.py",
    "benchmarks/node_sdk_resources.mjs",
    "sdk/fixtures/reference-apps-v1.json",
)
WINDOWS_DEPENDENCIES = (
    "benchmarks/qualification_artifacts.py",
    "benchmarks/installed_storage_faults.py",
    "benchmarks/store_state_evidence.py",
    "benchmarks/windows_endurance_replay.py",
    "tools/fixtures/installed-maintenance-v1.json",
    "tools/installed_sdk_maintenance_node.mjs",
)
TELEMETRY_PRODUCERS = (
    "telemetry_overhead.py",
    "telemetry_overhead_actor.py",
    "telemetry_overhead_actor.mjs",
    "telemetry_overhead_meter.py",
    "telemetry_overhead_meter.mjs",
    "telemetry_overhead_support.py",
    "telemetry_overhead_owner.py",
    "telemetry_overhead_reduce.py",
)
TELEMETRY_DEPENDENCIES = (
    "benchmarks/qualification_artifacts.py",
    "benchmarks/telemetry_installed_replay.py",
    *("benchmarks/" + name for name in TELEMETRY_PRODUCERS),
)
PLATFORMS = {
    "aarch64-apple-darwin",
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
}
ARTIFACTS = {
    "worker",
    "python_archive",
    "node_archive",
    "python_executable",
    "node_executable",
}
MAX_FILE = 2 * 1024**3
MAX_FILES = 65536
MAX_TOTAL = (
    MAX_FILES * MAX_FILE
)  # 128 TiB logical enrollment; not an execution admission.
MAX_STUDIES = 32
MAX_REGISTRATION = 16 * 1024**2
_LOAD_LOCK = threading.Lock()
PENDING = (
    "authority-evidence-and-API-raw-replay",
    "72h-MacARM-and-Linux-uninterrupted",
    "24h-MacARM-and-Linux-recovery-and-23-restarts",
    "Windows-storage-and-24h-mixed-load",
    "all-seven-installed-platforms",
    "OS-lifetime-and-independent-clock-suspend-custody",
    "matched-014-runtime-eight-paired-cohorts-and-latency-RSS-nonregression",
    "fairness-and-overload-progress",
    "retrieval-independent-rights-exposure-power-budget-citation-closure",
    "durable-independent-trace-artifact-environment-and-acknowledged-recovery",
    "telemetry-overhead-and-bounded-outage",
    "delta-ingestion-authority-and-withdrawal",
    "PROV-independent-parser-and-restricted-lineage",
    "three-clean-installed-apps-positive-and-negative",
    "final-artifact-reproducibility-signatures-and-distribution",
    "preregistration-time-and-independence",
)


class FeatureEvidenceError(ValueError):
    pass


def require(value, code):
    if not value:
        raise FeatureEvidenceError(code)


def closed(value, keys):
    require(
        type(value) is dict
        and all(type(k) is str for k in value)
        and set(value) == set(keys),
        "FeatureSchema",
    )
    return value


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "FeatureDuplicateKey")
        result[key] = value
    return result


def decode(body):
    try:
        return json.loads(
            body.decode("utf-8"),
            object_pairs_hook=pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(
                FeatureEvidenceError("FeatureNonfinite")
            ),
        )
    except FeatureEvidenceError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        raise FeatureEvidenceError("FeatureJSON") from None


def secure(root, name, directory=False):
    require(
        type(name) is str
        and 0 < len(name) <= 1024
        and "\\" not in name
        and ":" not in name,
        "FeaturePath",
    )
    parts = name.split("/")
    require(all(p not in ("", ".", "..") for p in parts), "FeaturePath")
    path = root
    for index, part in enumerate(parts):
        path = path / part
        mode = path.lstat().st_mode
        require(not stat.S_ISLNK(mode) and not path.is_junction(), "FeatureSymlink")
        require(
            stat.S_ISDIR(mode)
            if index < len(parts) - 1 or directory
            else stat.S_ISREG(mode),
            "FeatureFileType",
        )
    require(path.resolve().is_relative_to(root.resolve()), "FeatureContainment")
    return path


def read_bound(path, limit, retain=False):
    before = path.lstat()
    require(
        stat.S_ISREG(before.st_mode)
        and before.st_nlink == 1
        and before.st_size <= limit,
        "FeatureFileBound",
    )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    body = bytearray() if retain else None
    h = hashlib.sha256()
    total = 0
    try:
        opened = os.fstat(fd)
        require(
            stat.S_ISREG(opened.st_mode)
            and (opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino),
            "FeatureOpenedIdentity",
        )
        while True:
            block = os.read(fd, min(1024 * 1024, limit - total + 1))
            if not block:
                break
            total += len(block)
            require(total <= limit, "FeatureReadBound")
            h.update(block)
            if retain:
                body.extend(block)
        after = path.lstat()
        final = os.fstat(fd)
        require(
            all(
                (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns)
                == (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
                for x in (opened, final, after)
            )
            and total == before.st_size,
            "FeatureInputChanged",
        )
    finally:
        os.close(fd)
    return bytes(body) if retain else h.hexdigest()


def digest(path, limit=MAX_FILE):
    return read_bound(path, limit)


def read_json(path, limit=1024 * 1024):
    return decode(read_bound(path, limit, True))


def verify_inventory(root, inventory):
    require(
        type(inventory) is dict and 0 < len(inventory) <= MAX_FILES,
        "FeatureInventoryBound",
    )
    total = 0
    for name, expected in inventory.items():
        require(
            type(expected) is str and re.fullmatch(r"[0-9a-f]{64}", expected),
            "FeatureDigest",
        )
        path = secure(root, name)
        total += path.stat().st_size
        require(
            total <= MAX_TOTAL and digest(path) == expected, "FeatureInventoryMismatch"
        )


def contained_tree(root, name, inventory):
    directory = secure(root, name, True)
    count = 0
    for path in directory.rglob("*"):
        count += 1
        require(count <= MAX_FILES * 2, "FeatureTreeBound")
        mode = path.lstat().st_mode
        require(
            not stat.S_ISLNK(mode) and (stat.S_ISDIR(mode) or stat.S_ISREG(mode)),
            "FeatureTreeType",
        )
        if stat.S_ISREG(mode):
            require(
                path.relative_to(root).as_posix() in inventory, "FeatureUnenrolledInput"
            )
    return directory


class _PinnedReplaySource(ExecutionLoader):
    """Load only the verified snapshot, without reopening a path or reading pyc files."""

    def __init__(self, path, body, expected_sha256):
        require(
            hashlib.sha256(body).hexdigest() == expected_sha256, "FeatureExecutedSource"
        )
        self.path = str(path)
        self.source = body.decode("utf-8")

    def get_filename(self, fullname):
        return self.path

    def get_source(self, fullname):
        return self.source


def load_sources(source_root, pins, requested=()):
    windows = "windows" in requested
    telemetry = "telemetry" in requested
    expected = set(DEPENDENCIES)
    if windows:
        expected.update(WINDOWS_DEPENDENCIES)
    if telemetry:
        expected.update(TELEMETRY_DEPENDENCIES)
    closed(pins, expected)
    verify_inventory(source_root, pins)
    require(digest(Path(__file__)) == pins[DEPENDENCIES[0]], "FeatureRunningSource")
    require(_LOAD_LOCK.acquire(blocking=False), "FeatureConcurrentSourceLoad")
    modules = {}
    original_path = list(sys.path)
    local_names = (
        "evaluation",
        "shared_views",
        "broker_storage",
        "broker_load",
        "broker_faults",
    )
    aliases = {}
    if windows or telemetry:
        aliases = {"memory": "endurance_evidence", "clock": "endurance_clock_evidence"}
        local_names += (*aliases.values(), "qualification_artifacts")
    if windows:
        local_names += ("store_state_evidence",)
    if telemetry:
        local_names += ("telemetry_overhead_reduce",)
    absent = object()
    prior = {name: sys.modules.get(name, absent) for name in local_names}
    try:
        ordered = [
            ("evaluation", DEPENDENCIES[5]),
            ("memory", DEPENDENCIES[1]),
            ("clock", DEPENDENCIES[2]),
            ("retrieval", DEPENDENCIES[3]),
            ("durable", DEPENDENCIES[4]),
            ("reference", "benchmarks/reference_app_evidence.py"),
            ("task", "benchmarks/task_outcome_evidence.py"),
        ]
        if "broker" in requested or windows:
            ordered.extend(
                (name, "benchmarks/" + name + ".py")
                for name in (
                    "shared_views",
                    "broker_storage",
                    "broker_load",
                    "broker_faults",
                )
            )
            ordered.append(("broker", "benchmarks/broker_soak.py"))
        if windows or telemetry:
            ordered.append(
                ("qualification_artifacts", "benchmarks/qualification_artifacts.py")
            )
        if windows:
            ordered.extend(
                [
                    ("store_state_evidence", "benchmarks/store_state_evidence.py"),
                    ("windows", "benchmarks/windows_endurance_replay.py"),
                ]
            )
        if telemetry:
            ordered.extend(
                [
                    (
                        "telemetry_overhead_reduce",
                        "benchmarks/telemetry_overhead_reduce.py",
                    ),
                    ("telemetry", "benchmarks/telemetry_installed_replay.py"),
                ]
            )
        for kind, name in ordered:
            path = secure(source_root, name)
            body = read_bound(path, 4 * 1024 * 1024, True)
            loader = _PinnedReplaySource(path, body, pins[name])
            module = types.ModuleType(
                kind if kind in local_names else "_cigar_feature_" + kind
            )
            module.__file__ = str(path)
            if kind in local_names:
                sys.modules[kind] = module
            loader.exec_module(module)
            modules[kind] = module
            if kind in aliases:
                sys.modules[aliases[kind]] = module
    finally:
        sys.path[:] = original_path
        for name, previous in prior.items():
            if previous is absent:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous
        _LOAD_LOCK.release()
    verify_inventory(source_root, pins)
    return modules


def identity(root, value, inventory):
    closed(value, {"source_commit", "platform", "artifacts"})
    require(
        type(value["source_commit"]) is str
        and re.fullmatch(r"[0-9a-f]{40}", value["source_commit"]),
        "FeatureCommit",
    )
    require(value["platform"] in PLATFORMS, "FeaturePlatform")
    closed(value["artifacts"], ARTIFACTS)
    return {
        role: inventory[secure(root, path).relative_to(root).as_posix()]
        for role, path in value["artifacts"].items()
    }


def bound_task_path(directory, record, registration, root):
    closed(record, {"path", "bytes", "sha256"})
    require(
        type(record["path"]) is str and type(record["bytes"]) is int,
        "FeatureTaskBinding",
    )
    path = Path(record["path"])
    require(
        path.is_absolute() and path.is_relative_to(directory), "FeatureTaskContainment"
    )
    path = secure(root, path.relative_to(root).as_posix())
    name = path.relative_to(root).as_posix()
    require(
        registration["files"].get(name) == record["sha256"]
        and path.stat().st_size == record["bytes"],
        "FeatureTaskBinding",
    )
    return path


def replay_telemetry(root, directory, registration, modules, candidate, artifacts):
    """Replay both original cohorts from an enrolled copy. No host path comes from the plan."""
    reader = modules["telemetry"]
    require(candidate["platform"] == reader.DARWIN, "FeatureTelemetryPlatform")
    mirror = secure(directory, "mirror", True)
    record = closed(
        read_json(secure(directory, "telemetry.json")), {"schema", "candidate", "plan"}
    )
    require(record["schema"] == "cigar.telemetry-inputs.v1", "FeatureTelemetrySchema")
    descriptor = reader.observed_path(record["candidate"], mirror)
    path = reader.observed_path(record["plan"], mirror)
    plan = read_json(path, 16 * 1024**2)

    def pin(item):
        return registration["files"][item.relative_to(root).as_posix()]

    require(
        plan["worker_sha256"] == artifacts["worker"]
        and [archive["sha256"] for archive in plan["archives"]]
        == [artifacts["python_archive"], artifacts["node_archive"]]
        and pin(reader.observed_path(plan["python"]["canonical_target"], mirror))
        == artifacts["python_executable"]
        and pin(reader.observed_path(plan["node"]["executable"], mirror))
        == artifacts["node_executable"],
        "FeatureTelemetryArtifacts",
    )
    expected = {
        str(Path(plan["source"]) / name): registration["sources"]["benchmarks/" + name]
        for name in TELEMETRY_PRODUCERS
    }
    require(
        len(plan["source_pins"]) == len(expected)
        and {p["path"]: p["sha256"] for p in plan["source_pins"]} == expected,
        "FeatureTelemetryProducers",
    )
    return {
        mode: reader.review(
            types.SimpleNamespace(
                kind=mode,
                plan=path,
                plan_sha256=pin(path),
                commit=candidate["source_commit"],
                candidate=descriptor,
                candidate_sha256=pin(descriptor),
            ),
            mirror=mirror,
        )
        for mode in ("feasibility", "study")
    }


def replay_study(root, study, registration, modules):
    closed(
        study, {"id", "cell", "kind", "directory", "runtime", "candidate", "control"}
    )
    require(
        type(study["id"]) is str and re.fullmatch(r"[a-z0-9-]{1,64}", study["id"]),
        "FeatureStudyID",
    )
    require(
        type(study["cell"]) is str and re.fullmatch(r"[a-z0-9-]{1,64}", study["cell"]),
        "FeatureCell",
    )
    require(
        study["kind"]
        in {
            "memory",
            "clock",
            "retrieval",
            "durable",
            "reference",
            "task",
            "broker",
            "windows",
            "telemetry",
        }
        and study["runtime"] in {"python", "node", "mixed"},
        "FeatureStudyKind",
    )
    identities = registration["identities"]
    candidate = identities[study["candidate"]]
    control = identities[study["control"]]
    require(
        candidate["source_commit"] == registration["candidate_commit"]
        and control["source_commit"] != candidate["source_commit"]
        and candidate["platform"] == control["platform"],
        "FeatureTreatment",
    )
    c = identity(root, candidate, registration["files"])
    b = identity(root, control, registration["files"])
    require(
        all(c[k] != b[k] for k in ("worker", "python_archive", "node_archive")),
        "FeatureIdenticalTreatment",
    )
    directory = contained_tree(root, study["directory"], registration["files"])
    kind = study["kind"]
    require(
        kind in {"retrieval", "reference"} or study["runtime"] == "mixed",
        "FeatureRuntimeMatrix",
    )
    if kind == "telemetry":
        result = replay_telemetry(root, directory, registration, modules, candidate, c)
    elif kind == "memory":
        plan = read_json(directory / "memory-plan.json")
        require(
            plan["source_commit"] == candidate["source_commit"]
            and plan["platform"] == candidate["platform"],
            "FeatureMemoryIdentity",
        )
        require(
            all(plan["artifacts"][key] == value for key, value in c.items()),
            "FeatureMemoryArtifacts",
        )
        require(
            plan["artifacts"]["reducer"] == registration["sources"][DEPENDENCIES[1]],
            "FeatureMemoryReducer",
        )
        result = modules[kind].replay(plan, directory / "process-observations.jsonl")
    elif kind == "clock":
        plan = read_json(directory / "plan.json")
        require(
            plan["sdk_commit"] == candidate["source_commit"]
            and plan["platform"] == candidate["platform"],
            "FeatureClockIdentity",
        )
        require(
            plan["inputs"]["worker"] == c["worker"]
            and plan["inputs"]["python.whl"] == c["python_archive"]
            and plan["inputs"]["node.tgz"] == c["node_archive"]
            and plan["python_executable_sha256"] == c["python_executable"]
            and plan["node_executable_sha256"] == c["node_executable"],
            "FeatureClockArtifacts",
        )
        memory_plan = read_json(directory / "memory-plan.json")
        require(
            digest(directory / "memory-plan.json") == plan["memory_plan_sha256"]
            and memory_plan["source_commit"] == candidate["source_commit"]
            and memory_plan["platform"] == candidate["platform"]
            and memory_plan["study"] == plan["configuration"]["study"]
            and memory_plan["purpose"] == plan["configuration"]["purpose"]
            and all(memory_plan["artifacts"][k] == v for k, v in c.items()),
            "FeatureClockMemoryJoin",
        )
        result = modules[kind].replay(directory)
    elif kind == "retrieval":
        require(study["runtime"] != "mixed", "FeatureRetrievalRuntime")
        manifest = read_json(directory / "manifest.json", 65536)
        artifacts = modules[kind].verify_artifacts(directory, manifest["artifacts"])
        for field, expected in (
            ("candidate_worker", c["worker"]),
            ("baseline_worker", b["worker"]),
            ("candidate_package", c[study["runtime"] + "_archive"]),
            ("baseline_package", b[study["runtime"] + "_archive"]),
        ):
            require(
                digest(artifacts[manifest[field]][1]) == expected,
                "FeatureRetrievalArtifacts",
            )
        result = modules[kind].evaluate(directory)
    elif kind == "durable":
        plan = modules[kind].validate_plan(read_json(directory / "plan.json"))
        for name, expected in (("candidate", c), ("reference", b)):
            variant = plan["variants"][name]
            require(
                variant["worker_sha256"] == expected["worker"]
                and all(
                    variant["sdk_sha256"][r] == expected[r + "_archive"]
                    for r in ("python", "node")
                ),
                "FeatureDurableArtifacts",
            )
        result = modules[kind].evaluate(
            plan, modules[kind].read_rows(directory / "observations.jsonl", plan)[0]
        )
    elif kind == "reference":
        require(study["runtime"] in {"python", "node"}, "FeatureReferenceRuntime")
        fixture = read_json(directory / "fixture.json", 8 * 1024 * 1024)
        original = read_json(
            secure(
                Path(modules[kind].__file__).parents[1],
                "sdk/fixtures/reference-apps-v1.json",
            ),
            8 * 1024 * 1024,
        )
        require(
            modules[kind].identity(fixture) == modules[kind].identity(original),
            "FeatureOriginalAppFixture",
        )
        checks = []
        for application in ("department", "engineering", "launch"):
            for attempt in range(2):
                output = read_json(
                    directory / (application + "-" + str(attempt) + ".json"),
                    8 * 1024 * 1024,
                )
                require(
                    output.get("application") == application
                    and output.get("runtime") == study["runtime"],
                    "FeatureAppRuntime",
                )
                checks.append(modules[kind].evaluate(output, fixture))
        result = {
            "application_checks": checks,
            "authored_fixture_checks_passed": True,
            "installed_origin_authenticated": False,
            "actual_native_execution_authenticated": False,
            "independent_tokenizer_check": False,
            "release_qualified": False,
        }
    elif kind == "task":
        manifest_path = directory / "manifest.json"
        manifest = read_json(manifest_path, 8 * 1024 * 1024)
        task_plan_path = bound_task_path(
            directory, manifest["plan"], registration, root
        )
        plan = read_json(task_plan_path, 8 * 1024 * 1024)
        for artifact in plan["artifacts"]:
            require(artifact["runtime"] in {"python", "node"}, "FeatureTaskRuntime")
            expected = c if artifact["method"] == modules[kind].METHODS[2] else b
            for field, role in (
                ("worker", "worker"),
                ("package", artifact["runtime"] + "_archive"),
                ("runtime_executable", artifact["runtime"] + "_executable"),
            ):
                path = bound_task_path(directory, artifact[field], registration, root)
                require(digest(path) == expected[role], "FeatureTaskArtifactIdentity")
        result = modules[kind].evaluate(
            {
                "schema": "cigar.task-outcome-request.v1",
                "evidence_root": str(directory),
                "manifest": {
                    "path": str(manifest_path),
                    "bytes": manifest_path.stat().st_size,
                    "sha256": digest(manifest_path),
                },
            }
        )
    else:
        if kind == "windows":
            faults = secure(directory, "faults", True)
            directory = secure(directory, "mixed", True)
        plan = read_json(directory / "plan.json")
        require(
            plan["schema"]
            in {"cigar.broker-soak-plan.v1", "cigar.broker-endurance-plan.v1"}
            and plan["sdk_commit"] == candidate["source_commit"],
            "FeatureBrokerSource",
        )
        require(
            plan["inputs"]["worker"] == c["worker"]
            and plan["inputs"]["python.whl"] == c["python_archive"]
            and plan["inputs"]["node.tgz"] == c["node_archive"]
            and plan["python_executable_sha256"] == c["python_executable"]
            and plan["node_executable_sha256"] == c["node_executable"],
            "FeatureBrokerArtifacts",
        )
        for name in modules["broker"].HARNESSES:
            require(
                plan["inputs"]["harness/" + name]
                == registration["sources"]["benchmarks/" + name],
                "FeatureBrokerProducerSource",
            )
        config = plan["configuration"]
        require(
            type(config["seconds"]) is int
            and 60 <= config["seconds"] <= 259200
            and config["agents"] == 12
            and config["runtime"] == "mixed"
            and config["max_unexplained_gap_seconds"] == 5
            and config["max_maintenance_seconds"] == 30
            and config["max_total_rss_bytes"] == 2 * 1024**3
            and config["max_observation_bytes"] == 2 * 1024**3,
            "FeatureBrokerLimits",
        )
        if plan["schema"] == "cigar.broker-soak-plan.v1":
            require(
                config == modules["broker"].configuration(config["seconds"]),
                "FeatureOriginalSoakConfiguration",
            )
        else:
            check_endurance_plan(
                plan, candidate, registration["sources"], modules["memory"]
            )
            memory_plan = read_json(directory / "memory-plan.json")
            require(
                digest(directory / "memory-plan.json") == plan["memory_plan_sha256"]
                and memory_plan["source_commit"] == candidate["source_commit"]
                and memory_plan["platform"] == candidate["platform"]
                and memory_plan["study"] == config["study"]
                and memory_plan["purpose"] == config["purpose"]
                and all(memory_plan["artifacts"][k] == v for k, v in c.items()),
                "FeatureBrokerMemoryJoin",
            )
        result = modules["broker"].replay(directory, plan)
        if kind == "windows":
            require(
                plan["schema"] == "cigar.broker-endurance-plan.v1"
                and config["study"] == "windows-mixed"
                and config["purpose"] == "acceptance"
                and candidate["platform"] == modules["memory"].WINDOWS,
                "FeatureWindowsStudy",
            )

            def pin(path):
                return registration["files"][path.relative_to(root).as_posix()]

            descriptor = directory / "candidate.json"
            result = {
                "broker": result,
                "installed": modules["windows"].replay(
                    types.SimpleNamespace(
                        commit=candidate["source_commit"],
                        candidate=descriptor,
                        candidate_sha256=pin(descriptor),
                        endurance=directory,
                        plan_sha256=pin(directory / "plan.json"),
                        faults=faults,
                        fault_plan_sha256=pin(faults / "plan.json"),
                    )
                ),
            }
        result.update(
            {
                "authored_expected_observed_consistency_only": True,
                "independent_authority_semantics_verified": False,
                "installed_origin_authenticated": False,
                "OS_lifetime_verified": False,
                "release_qualified": False,
            }
        )
    raw_cell = (
        plan["study"]
        if kind == "memory"
        else plan["configuration"]["study"]
        if kind == "clock"
        else plan["configuration"].get("study", "soak")
        if kind == "broker"
        else kind
    )
    return {
        "id": study["id"],
        "raw_cell": raw_cell,
        "kind": kind,
        "platform": candidate["platform"],
        "cell": study["cell"],
        "runtime": study["runtime"],
        "scope": "independently-recomputed-partial-dimensions",
        "reducer_result": result,
        "release_qualified": False,
    }


def check_endurance_plan(plan, candidate, sources, memory):
    """Bind the schedule and every extra frozen producer to the registered target."""
    config = plan["configuration"]
    study = config["study"]
    require(
        study in memory.DURATIONS
        and config["purpose"] in {"acceptance", "diagnostic"}
        and plan["platform"] == candidate["platform"]
        and (study != "windows-mixed" or plan["platform"] == memory.WINDOWS)
        and type(config["cadence_seconds"]) is int
        and config["cadence_seconds"] == 1
        and config["storage"] == "sqlite"
        and config["storage_mode"] in {"sqlite-checkpoint.v1", "sqlite-rows.v1"},
        "FeatureEnduranceConfiguration",
    )
    duration = memory.DURATIONS[study]
    require(
        type(config["seconds"]) is int
        and 60 <= config["seconds"] <= duration
        and (
            config["purpose"] != "acceptance"
            or (
                config["seconds"] == duration
                and plan.get("dedicated_host") is True
                and plan.get("worker_commit") == candidate["source_commit"]
                and (study != "windows-mixed" or bool(plan.get("installation")))
            )
        ),
        "FeatureEnduranceDurationOrHost",
    )
    periods = dict(memory.PERIODS)
    if study == "recovery":
        periods["restart"] = 3600
    require(
        config["periods_seconds"] == periods
        and all(
            plan["inputs"].get("harness/" + name) == sources["benchmarks/" + name]
            for name in (
                "broker_endurance.py",
                "endurance_evidence.py",
                "endurance_clock_evidence.py",
                "node_sdk_resources.mjs",
                "mixed_memory_resources.py",
                "process_observer.py",
            )
        )
        and plan["inputs"].get("harness/plan.md")
        == sources["docs/proposals/context-sdk-0.15.0-release-plan.md"],
        "FeatureEnduranceProducer",
    )


def identities_commit(registration, name):
    return registration["identities"][name]["source_commit"]


def assess(
    evidence_root, registration_sha256, source_root=ROOT, *, check_registration=None
):
    """source_root is a reviewer-trusted checkout, not an evidence-supplied path."""
    root = Path(evidence_root)
    require(
        not root.is_symlink()
        and root.is_dir()
        and root.resolve() == root.absolute()
        and not root.is_junction()
        and all(
            not parent.is_symlink() and not parent.is_junction()
            for parent in root.parents
        ),
        "FeatureRoot",
    )
    registration_path = secure(root, "registration.json")
    registration_bytes = read_bound(registration_path, MAX_REGISTRATION, True)
    require(
        hashlib.sha256(registration_bytes).hexdigest() == registration_sha256,
        "FeatureRegistrationBinding",
    )
    registration = closed(
        decode(registration_bytes),
        {"schema", "candidate_commit", "sources", "files", "identities", "studies"},
    )
    require(
        registration["schema"] == "cigar.feature-replay-registration.v1",
        "FeatureRegistrationSchema",
    )
    require(
        type(registration["candidate_commit"]) is str
        and re.fullmatch(r"[0-9a-f]{40}", registration["candidate_commit"]),
        "FeatureCommit",
    )
    require(
        type(registration["identities"]) is dict
        and 2 <= len(registration["identities"]) <= 16
        and all(
            type(k) is str and re.fullmatch(r"[a-z0-9-]{1,64}", k)
            for k in registration["identities"]
        ),
        "FeatureIdentityBound",
    )
    require(
        type(registration["studies"]) is list
        and len(registration["studies"]) <= MAX_STUDIES,
        "FeatureMatrixBound",
    )
    if check_registration is not None:
        check_registration(registration)
    verify_inventory(root, registration["files"])
    for value in registration["identities"].values():
        identity(root, value, registration["files"])
    modules = load_sources(
        Path(source_root),
        registration["sources"],
        {
            s.get("kind")
            for s in registration["studies"]
            if type(s) is dict and type(s.get("kind")) is str
        },
    )
    results = []
    ids = set()
    cells = set()
    raw_cells = set()
    for study in registration["studies"]:
        require(
            type(study) is dict and study.get("id") not in ids, "FeatureDuplicateStudy"
        )
        key = (
            study["kind"],
            study["cell"],
            study["runtime"],
            study["candidate"],
            study["control"],
        )
        require(key not in cells, "FeatureDuplicateCell")
        cells.add(key)
        result = replay_study(root, study, registration, modules)
        raw_key = (
            result["kind"],
            result["raw_cell"],
            result["runtime"],
            result["platform"],
            identities_commit(registration, study["candidate"]),
            identities_commit(registration, study["control"]),
        )
        require(raw_key not in raw_cells, "FeatureDuplicateRawCell")
        raw_cells.add(raw_key)
        ids.add(result["id"])
        results.append(result)
    verify_inventory(root, registration["files"])
    verify_inventory(Path(source_root), registration["sources"])
    require(
        digest(registration_path, MAX_REGISTRATION) == registration_sha256,
        "FeatureRegistrationChanged",
    )
    return {
        "schema": "cigar.feature-replay-assessment.v1",
        "registration_sha256": registration_sha256,
        "candidate_commit": registration["candidate_commit"],
        "studies": results,
        "pending_required_checks": list(PENDING),
        "release_qualified": False,
        "registration_time_and_independence_authenticated": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--registration-sha256", required=True)
    parser.add_argument(
        "--evidence-dir", type=Path, help="inapplicable to stdout assessments"
    )
    args = parser.parse_args()
    # This verifier also runs with python -I, without checkout imports.
    if args.evidence_dir is not None or os.environ.get("CIGAR_EVIDENCE_DIR"):
        parser.error(
            "CIGAR_EVIDENCE_DIR/--evidence-dir is inapplicable to stdout assessments"
        )
    print(
        json.dumps(
            assess(args.evidence, args.registration_sha256),
            sort_keys=True,
            allow_nan=False,
        )
    )


if __name__ == "__main__":
    main()
