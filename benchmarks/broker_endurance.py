"""Frozen 0.15 producer for uninterrupted, recovery and Windows mixed studies.

Uses the retained twelve-client workload. The process journal is independently
reduced; primary API assertions and clean-install/platform qualification remain
separate evidence. Short diagnostics never qualify elapsed-time requirements.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import sysconfig
import tarfile
import traceback
import zipfile
from pathlib import Path, PurePosixPath

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import endurance_clock_evidence as clock_evidence
import endurance_evidence as evidence
from broker_load import CONFIG, cleanup, copy_tree, fixture, runtime_for
from broker_soak import HARNESSES, Journal, Soak
from broker_soak import replay as replay_api
from broker_storage import encoded, file_hash
from mixed_memory_resources import ResourceDiagnosticSoak
from mixed_memory_resources import replay as replay_resources
from process_observer import BsdInfo as BsdInfo
from process_observer import ProcessObserver as ProcessObserver
from process_observer import TaskInfo as TaskInfo
from process_observer import linux_birth as linux_birth

ROOT = Path(__file__).resolve().parents[1]
EXTRA_HARNESSES = ("broker_endurance.py", "endurance_evidence.py", "endurance_clock_evidence.py",
                   "node_sdk_resources.mjs", "mixed_memory_resources.py", "process_observer.py")
PROFILES = {
    ("darwin", "arm64"): "aarch64-apple-darwin",
    ("linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("win32", "amd64"): evidence.WINDOWS,
    ("win32", "x86_64"): evidence.WINDOWS,
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def host_profile():
    profile = PROFILES.get((sys.platform, platform.machine().lower()))
    require(profile is not None, "unsupported endurance platform")
    if profile == evidence.WINDOWS:
        require(sys.maxsize > 2**32 and sysconfig.get_platform() == "win-amd64",
                "Windows x64 Python required")
    return profile


def configuration(study, purpose, seconds=None, storage_mode="sqlite-checkpoint.v1", resource_sample_seconds=None,
                  resource_diagnostic_profile=None):
    require(study in evidence.DURATIONS, "unsupported study")
    require(purpose in ("diagnostic", "acceptance"), "invalid purpose")
    require(
        storage_mode in ("sqlite-checkpoint.v1", "sqlite-rows.v1"),
        "invalid storage mode",
    )
    duration = evidence.DURATIONS[study]
    seconds = duration if seconds is None else seconds
    require(type(seconds) is int and 60 <= seconds <= duration, "invalid duration")
    require(
        purpose != "acceptance" or seconds == duration,
        "acceptance cannot shorten the registered duration",
    )
    periods = dict(evidence.PERIODS)
    if study == "recovery":
        periods["restart"] = 3600
    config = {
        "seconds": seconds,
        "mode": f"{study}-{purpose}",
        "study": study,
        "purpose": purpose,
        "agents": 12,
        "runtime": "mixed",
        "storage": "sqlite",
        "storage_mode": storage_mode,
        "cadence_seconds": 1,
        "max_unexplained_gap_seconds": 5,
        "max_maintenance_seconds": 30,
        "max_total_rss_bytes": 2 * 1024**3,
        "max_observation_bytes": 2 * 1024**3,
        "lease_ms": 300_000,
        "periods_seconds": periods,
    }
    if resource_sample_seconds is not None:
        require(purpose == "diagnostic", "resource samples are diagnostic only")
        require(type(resource_sample_seconds) is int and 1 <= resource_sample_seconds <= 300,
                "invalid resource sample interval")
        config["resource_sample_seconds"] = resource_sample_seconds
    if resource_diagnostic_profile is not None:
        require(purpose == "diagnostic" and resource_sample_seconds is not None
                and resource_diagnostic_profile == "cigar.mixed-memory.transport-observed.v1",
                "explicit diagnostic transport sample profile required")
        config["resource_diagnostic_profile"] = resource_diagnostic_profile
    return config


def regular(path):
    require(
        path.is_absolute() and path.is_file() and not path.is_symlink(),
        "absolute regular file required",
    )
    return path


def archive_files(path, kind):
    """Read bounded SDK members without extracting paths or executing installers."""
    names, total = set(), 0
    if kind == "python":
        with zipfile.ZipFile(regular(path)) as archive:
            members = [
                (item.filename, item.file_size, item)
                for item in archive.infolist()
                if item.filename.startswith("cigar_sdk/") and not item.is_dir()
            ]
            require(len(members) <= 2048, "archive member limit")
            for name, size, item in members:
                relative = name.removeprefix("cigar_sdk/")
                require(size <= 64 * 1024**2, "archive member too large")
                require(
                    (item.external_attr >> 16) & 0o170000 != 0o120000,
                    "archive symlink rejected",
                )
                total += size
                require(total <= 512 * 1024**2, "archive byte limit")
                require(
                    relative.casefold() not in names and safe_name(relative),
                    "unsafe/duplicate archive path",
                )
                names.add(relative.casefold())
                yield relative, archive.read(item)
    else:
        with tarfile.open(regular(path), "r:gz") as archive:
            count = 0
            for item in archive:
                require(item.isdir() or item.isfile(), "archive nonregular entry")
                if not item.isfile():
                    continue
                require(item.name.startswith("package/"), "unexpected archive root")
                relative = item.name.removeprefix("package/")
                count += 1
                total += item.size
                require(
                    count <= 2048 and item.size <= 64 * 1024**2 and total <= 512 * 1024**2,
                    "archive limits exceeded",
                )
                require(
                    relative.casefold() not in names and safe_name(relative),
                    "unsafe/duplicate archive path",
                )
                names.add(relative.casefold())
                with archive.extractfile(item) as stream:
                    yield relative, stream.read(item.size + 1)
    require(names, "empty archive SDK")


def safe_name(name):
    parts = PurePosixPath(name).parts
    return (
        bool(parts)
        and not name.startswith("/")
        and "\\" not in name
        and ":" not in name
        and all(part not in (".", "..") and not part.endswith((" ", "."))
                and not re.fullmatch(r"(?i)(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?", part)
                for part in parts)
        and PurePosixPath(name).as_posix() == name
    )


def linked(path):
    return path.is_symlink() or path.is_junction()


def bind_archive(archive, installed, kind):
    require(
        installed.is_absolute() and installed.is_dir() and not linked(installed),
        "absolute installed SDK directory required",
    )
    identities = {}
    for name, content in archive_files(archive, kind):
        path = installed / name
        require(
            all(
                not linked(ancestor)
                for ancestor in (path, *path.parents)
                if ancestor == installed or installed in ancestor.parents
            ),
            "installed SDK symlink rejected",
        )
        require(path.is_file(), "missing installed SDK member")
        digest = hashlib.sha256(content).hexdigest()
        require(file_hash(path) == digest, "installed SDK differs from archive: " + name)
        identities[name] = digest
    # Executable/importable unarchived files could shadow checked modules.
    for path in installed.rglob("*"):
        relative = path.relative_to(installed)
        require(not linked(path), "installed SDK symlink rejected")
        if "__pycache__" in relative.parts or path.is_dir():
            continue
        require(
            not path.is_symlink() and relative.as_posix() in identities,
            "unarchived SDK file",
        )
    return identities


def check_candidate(candidate, native, profile, commit, paths, bindings):
    platform_name = native["platform"]
    require(candidate["schema"] == "cigar.context-distribution-candidate.v1"
            and candidate["release"] == "0.15.0"
            and candidate["source_binding"]["commit"] == commit
            and candidate["source_binding"]["clean"] is True
            and candidate["source_binding"] == native["source_binding"]
            and candidate["workers"][platform_name] == native
            and native["status"] == "native-tested"
            and native["target"] == native["worker"]["target"] == profile,
            "candidate source or native target differs")
    binary = "cigar-context-worker.exe" if profile == evidence.WINDOWS else "cigar-context-worker"
    worker = f"{platform_name}/{binary}"
    require(paths["worker"] == paths["python"] / "_native" / worker
            and paths["node"].name == "cigar" and paths["node"].parent.name == "@hol-org"
            and paths["python"].name == "cigar_sdk"
            and bindings["python"]["_native/" + worker] == bindings["node"]["native/" + worker]
            == native["worker"]["sha256"] == file_hash(paths["worker"]),
            "installed platform worker differs")
    for key in ("python_archive", "node_archive"):
        archive = paths[key]
        require(candidate["artifacts"][archive.name] == {"sha256": file_hash(archive), "bytes": archive.stat().st_size},
                "archive differs from candidate")


class ProcessJournal(Journal):
    def append(self, value):
        require(
            len(encoded({"sequence": self.count, **value})) <= evidence.MAX_ROW_BYTES,
            "process observation row bound",
        )
        super().append(value)


class PairedJournal:
    """Primary operation rows plus separately bounded OS process observations."""

    def __init__(self, primary, process, sampler, dedicated_host):
        self.primary, self.process, self.sampler = primary, process, sampler
        self.dedicated_host, self.soak = dedicated_host, None
        self.clock = clock_evidence.ClockObserver()
        self.last_sample = 0.0

    def snapshot(self):
        soak = self.soak
        require(soak is not None and len(soak.actors) == 12, "missing owned processes")
        pids = {"host": os.getpid(), "worker": soak.broker._process.pid}
        indices = {"python": 0, "node": 0}
        for index, actor in enumerate(soak.actors):
            runtime = runtime_for("mixed", index)
            pids[f"{runtime}-{indices[runtime]}"] = actor.process.pid
            indices[runtime] += 1
        return {role: self.sampler.sample(pids[role]) for role in evidence.ROLES}

    def append(self, row):
        # Retain primary evidence first, including a failed operation's reply.
        try:
            witness = self.clock.sample()
        except Exception as error:
            self.primary.append({**row, "host_clock": {"error": type(error).__name__}})
            raise
        self.primary.append(
            {
                **row,
                "host_clock": witness,
            }
        )
        kind = row["kind"]
        elapsed = row.get("elapsed_seconds")
        common = {"elapsed_seconds": elapsed}
        if kind == "start":
            self.process.append(
                {
                    "kind": "start",
                    **common,
                    "processes": self.snapshot(),
                    "dedicated_host": self.dedicated_host,
                    "forced_gc": False,
                }
            )
        elif kind == "cycle" and elapsed - self.last_sample >= 0.5:
            self.process.append({"kind": "sample", **common, "processes": self.snapshot()})
            self.last_sample = elapsed
        elif kind in ("maintenance-start", "maintenance-end"):
            value = {
                "kind": kind,
                **common,
                "phase": row["phase"],
                "number": row["number"],
            }
            if kind == "maintenance-end":
                value["processes"] = self.snapshot()
                self.last_sample = elapsed
            self.process.append(value)
        elif kind in ("duration-complete", "final-verification"):
            self.process.append({"kind": "complete" if kind == "duration-complete" else kind, **common})


def freeze(args):
    config = configuration(args.study, args.purpose, args.seconds, args.storage_mode,
                           getattr(args, "resource_sample_seconds", None),
                           getattr(args, "resource_diagnostic_profile", None))
    require(sys.version_info[:2] == (3, 14), "registered Python 3.14 required")
    require(re.fullmatch(r"[0-9a-f]{40}", args.sdk_commit), "exact source commit required")
    profile = host_profile()
    candidate_path = getattr(args, "candidate", None)
    if args.study == "windows-mixed":
        require(profile == evidence.WINDOWS and candidate_path is not None, "Windows x64 and --candidate required")
        require(args.purpose != "acceptance" or args.dedicated_host, "dedicated Windows host required")
    native = evidence.decode(regular(args.native_build).read_bytes())
    worker = regular(args.worker)
    require(
        native["status"] == "native-tested"
        and native["source_binding"]["clean"] is True
        and native["worker"]["sha256"] == file_hash(worker),
        "native build receipt mismatch",
    )
    if args.purpose == "acceptance":
        require(
            native["source_binding"]["commit"] == args.sdk_commit,
            "acceptance worker and SDK source commits differ",
        )
    bindings = {
        "python": bind_archive(args.python_archive, args.python_sdk, "python"),
        "node": bind_archive(args.node_archive, args.node_package, "node"),
    }
    require(
        file_hash(worker) in bindings["python"].values() and file_hash(worker) in bindings["node"].values(),
        "worker not present in both archives",
    )
    installation = None
    if candidate_path is not None:
        paths = dict(python=args.python_sdk, node=args.node_package, worker=worker,
                     python_archive=args.python_archive, node_archive=args.node_archive)
        require(all(path.resolve(strict=True) == path for path in paths.values()), "canonical installation required")
        candidate = evidence.decode(regular(candidate_path).read_bytes())
        check_candidate(candidate, native, profile, args.sdk_commit, paths, bindings)
        installation = {name: str(path) for name, path in paths.items()}
    if profile == evidence.WINDOWS:
        require(subprocess.check_output([str(regular(args.node)), "-p", "process.platform+'-'+process.arch"],
                                        text=True).strip() == "win32-x64", "Windows x64 Node required")
    require(
        args.directory.is_absolute() and not args.directory.exists(),
        "new absolute run directory required",
    )
    require(regular(args.node), "trusted explicit Node executable required")
    node_version = subprocess.check_output([str(args.node), "--version"], text=True).strip()
    parsed_node = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", node_version)
    require(
        parsed_node is not None and int(parsed_node[1]) == 24 and int(parsed_node[2]) >= 10,
        "registered Node 24.10 or newer within 24.x required",
    )
    output = args.directory
    output.mkdir(parents=True, exist_ok=False)
    for name, source in (
        ("worker", worker),
        ("native-build.json", args.native_build),
        ("python.whl", args.python_archive),
        ("node.tgz", args.node_archive),
    ):
        shutil.copy2(source, output / name)
    (output / "python").mkdir()
    python_files = copy_tree(args.python_sdk, output / "python/cigar_sdk", {"__pycache__", "_native"})
    node_files = copy_tree(args.node_package / "dist", output / "typescript", {"tests"})
    module_metadata = output / "typescript/package.json"
    require(not module_metadata.exists(), "unexpected compiled package metadata")
    module_metadata.write_bytes(encoded({"type": "module"}))
    node_files["package.json"] = file_hash(module_metadata)
    (output / "harness").mkdir()
    for name in (*HARNESSES, *EXTRA_HARNESSES):
        shutil.copy2(Path(__file__).with_name(name), output / "harness" / name)
    shutil.copy2(
        ROOT / "docs/proposals/context-sdk-0.15.0-release-plan.md",
        output / "harness/plan.md",
    )
    inputs = {name: file_hash(output / name) for name in ("worker", "native-build.json", "python.whl", "node.tgz")}
    if installation:
        shutil.copyfile(candidate_path, output / "candidate.json")
        inputs["candidate.json"] = file_hash(output / "candidate.json")
    inputs.update({"python/cigar_sdk/" + name: value for name, value in python_files.items()})
    inputs.update({"typescript/" + name: value for name, value in node_files.items()})
    inputs.update(
        {"harness/" + name: file_hash(output / "harness" / name) for name in (*HARNESSES, *EXTRA_HARNESSES, "plan.md")}
    )
    fixture_hash = hashlib.sha256(encoded(fixture(json.loads(CONFIG.read_bytes()), 12))).hexdigest()
    artifacts = {
        "worker": inputs["worker"],
        "python_archive": inputs["python.whl"],
        "node_archive": inputs["node.tgz"],
        "python_executable": file_hash(Path(sys.executable).resolve()),
        "node_executable": file_hash(args.node),
        "producer": inputs["harness/broker_endurance.py"],
        "reducer": inputs["harness/endurance_evidence.py"],
        "fixture": fixture_hash,
    }
    memory_plan = evidence.configuration(args.study, args.purpose, profile, args.sdk_commit, artifacts)
    plan = {
        "schema": "cigar.broker-endurance-plan.v1",
        "configuration": config,
        "fixture_sha256": fixture_hash,
        "sdk_commit": args.sdk_commit,
        "worker_commit": native["source_binding"]["commit"],
        "inputs": inputs,
        "python_executable_sha256": artifacts["python_executable"],
        "node_executable": str(args.node),
        "node_executable_sha256": artifacts["node_executable"],
        "archive_bindings": bindings,
        "memory_plan_sha256": hashlib.sha256(encoded(memory_plan)).hexdigest(),
        "host": platform.platform(),
        "platform": profile,
        "dedicated_host": args.dedicated_host,
        "model_mode": "none",
        "python": sys.version,
        "node": node_version,
        "host_clock": clock_evidence.ClockObserver().identity,
    }
    if installation:
        plan["installation"] = installation
    for name, value in (("memory-plan.json", memory_plan), ("plan.json", plan)):
        with (output / name).open("xb") as stream:
            stream.write(encoded(value))
    print(
        json.dumps({"directory": str(output), "plan_sha256": file_hash(output / "plan.json")}),
        flush=True,
    )


def validate_inputs(directory):
    plan = evidence.decode((directory / "plan.json").read_bytes())
    config = plan["configuration"]
    require(
        plan["schema"] == "cigar.broker-endurance-plan.v1"
        and config
        == configuration(
            config["study"],
            config["purpose"],
            config["seconds"],
            config["storage_mode"],
            config.get("resource_sample_seconds"),
            config.get("resource_diagnostic_profile"),
        ),
        "configuration drift",
    )
    require(
        plan["platform"] == host_profile(),
        "platform drift",
    )
    for name, digest in plan["inputs"].items():
        require(
            safe_name(name) and file_hash(directory / name) == digest,
            "frozen input drift",
        )
    require(
        Path(__file__).resolve() == (directory / "harness/broker_endurance.py").resolve()
        and file_hash(Path(__file__)) == plan["inputs"]["harness/broker_endurance.py"],
        "run the frozen producer",
    )
    for module in (
        "broker_soak",
        "broker_load",
        "broker_faults",
        "broker_storage",
        "shared_views",
        "endurance_evidence",
        "endurance_clock_evidence",
        "mixed_memory_resources",
        "process_observer",
    ):
        imported = Path(sys.modules[module].__file__).resolve()
        expected = directory / "harness" / (module + ".py")
        require(
            imported == expected.resolve() and file_hash(imported) == plan["inputs"]["harness/" + module + ".py"],
            "imported harness differs from frozen inputs",
        )
    require(
        file_hash(Path(sys.executable).resolve()) == plan["python_executable_sha256"]
        and file_hash(Path(plan["node_executable"])) == plan["node_executable_sha256"],
        "interpreter drift",
    )
    require(
        file_hash(directory / "memory-plan.json") == plan["memory_plan_sha256"],
        "memory plan drift",
    )
    require(plan.get("host_clock") == clock_evidence.ClockObserver().identity, "host clock source drift")
    memory = evidence.decode((directory / "memory-plan.json").read_bytes())
    require(
        memory
        == evidence.configuration(
            config["study"],
            config["purpose"],
            plan["platform"],
            plan["sdk_commit"],
            {
                "worker": plan["inputs"]["worker"],
                "python_archive": plan["inputs"]["python.whl"],
                "node_archive": plan["inputs"]["node.tgz"],
                "python_executable": plan["python_executable_sha256"],
                "node_executable": plan["node_executable_sha256"],
                "producer": plan["inputs"]["harness/broker_endurance.py"],
                "reducer": plan["inputs"]["harness/endurance_evidence.py"],
                "fixture": plan["fixture_sha256"],
            },
        ),
        "process plan differs from frozen execution",
    )
    if config["study"] == "windows-mixed":
        require(plan.get("installation") and (config["purpose"] == "diagnostic" or plan["dedicated_host"] is True),
                "missing Windows installation or reservation")
    if "installation" in plan:
        paths = {name: Path(value) for name, value in plan["installation"].items()}
        candidate = evidence.decode((directory / "candidate.json").read_bytes())
        native = evidence.decode((directory / "native-build.json").read_bytes())
        check_candidate(candidate, native, plan["platform"], plan["sdk_commit"], paths, plan["archive_bindings"])
        for kind, name in (("python", "python.whl"), ("node", "node.tgz")):
            require(file_hash(paths[kind + "_archive"]) == plan["inputs"][name]
                    and bind_archive(directory / name, paths[kind], kind) == plan["archive_bindings"][kind],
                    "installed SDK or archive drift")
    return plan, memory


def run(directory):
    plan, memory_plan = validate_inputs(directory)
    # No resume: both journals are exclusive-create, before any worker starts.
    primary = Journal(directory / "observations.jsonl", evidence.MAX_TRANSCRIPT_BYTES)
    process = ProcessJournal(directory / "process-observations.jsonl", evidence.MAX_TRANSCRIPT_BYTES)
    paired = PairedJournal(primary, process, ProcessObserver(), plan["dedicated_host"])
    python_root = Path(plan["installation"]["python"]).parent if "installation" in plan else directory / "python"
    sys.path.insert(0, str(python_root))
    resource = None
    if "resource_sample_seconds" in plan["configuration"]:
        resource = Journal(directory / "node-resource-observations.jsonl", evidence.MAX_TRANSCRIPT_BYTES)
        soak = ResourceDiagnosticSoak(directory, plan, paired, resource)
    else:
        soak = Soak(directory, plan, paired)
    if plan["configuration"]["storage_mode"] == "sqlite-rows.v1":
        # Unsupported SDKs/workers fail; never change the registered storage policy.
        soak.options["storage_mode"] = "sqlite-rows.v1"
    paired.soak = soak
    failure, measurements, memory, clocks, resources = None, None, None, None, None

    def stop(_signal, _frame):
        raise InterruptedError("endurance interrupted")

    signal.signal(signal.SIGTERM, stop)
    try:
        soak.start()
        measurements = soak.run()
        validate_inputs(directory)
    except BaseException as error:
        failure = {
            "kind": type(error).__name__,
            "frames": [
                {
                    "file": Path(frame.filename).name,
                    "line": frame.lineno,
                    "function": frame.name,
                }
                for frame in traceback.extract_tb(error.__traceback__)
            ],
        }
        primary.append({"kind": "failure", "failure": failure, "checks": soak.transcript.events})
    finally:
        try:
            cleanup(soak.actors, soak.broker)
        except Exception as error:
            failure = {
                "kind": type(error).__name__,
                "phase": "cleanup",
                "prior_failure": failure,
            }
        primary.close()
        process.close()
        if resource is not None:
            resource.close()
    full_duration = evidence.DURATIONS[plan["configuration"]["study"]]
    if failure is None:
        try:
            measurements = replay_api(directory, plan)
            require(
                measurements["observations_sha256"] == primary.digest.hexdigest(),
                "primary evidence drift",
            )
            clocks = clock_evidence.replay(directory)
            if resource is not None:
                resources = replay_resources(directory / "node-resource-observations.jsonl",
                                              plan["configuration"], soak.actor_pids)
                require(resources["sha256"] == resource.digest.hexdigest(), "resource evidence drift")
            if plan["configuration"]["seconds"] == full_duration:
                memory = evidence.replay(memory_plan, directory / "process-observations.jsonl")
        except Exception as error:
            failure = {"kind": type(error).__name__, "phase": "independent-replay"}
    qualified = (
        failure is None
        and memory is not None
        and clocks is not None
        and clocks["clock_consistency_passed"]
        and memory["memory_and_cadence_qualified"]
    )
    report = {
        "schema": "cigar.broker-endurance-result.v1",
        "plan_sha256": file_hash(directory / "plan.json"),
        "observations_sha256": primary.digest.hexdigest(),
        "process_observations_sha256": process.digest.hexdigest(),
        "status": "passed" if failure is None else "incomplete",
        "failure": failure,
        "measurements": measurements,
        "process_memory": memory,
        "clock_evidence": clocks,
        "memory_and_cadence_qualified": qualified,
        "release_qualified": False,
        "independent_api_authority_and_platform_qualification_pending": True,
        "independent_host_clock_audit_pending": True,
        "short_diagnostic": plan["configuration"]["seconds"] != full_duration,
        "model_calls": 0,
    }
    if resource is not None:
        profile = plan["configuration"].get("resource_diagnostic_profile")
        observed = profile == "cigar.mixed-memory.transport-observed.v1"
        report["node_resource_observations"] = {"path": "node-resource-observations.jsonl",
            "sha256": resource.digest.hexdigest(), "observations": resource.count,
            "scope": ("Diagnostic snapshots only; individual-client registered resources observed; "
                      "OS and replaced-client ownership unobserved."
                      if observed
                      else "Diagnostic snapshots only; SDK socket/listener/timer ownership unobserved."),
            "independent_replay": resources, "release_qualified": False}
    with (directory / "result.json").open("xb") as stream:
        stream.write(encoded(report))
    print(json.dumps(report), flush=True)
    if failure is not None or (plan["configuration"]["purpose"] == "acceptance" and not qualified):
        raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("freeze")
    for name in (
        "directory",
        "worker",
        "native-build",
        "python-sdk",
        "node-package",
        "python-archive",
        "node-archive",
        "node",
    ):
        setup.add_argument("--" + name, type=Path, required=True)
    setup.add_argument("--sdk-commit", required=True)
    setup.add_argument("--candidate", type=Path, help="Distribution candidate.json for installed-package execution")
    setup.add_argument("--study", choices=tuple(evidence.DURATIONS), required=True)
    setup.add_argument("--purpose", choices=("diagnostic", "acceptance"), default="diagnostic")
    setup.add_argument("--seconds", type=int)
    setup.add_argument("--resource-sample-seconds", type=int,
                       help="Diagnostic-only Node snapshots; acceptance workload stays unchanged")
    setup.add_argument("--resource-diagnostic-profile", choices=("cigar.mixed-memory.transport-observed.v1",),
                       help="Explicit current-SDK individual-client transport snapshots; never acceptance")
    setup.add_argument(
        "--storage-mode",
        choices=("sqlite-checkpoint.v1", "sqlite-rows.v1"),
        default="sqlite-checkpoint.v1",
    )
    setup.add_argument(
        "--dedicated-host",
        action="store_true",
        help="Operator declaration; independent evidence still required",
    )
    execute = commands.add_parser("run")
    execute.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "freeze":
        freeze(args)
    else:
        require(args.directory.is_absolute(), "absolute run directory required")
        run(args.directory)


if __name__ == "__main__":
    main()
