"""Frozen 0.15 producer: separate uninterrupted/recovery studies and OS identity.

Uses the retained twelve-client workload. The process journal is independently
reduced; primary API assertions and clean-install/platform qualification remain
separate evidence. Short diagnostics never qualify elapsed-time requirements.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import traceback
import zipfile

import endurance_evidence as evidence
from broker_load import CONFIG, cleanup, copy_tree, fixture, runtime_for
from broker_soak import HARNESSES, Journal, Soak, replay as replay_api
from broker_storage import encoded, file_hash

ROOT = Path(__file__).resolve().parents[1]
EXTRA_HARNESSES = ("broker_endurance.py", "endurance_evidence.py", "node_resources.mjs")
PROFILES = {
    ("darwin", "arm64"): "aarch64-apple-darwin",
    ("linux", "x86_64"): "x86_64-unknown-linux-gnu",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def configuration(study, purpose, seconds=None, storage_mode="sqlite-checkpoint.v1"):
    require(study in ("uninterrupted", "recovery"), "unsupported study")
    require(purpose in ("diagnostic", "acceptance"), "invalid purpose")
    require(
        storage_mode in ("sqlite-checkpoint.v1", "sqlite-rows.v1"),
        "invalid storage mode",
    )
    duration = 259200 if study == "uninterrupted" else 86400
    seconds = duration if seconds is None else seconds
    require(type(seconds) is int and 60 <= seconds <= duration, "invalid duration")
    require(
        purpose != "acceptance" or seconds == duration,
        "acceptance cannot shorten the registered duration",
    )
    periods = dict(evidence.PERIODS)
    if study == "recovery":
        periods["restart"] = 3600
    return {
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
                    relative not in names and safe_name(relative),
                    "unsafe/duplicate archive path",
                )
                names.add(relative)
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
                    count <= 2048
                    and item.size <= 64 * 1024**2
                    and total <= 512 * 1024**2,
                    "archive limits exceeded",
                )
                require(
                    relative not in names and safe_name(relative),
                    "unsafe/duplicate archive path",
                )
                names.add(relative)
                with archive.extractfile(item) as stream:
                    yield relative, stream.read(item.size + 1)
    require(names, "empty archive SDK")


def safe_name(name):
    parts = PurePosixPath(name).parts
    return (
        bool(parts)
        and not name.startswith("/")
        and "\\" not in name
        and all(part not in (".", "..") for part in parts)
        and PurePosixPath(name).as_posix() == name
    )


def bind_archive(archive, installed, kind):
    require(
        installed.is_absolute() and installed.is_dir() and not installed.is_symlink(),
        "absolute installed SDK directory required",
    )
    identities = {}
    for name, content in archive_files(archive, kind):
        path = installed / name
        require(
            all(
                not ancestor.is_symlink()
                for ancestor in (path, *path.parents)
                if ancestor == installed or installed in ancestor.parents
            ),
            "installed SDK symlink rejected",
        )
        require(path.is_file(), "missing installed SDK member")
        digest = hashlib.sha256(content).hexdigest()
        require(
            file_hash(path) == digest, "installed SDK differs from archive: " + name
        )
        identities[name] = digest
    # Executable/importable unarchived files could shadow checked modules.
    for path in installed.rglob("*"):
        relative = path.relative_to(installed)
        require(not path.is_symlink(), "installed SDK symlink rejected")
        if "__pycache__" in relative.parts or path.is_dir():
            continue
        require(
            not path.is_symlink() and relative.as_posix() in identities,
            "unarchived SDK file",
        )
    return identities


class BsdInfo(ctypes.Structure):
    # SDK sys/proc_info.h: PROC_PIDTBSDINFO. Never emit names, owners or IDs.
    _fields_ = [
        ("words", ctypes.c_uint32 * 12),
        ("names", ctypes.c_char * 48),
        ("scheduling", ctypes.c_uint32 * 6),
        ("start_seconds", ctypes.c_uint64),
        ("start_microseconds", ctypes.c_uint64),
    ]


class TaskInfo(ctypes.Structure):
    _fields_ = [("wide", ctypes.c_uint64 * 6), ("counters", ctypes.c_int32 * 12)]


def linux_birth(stat, boot_id, pid):
    closing = stat.rfind(")")
    require(
        closing > 0 and stat.split("(", 1)[0].strip() == str(pid),
        "invalid process stat",
    )
    values = stat[closing + 1 :].split()
    require(len(values) >= 20 and values[19].isdigit(), "missing OS process start")
    return hashlib.sha256(encoded(["linux", boot_id, pid, values[19]])).hexdigest()


class ProcessObserver:
    """Read a start identity before and after RSS to detect reuse during sampling."""

    def __init__(self):
        require(sys.platform in ("darwin", "linux"), "OS observer profile unsupported")
        if sys.platform == "darwin":
            self.lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
            self.lib.proc_pidinfo.argtypes = [
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint64,
                ctypes.c_void_p,
                ctypes.c_int,
            ]
            self.lib.proc_pidinfo.restype = ctypes.c_int
        else:
            self.boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            require(
                re.fullmatch(r"[0-9a-f-]{36}", self.boot_id),
                "OS boot identity unavailable",
            )

    def birth(self, pid):
        if sys.platform == "darwin":
            info = BsdInfo()
            size = ctypes.sizeof(info)
            require(
                self.lib.proc_pidinfo(pid, 3, 0, ctypes.byref(info), size) == size
                and info.words[3] == pid
                and info.start_seconds > 0,
                "OS process start unavailable",
            )
            return hashlib.sha256(
                encoded(["darwin", pid, info.start_seconds, info.start_microseconds])
            ).hexdigest()
        data = Path(f"/proc/{pid}/stat").read_text()
        require(len(data) <= 8192, "unbounded process stat")
        return linux_birth(data, self.boot_id, pid)

    def sample(self, pid):
        require(type(pid) is int and pid > 0, "invalid observed PID")
        birth = self.birth(pid)
        if sys.platform == "darwin":
            info = TaskInfo()
            size = ctypes.sizeof(info)
            require(
                self.lib.proc_pidinfo(pid, 4, 0, ctypes.byref(info), size) == size,
                "RSS unavailable",
            )
            rss = int(info.wide[1])
        else:
            lines = Path(f"/proc/{pid}/status").read_text().splitlines()
            found = [line.split() for line in lines if line.startswith("VmRSS:")]
            require(
                len(found) == 1 and len(found[0]) == 3 and found[0][2] == "kB",
                "RSS unavailable",
            )
            rss = int(found[0][1]) * 1024
        require(
            rss > 0 and birth == self.birth(pid), "process changed during RSS sample"
        )
        return {"pid": pid, "birth_id": birth, "rss_bytes": rss}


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
        self.primary.append(
            {
                **row,
                "host_clock": {
                    "monotonic_ns": time.monotonic_ns(),
                    "wall_time_ns": time.time_ns(),
                    "boot_time_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                    if hasattr(time, "CLOCK_BOOTTIME")
                    else None,
                },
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
            self.process.append(
                {"kind": "sample", **common, "processes": self.snapshot()}
            )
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
            self.process.append(
                {"kind": "complete" if kind == "duration-complete" else kind, **common}
            )


def freeze(args):
    config = configuration(args.study, args.purpose, args.seconds, args.storage_mode)
    require(sys.version_info[:2] == (3, 14), "registered Python 3.14 required")
    require(
        re.fullmatch(r"[0-9a-f]{40}", args.sdk_commit), "exact source commit required"
    )
    profile = PROFILES.get((sys.platform, platform.machine()))
    require(profile is not None, "producer supports macOS ARM64 and Linux x86-64 only")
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
        file_hash(worker) in bindings["python"].values()
        and file_hash(worker) in bindings["node"].values(),
        "worker not present in both archives",
    )
    require(
        args.directory.is_absolute() and not args.directory.exists(),
        "new absolute run directory required",
    )
    require(regular(args.node), "trusted explicit Node executable required")
    node_version = subprocess.check_output(
        [str(args.node), "--version"], text=True
    ).strip()
    parsed_node = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", node_version)
    require(
        parsed_node is not None
        and int(parsed_node[1]) == 24
        and int(parsed_node[2]) >= 10,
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
    python_files = copy_tree(
        args.python_sdk, output / "python/cigar_sdk", {"__pycache__", "_native"}
    )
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
    inputs = {
        name: file_hash(output / name)
        for name in ("worker", "native-build.json", "python.whl", "node.tgz")
    }
    inputs.update(
        {"python/cigar_sdk/" + name: value for name, value in python_files.items()}
    )
    inputs.update({"typescript/" + name: value for name, value in node_files.items()})
    inputs.update(
        {
            "harness/" + name: file_hash(output / "harness" / name)
            for name in (*HARNESSES, *EXTRA_HARNESSES, "plan.md")
        }
    )
    fixture_hash = hashlib.sha256(
        encoded(fixture(json.loads(CONFIG.read_bytes()), 12))
    ).hexdigest()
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
    memory_plan = evidence.configuration(
        args.study, args.purpose, profile, args.sdk_commit, artifacts
    )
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
    }
    for name, value in (("memory-plan.json", memory_plan), ("plan.json", plan)):
        with (output / name).open("xb") as stream:
            stream.write(encoded(value))
    print(
        json.dumps(
            {"directory": str(output), "plan_sha256": file_hash(output / "plan.json")}
        ),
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
        ),
        "configuration drift",
    )
    require(
        plan["platform"] == PROFILES.get((sys.platform, platform.machine())),
        "platform drift",
    )
    for name, digest in plan["inputs"].items():
        require(
            safe_name(name) and file_hash(directory / name) == digest,
            "frozen input drift",
        )
    require(
        Path(__file__).resolve()
        == (directory / "harness/broker_endurance.py").resolve()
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
    ):
        imported = Path(sys.modules[module].__file__).resolve()
        expected = directory / "harness" / (module + ".py")
        require(
            imported == expected.resolve()
            and file_hash(imported) == plan["inputs"]["harness/" + module + ".py"],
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
    return plan, memory


def run(directory):
    plan, memory_plan = validate_inputs(directory)
    # No resume: both journals are exclusive-create, before any worker starts.
    primary = Journal(directory / "observations.jsonl", evidence.MAX_TRANSCRIPT_BYTES)
    process = ProcessJournal(
        directory / "process-observations.jsonl", evidence.MAX_TRANSCRIPT_BYTES
    )
    paired = PairedJournal(primary, process, ProcessObserver(), plan["dedicated_host"])
    sys.path.insert(0, str(directory / "python"))
    soak = Soak(directory, plan, paired)
    if plan["configuration"]["storage_mode"] == "sqlite-rows.v1":
        # Unsupported SDKs/workers fail; never change the registered storage policy.
        soak.options["storage_mode"] = "sqlite-rows.v1"
    paired.soak = soak
    failure, measurements, memory = None, None, None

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
        primary.append(
            {"kind": "failure", "failure": failure, "checks": soak.transcript.events}
        )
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
    full_duration = (
        259200 if plan["configuration"]["study"] == "uninterrupted" else 86400
    )
    if failure is None:
        try:
            measurements = replay_api(directory, plan)
            require(
                measurements["observations_sha256"] == primary.digest.hexdigest(),
                "primary evidence drift",
            )
            if plan["configuration"]["seconds"] == full_duration:
                memory = evidence.replay(
                    memory_plan, directory / "process-observations.jsonl"
                )
        except Exception as error:
            failure = {"kind": type(error).__name__, "phase": "independent-replay"}
    qualified = (
        failure is None
        and memory is not None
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
        "memory_and_cadence_qualified": qualified,
        "release_qualified": False,
        "independent_api_authority_and_platform_qualification_pending": True,
        "independent_host_clock_audit_pending": True,
        "short_diagnostic": plan["configuration"]["seconds"] != full_duration,
        "model_calls": 0,
    }
    with (directory / "result.json").open("xb") as stream:
        stream.write(encoded(report))
    print(json.dumps(report), flush=True)
    if failure is not None or (
        plan["configuration"]["purpose"] == "acceptance" and not qualified
    ):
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
    setup.add_argument("--study", choices=("uninterrupted", "recovery"), required=True)
    setup.add_argument(
        "--purpose", choices=("diagnostic", "acceptance"), default="diagnostic"
    )
    setup.add_argument("--seconds", type=int)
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
