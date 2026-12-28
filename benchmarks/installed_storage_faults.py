"""Separate installed storage matrix. No disk pressure during the cadence study."""

import argparse
import ctypes
import errno
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import store_state_evidence
from qualification_artifacts import MIB, WINDOWS, arguments, digest, endurance_inputs, read, require

TOOLS = Path(__file__).resolve().parents[1] / "tools"
FIXTURE = TOOLS / "fixtures/installed-maintenance-v1.json"
CHECKPOINT, ROWS = "sqlite-checkpoint.v1", "sqlite-rows.v1"
DATABASE = "broker.sqlite3"


def stop_worker(process):
    require(process.poll() is None, "fault target already terminated")
    process.kill()
    code = process.wait(timeout=5)
    require(code == (1 if os.name == "nt" else -9), "unwitnessed process kill")
    return {"pid": process.pid, "exit": code}


def refused(call, codes):
    from cigar_sdk import LocalBrokerError

    try:
        call()
    except LocalBrokerError as error:
        require(error.code in codes, "unexpected storage refusal " + error.code)
        return {"code": error.code, "dispatched": error.dispatched}
    raise ValueError("missing storage refusal")


def crash_case(folder, mode, fixture, record):
    from cigar_sdk import LocalContextBroker

    options = {"storage_mode": mode, "storage": {"directory": str(folder), "create_directory": True}}
    domain, provenance = fixture["domain"], fixture["provenance"]
    with LocalContextBroker(domain, **options) as broker:
        broker.replace_source("docs", broker.source_revision("docs"), [fixture["initial"]], provenance)
        old = broker.source_revision("docs")
        intent = ("docs", old, [fixture["updated"]], [], provenance)
        identity = broker.prepare_source_delta(*intent)
        broker.patch_source_checked(identity, *intent)
        record["after_ack"] = stop_worker(broker._process)
    require(broker.cleanup_complete, "acknowledged worker not reaped")
    with LocalContextBroker(domain, **options) as broker:
        proof = broker.source_delta_receipt(identity)
        require(proof["status"] == "admitted", "lost acknowledged delta")
        revision = broker.source_revision("docs")
        require(revision["version"] == "2" and revision["epoch"] != old["epoch"], "wrong recovered epoch")
        record["stale"] = refused(lambda: broker.patch_source_checked(identity, *intent), {"Conflict"})
        staged = broker.begin_source_replace("docs", revision, provenance)
        broker.append_source_documents(staged, [fixture["initial"]])
        record["before_commit"] = stop_worker(broker._process)
    require(broker.cleanup_complete, "staging worker not reaped")
    with LocalContextBroker(domain, **options) as broker:
        record["lost_stage"] = refused(lambda: broker.commit_source_replace(staged), {"Stale"})
        require(broker.source_delta_receipt(identity) == proof and broker.source_revision("docs")["version"] == "2"
                and broker.provenance("docs") == provenance, "committed evidence changed")
    require(broker.cleanup_complete, "recovery cleanup failed")
    return {"identity": identity, "old_revision": old, "proof": proof}


def private_copy(source, destination, domain, mode):
    """Let the bundled worker create its exact private permissions or NTFS ACL."""
    from cigar_sdk import LocalContextBroker

    require(not destination.exists(), "existing scratch store")
    options = {"storage_mode": mode, "storage": {"directory": str(destination), "create_directory": True}}
    with LocalContextBroker(domain, **options):
        pass
    shutil.copyfile(source / DATABASE, destination / DATABASE)
    with LocalContextBroker(domain, **options) as broker:
        require(broker.source_revision("docs")["version"] == "2", "scratch control failed")
    return destination / DATABASE


def damaged_cases(parent, mode, domain, record):
    from cigar_sdk import LocalContextBroker

    for fault in ("malformed", "truncated", "wrong-domain", "denied-write"):
        folder = parent / fault
        database = private_copy(parent / "source", folder, domain, mode)
        payload = database.read_bytes()
        (folder.parent / (fault + "-control.sqlite3")).write_bytes(payload)
        if fault == "malformed":
            payload = b"invalid header!!" + payload[16:]
        if fault == "truncated":
            payload = payload[:len(payload) // 2]
        database.write_bytes(payload)
        if fault == "denied-write":
            # Change only the disposable copy. On Windows this sets FILE_ATTRIBUTE_READONLY.
            database.chmod(stat.S_IREAD)
            try:
                with database.open("r+b"):
                    raise ValueError("write denial unavailable")
            except PermissionError:
                pass
        name = "different-domain" if fault == "wrong-domain" else domain

        def reopen(name=name, folder=folder, fault=fault):
            with LocalContextBroker(name, storage_mode=mode, storage={"directory": str(folder)}) as broker:
                if fault == "denied-write":
                    broker.replace_source("docs", broker.source_revision("docs"), [], read(FIXTURE)["provenance"])

        before = digest(database)
        codes = {"wrong-domain": {"Integrity"}, "denied-write": {"Unavailable", "Transport"}}
        record[fault] = refused(reopen, codes.get(fault, {"Integrity", "Unavailable"}))
        record[fault]["sha256"] = before
        require(digest(database) == before, "refusal altered database")


def pressure_volume(volume, source):
    # Opt-in only, on a separately provisioned, small disposable Windows volume.
    # Never fill a shared disk, create a volume, alter quotas or delete existing files.
    require(sys.platform == "win32" and volume.is_absolute() and volume.resolve() == volume
            and volume == Path(volume.anchor) and not str(volume).startswith("\\\\")
            and volume.drive.lower() not in {source.drive.lower(), Path(sys.executable).drive.lower(),
                                             Path(os.environ["SystemRoot"]).drive.lower()},
            "dedicated scratch drive required")
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    drive = ctypes.c_wchar_p(str(volume))
    filesystem = ctypes.create_unicode_buffer(64)
    require(api.GetDriveTypeW(drive) == 3
            and api.GetVolumeInformationW(drive, None, 0, None, None, None, filesystem, len(filesystem))
            and filesystem.value == "NTFS", "local NTFS scratch drive required")
    marker = volume / "CIGAR-DISPOSABLE-VOLUME"
    total = shutil.disk_usage(volume).total
    require(marker.is_file() and not marker.is_symlink() and marker.stat().st_size == 0
            and 8 * MIB <= total <= 256 * MIB, "unmarked or oversized scratch drive")
    allowed = {marker.name, "System Volume Information", "$RECYCLE.BIN"}
    require(all(entry.name in allowed for entry in volume.iterdir()), "nonempty scratch drive")
    return {"capacity_bytes": total, "filesystem": filesystem.value, "marker_sha256": digest(marker)}


def pressure_case(volume, source, mode, fixture, record):
    from cigar_sdk import LocalContextBroker

    folder = volume / mode
    private_copy(source, folder, fixture["domain"], mode)
    storage = {"directory": str(folder)}
    with LocalContextBroker(fixture["domain"], storage_mode=mode, storage=storage) as broker:
        old = broker.source_revision("docs")
        with tempfile.TemporaryFile(dir=volume, buffering=0) as fill:
            block = os.urandom(65536)
            try:
                for _ in range(4097):
                    require(fill.write(block) == len(block), "short pressure write")
                raise ValueError("pressure volume did not fill")
            except OSError as error:
                if error.errno != errno.ENOSPC:
                    raise
            free = shutil.disk_usage(volume).free
            require(free <= len(block), "no capacity pressure")
            docs = [dict(fixture["updated"], text="x" * (256 * 1024))]
            fault = refused(lambda: broker.replace_source("docs", old, docs, fixture["provenance"]), {"Transport"})
            require(fault["dispatched"] is None, "ambiguous write misclassified")
            record["disk-full"] = {**fault, "free": free, "errno": errno.ENOSPC}
    with LocalContextBroker(fixture["domain"], storage_mode=mode, storage=storage) as broker:
        require(broker.source_revision("docs")["version"] == "2", "ambiguous write changed evidence")
    target = source.parent / "recovered"
    target.mkdir()
    shutil.copyfile(folder / DATABASE, target / DATABASE)


def migrate_interrupt(worker, domain, backup, destination):
    request = {"operation": "migrate_to_rows", "mode": CHECKPOINT, "domain": domain,
               "source": {"directory": str(backup), "create_directory": False},
               "destination": {"directory": str(destination), "create_directory": True}}
    require(not destination.exists(), "migration destination already exists")
    with subprocess.Popen([worker, "--broker-maintenance"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        try:
            process.stdin.write(json.dumps(request).encode() + b"\n")
            process.stdin.close()
            until = time.monotonic() + 10
            while not destination.is_dir():
                require(process.poll() is None and time.monotonic() < until, "migration boundary missed")
            # Creation is the first externally visible destination boundary.
            result = stop_worker(process)
            require(not process.stdout.read(1), "migration already replied")
            return result
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def run_mode(output, plan, mode, pressure, record):
    fixture = read(FIXTURE)
    parent = output / mode
    parent.mkdir()
    source, backup = parent / "source", parent / "backup"
    seed = crash_case(source, mode, fixture, record)
    seed_path = parent / "seed.json"
    seed_path.write_text(json.dumps(seed), encoding="utf-8")
    damaged_cases(parent, mode, fixture["domain"], record)
    if pressure is not None:
        pressure_case(pressure, source, mode, fixture, record)
    commands = record["commands"] = []

    def operation(name, origin, destination):
        command = [sys.executable, "-I", "-B", "-m", "cigar_sdk.store_cli", name, "--mode", mode,
                   "--domain", fixture["domain"], "--source", origin, "--destination", destination, "--timeout", "10"]
        result = subprocess.run(command, stdout=subprocess.PIPE, timeout=20, check=True)
        reply = json.loads(result.stdout)
        commands.append(reply)
        require(reply["status"] == "verified" and reply["worker_stopped"] and not reply["activated"],
                "maintenance failed")

    def activate(folder, storage_mode, receipt):
        actor = Path(plan["installation"]["node"]).parents[2] / "maintenance.mjs"
        require(digest(actor) == digest(TOOLS / "installed_sdk_maintenance_node.mjs"), "wrong installed Node probe")
        command = [plan["node_executable"], actor, "--phase", "activate", "--mode", storage_mode,
                   "--directory", folder, "--fixture", FIXTURE, "--seed", seed_path, "--receipts", receipt]
        result = subprocess.run(command, stdout=subprocess.PIPE, timeout=30, check=True)
        record[folder.name] = json.loads(result.stdout)
        require(record[folder.name]["worker_sha256"] == plan["inputs"]["worker"], "Node worker differs")

    operation("backup", source, backup)
    operation("restore", backup, parent / "restored")
    activate(parent / "restored", mode, "retained")
    if mode == CHECKPOINT:
        record["interrupt"] = migrate_interrupt(plan["installation"]["worker"], fixture["domain"],
                                               backup, parent / "interrupted")
        operation("migrate-to-rows", backup, parent / "migrated")
        activate(parent / "migrated", ROWS, "discarded")
    for name in ("source", "backup", "restored", "migrated", "recovered"):
        if (parent / name).is_dir():
            result = store_state_evidence.evaluate(parent / name / DATABASE, output / "expected.json")
            require(result["expected_state_matches"] and result["input_stable"], "independent state mismatch")
            record.setdefault("databases", {})[name] = result["inputs"]["database"]["sha256"]


def run(args):
    def validate():
        return endurance_inputs(args.endurance, args.plan_sha256, args.candidate, args.candidate_sha256,
                                args.commit, live=True)

    plan, binding = validate()
    require(digest(Path(sys.executable).resolve()) == plan["python_executable_sha256"], "wrong Python")
    from cigar_sdk.local_runtime import bundled_worker

    require(bundled_worker() == Path(plan["installation"]["worker"]), "run under the installed Python")
    full = (plan["platform"] == WINDOWS and sys.platform == "win32"
            and plan["configuration"]["study"] == "windows-mixed"
            and plan["configuration"]["purpose"] == "acceptance")
    require(not full or args.pressure_volume is not None, "disposable pressure volume required")
    output = args.output
    require(output.is_absolute() and output.parent.resolve() == output.parent, "canonical output path required")
    output.mkdir(mode=0o700)
    scripts = (Path(__file__).resolve(), Path(store_state_evidence.__file__),
               TOOLS / "installed_sdk_maintenance_node.mjs")
    registration = {"binding": binding, "endurance_plan_sha256": args.plan_sha256, "acceptance": full,
                    "fixture_sha256": digest(FIXTURE), "pressure": args.pressure_volume is not None,
                    "scripts": {p.name: digest(p) for p in scripts}}
    if args.pressure_volume is not None:
        registration["volume"] = pressure_volume(args.pressure_volume, output)
    (output / "harness").mkdir()
    for script in scripts:
        shutil.copyfile(script, output / "harness" / script.name)
    (output / "plan.json").write_text(json.dumps(registration, sort_keys=True), encoding="utf-8")
    (output / "expected.json").write_text(json.dumps(read(FIXTURE)["expectation"]), encoding="utf-8")
    result = {"plan_sha256": digest(output / "plan.json"), "modes": {}, "complete": False, "release_qualified": False}
    try:
        for mode in (CHECKPOINT, ROWS):
            result["modes"][mode] = {}
            run_mode(output, plan, mode, args.pressure_volume, result["modes"][mode])
        require(validate() == (plan, binding), "installation changed during matrix")
        result["complete"] = True
    except Exception as error:
        result["failure"] = type(error).__name__
        raise
    finally:
        with (output / "observations.json").open("x", encoding="utf-8") as stream:
            json.dump(result, stream, sort_keys=True, indent=2)
    print(json.dumps({"completed_modes": len(result["modes"]), "acceptance": full,
                      "plan_sha256": result["plan_sha256"], "release_qualified": False}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    arguments(parser)
    parser.add_argument("--pressure-volume", type=Path, help="Explicit disposable Windows drive root, 8-256 MiB")
    run(parser.parse_args())
