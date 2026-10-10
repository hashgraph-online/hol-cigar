#!/usr/bin/env python3
"""Offline, archive-driven clean-install checks; never grants release qualification.

Use a reviewed plan with pinned local wheel/tgz dependencies and executable hashes.
The SDK is never loaded from this checkout. Every attempt gets a new retained output
directory, including installer output, native probes and six application journals.
"""

from __future__ import annotations

import argparse
import configparser
import email.parser
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tarfile
import threading
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, cast

ROOT = Path(__file__).resolve().parents[1]
MAX_ARCHIVE = 512 * 1024 * 1024
MAX_EXPANDED = 1024 * 1024 * 1024
MAX_LOG = 8 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}\Z")
TOP_KEYS = {"schema", "kind", "source_commit", "platform", "target", "core_version", "protocol",
            "python_version", "node_version", "worker_sha256", "python", "node", "npm_cli",
            "wheel", "npm", "python_dependencies", "node_dependencies", "fixture", "oracle", "node_launcher"}


class QualificationError(ValueError):
    pass


def require(value: bool, message: str) -> None:
    if not value:
        raise QualificationError(message)


def strict_json(payload: bytes) -> dict[str, Any]:
    require(len(payload) <= MAX_LOG, "JSON exceeds limit")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def constant(value: str) -> Any:
        raise QualificationError(f"non-finite JSON constant {value}")

    value = json.loads(payload.decode("utf8"), object_pairs_hook=pairs, parse_constant=constant)
    require(isinstance(value, dict), "JSON must be an object")
    return cast(dict[str, Any], value)


def write_json(path: Path, value: Any) -> None:
    with path.open("x", encoding="utf8") as handle:
        json.dump(value, handle, sort_keys=True, indent=2, allow_nan=False)
        handle.write("\n")


def binding(path: Path) -> dict[str, Any]:
    require(path.is_absolute(), "input path must be absolute")
    require(path.resolve(strict=True) == path, "input path must be canonical without symlinks")
    metadata = path.stat()
    require(stat.S_ISREG(metadata.st_mode) and metadata.st_size <= MAX_ARCHIVE, "input must be a bounded regular file")
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    after = path.stat()
    require((metadata.st_ino, metadata.st_size, metadata.st_mtime_ns) ==
            (after.st_ino, after.st_size, after.st_mtime_ns), "input changed while hashing")
    return {"path": str(path), "sha256": digest, "bytes": metadata.st_size}


def verify(record: Any) -> dict[str, Any]:
    require(isinstance(record, dict) and set(record) == {"path", "sha256"}, "invalid file binding")
    require(isinstance(record["path"], str) and isinstance(record["sha256"], str) and
            HEX.fullmatch(record["sha256"]) is not None, "invalid pinned file hash")
    observed = binding(Path(record["path"]))
    require(observed["sha256"] == record["sha256"], "pinned file hash mismatch")
    return observed


def validate_plan(plan: dict[str, Any]) -> list[dict[str, Any]]:
    require(set(plan) == TOP_KEYS and plan["schema"] == "cigar.installed-sdk-plan.v1", "invalid closed plan schema")
    require(plan["kind"] in {"development", "candidate"}, "invalid artifact kind")
    require(isinstance(plan["source_commit"], str) and re.fullmatch(r"[0-9a-f]{40}", plan["source_commit"]) is not None,
            "source_commit must identify the archive build source; it is not verified by this check")
    for key in ("platform", "target", "core_version", "protocol", "python_version", "node_version"):
        require(isinstance(plan[key], str) and 0 < len(plan[key]) <= 128, "invalid identity field")
    require(plan["protocol"] == "cigar.context-worker.v1", "unsupported protocol")
    require(isinstance(plan["worker_sha256"], str) and HEX.fullmatch(plan["worker_sha256"]) is not None,
            "invalid worker hash")
    records = [verify(plan[key]) for key in ("python", "node", "npm_cli", "wheel", "npm", "fixture", "oracle", "node_launcher")]
    for key in ("python_dependencies", "node_dependencies"):
        require(isinstance(plan[key], list) and 1 <= len(plan[key]) <= 16, "dependency archives must be explicit and bounded")
        records.extend(verify(record) for record in plan[key])
    require(len({record["path"] for record in records}) == len(records), "input paths must be unique")
    return records


def safe_member(name: str, seen: set[str]) -> None:
    value = PurePosixPath(name)
    require(bool(name) and not value.is_absolute() and "\\" not in name and
            all(part not in {"", ".", ".."} for part in name.rstrip("/").split("/")), "unsafe archive member")
    key = name.rstrip("/").casefold()
    require(key not in seen, "duplicate or case-colliding archive member")
    seen.add(key)


def inspect_wheel(path: Path, plan: dict[str, Any], *, sdk: bool) -> dict[str, Any]:
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        require(len(members) <= 10_000 and sum(item.file_size for item in members) <= MAX_EXPANDED, "wheel exceeds bounds")
        seen: set[str] = set()
        for item in members:
            safe_member(item.filename, seen)
            mode = item.external_attr >> 16
            require(not stat.S_ISLNK(mode) and (stat.S_IFMT(mode) in {0, stat.S_IFREG, stat.S_IFDIR}), "wheel contains special member")
        metadata_names = [name for name in archive.namelist() if name.endswith(".dist-info/METADATA")]
        require(len(metadata_names) == 1, "wheel must have one distribution metadata file")
        metadata = email.parser.BytesParser().parsebytes(archive.read(metadata_names[0]))
        if not sdk:
            require(metadata["Name"] == "protobuf", "only the explicit protobuf runtime wheel is supported")
            return {"name": metadata["Name"], "version": metadata["Version"]}
        require(metadata["Name"] == "hol-cigar" and metadata["Version"] == plan["python_version"], "wheel SDK identity mismatch")
        require(any("LICENSE" in name and ".dist-info/" in name for name in archive.namelist()) and
                any("NOTICE" in name and ".dist-info/" in name for name in archive.namelist()), "wheel license or notice missing")
        entrypoints = configparser.ConfigParser(interpolation=None)
        entrypoints.read_string(archive.read(metadata_names[0].removesuffix("METADATA") + "entry_points.txt").decode("utf8"))
        require(entrypoints.get("console_scripts", "cigar-store", fallback=None) == "cigar_sdk.store_cli:main",
                "wheel store console entrypoint mismatch")
        require("cigar_sdk/store_cli.py" in archive.namelist(), "wheel store CLI implementation missing")
        directory = "cigar_sdk/_native/" + plan["platform"] + "/"
        manifest = strict_json(archive.read(directory + "manifest.json"))
        executable = "cigar-context-worker.exe" if plan["platform"].startswith("win32") else "cigar-context-worker"
        digest = hashlib.sha256(archive.read(directory + executable)).hexdigest()
        validate_manifest(manifest, digest, plan)
        return {"name": metadata["Name"], "version": metadata["Version"], "manifest": manifest}


def validate_manifest(manifest: dict[str, Any], digest: str, plan: dict[str, Any]) -> None:
    require(manifest.get("target") == plan["target"] and manifest.get("core_version") == plan["core_version"] and
            manifest.get("protocol") == plan["protocol"] and manifest.get("sha256") == digest == plan["worker_sha256"],
            "bundled native identity mismatch")


def inspect_npm(path: Path, plan: dict[str, Any], *, sdk: bool) -> dict[str, Any]:
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        require(len(members) <= 10_000 and sum(item.size for item in members) <= MAX_EXPANDED, "npm archive exceeds bounds")
        seen: set[str] = set()
        for item in members:
            safe_member(item.name, seen)
            require(item.name.startswith("package/") and (item.isfile() or item.isdir()), "npm archive contains special member")

        def read(name: str) -> bytes:
            item = archive.getmember("package/" + name)
            require(item.isfile(), "npm metadata must be a file")
            handle = archive.extractfile(item)
            if handle is None:
                raise QualificationError("npm archive file missing")
            with handle:
                return handle.read()

        package = strict_json(read("package.json"))
        if not sdk:
            require(package.get("name") == "@bufbuild/protobuf", "only the explicit protobuf runtime npm archive is supported")
            return {"name": package["name"], "version": package["version"]}
        require(package.get("name") == "@hol-org/cigar" and package.get("version") == plan["node_version"], "npm SDK identity mismatch")
        require(package.get("license") == "Apache-2.0" and bool(read("LICENSE")) and bool(read("NOTICE")), "npm license or notice missing")
        require(not any(key in package.get("scripts", {}) for key in ("preinstall", "install", "postinstall")), "npm install hooks forbidden")
        require(package.get("bin", {}).get("cigar-store") == "./dist/store-cli.js" and bool(read("dist/store-cli.js")),
                "npm store bin entrypoint mismatch")
        directory = "native/" + plan["platform"] + "/"
        manifest = strict_json(read(directory + "manifest.json"))
        executable = "cigar-context-worker.exe" if plan["platform"].startswith("win32") else "cigar-context-worker"
        validate_manifest(manifest, hashlib.sha256(read(directory + executable)).hexdigest(), plan)
        return {"name": package["name"], "version": package["version"], "manifest": manifest}


def clean_environment(workspace: Path) -> dict[str, str]:
    # Isolate package configuration with explicit paths, without redirecting
    # the operator's home directory or inheriting credential-bearing settings.
    result = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
              "PATH": os.defpath, "TZ": "UTC", "TMPDIR": str(workspace / "tmp"), "TEMP": str(workspace / "tmp"),
              "TMP": str(workspace / "tmp"), "PIP_CONFIG_FILE": os.devnull, "PYTHONDONTWRITEBYTECODE": "1",
              "npm_config_userconfig": str(workspace / "npm-user.conf"), "npm_config_globalconfig": str(workspace / "npm-global.conf")}
    if os.name == "nt":
        # Interpreter/process loading requires the OS directory; never carry credentials.
        for key in ("SystemRoot", "WINDIR"):
            if key in os.environ:
                result[key] = os.environ[key]
    return result


def run(command: list[str], directory: Path, environment: dict[str, str], log: Path,
        attempts: list[dict[str, Any]], *, timeout: int = 120) -> bytes:
    start = time.monotonic()
    record: dict[str, Any] = {"command": command, "cwd": str(directory), "log": str(log), "timeout_seconds": timeout}
    attempts.append(record)
    process = subprocess.Popen(command, cwd=directory, env=environment, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=os.name != "nt")
    record.update(pid=process.pid, cleanup_pgid=None)
    chunks: list[bytes] = []
    overflow = threading.Event()
    reader_errors: list[str] = []
    cleanup_errors: list[str] = []

    def stop() -> None:
        # Only the main thread signals, before its first successful wait/reap.
        # Never poll here: an exited but unreaped owner still reserves its PID.
        if process.returncode is not None:
            return
        try:
            if os.name != "nt":
                group = os.getpgid(process.pid)
                record["cleanup_pgid"] = group
                if group != process.pid:
                    cleanup_errors.append("PrivateProcessGroupRequired")
                    return
                os.killpg(group, signal.SIGKILL)
            else:
                process.kill()
        except ProcessLookupError:
            if os.name == "nt":
                record["cleanup_group_already_gone"] = True
                return
            # start_new_session successfully established PGID=pid. Darwin
            # getpgid cannot inspect a zombie, but this unreaped Popen owner
            # still reserves its PID and private group identity.
            record["cleanup_pgid"] = process.pid
            record["cleanup_group_witness"] = "private-launch-exited-owner"
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                record["cleanup_group_already_gone"] = True
            except OSError as error:
                cleanup_errors.append(type(error).__name__)
        except OSError as error:
            cleanup_errors.append(type(error).__name__)

    def consume() -> None:
        total = 0
        assert process.stdout is not None
        try:
            with log.open("xb") as handle:
                while block := process.stdout.read(8192):
                    remaining = MAX_LOG - total
                    if remaining > 0:
                        part = block[:remaining]
                        handle.write(part)
                        chunks.append(part)
                        total += len(part)
                    if len(block) > remaining:
                        overflow.set()
                        break
        except Exception as error:
            reader_errors.append(type(error).__name__)

    reader = threading.Thread(target=consume, daemon=True)
    timed_out = False
    primary: BaseException | None = None
    deadline = start + timeout
    cleanup_started = 0.0
    cleanup_end = 0.0
    cleanup_finished = 0.0
    try:
        reader.start()
        # Do not reap the leader while a descendant may retain its pipe.
        while reader.is_alive() and not overflow.is_set() and not reader_errors:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            reader.join(timeout=min(0.05, remaining))
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
        if not timed_out and not overflow.is_set() and not reader_errors:
            process.wait(timeout=remaining)
    except subprocess.TimeoutExpired as error:
        timed_out = True
        primary = error
    except BaseException as error:
        primary = error
    finally:
        # One allowance for signaling, wait/reap and pipe-reader completion.
        # It is never restarted after an error or between cleanup operations.
        cleanup_started = time.monotonic()
        cleanup_end = cleanup_started + 5
        if primary is not None or timed_out or overflow.is_set() or reader_errors:
            try:
                stop()
            except BaseException as error:
                cleanup_errors.append(type(error).__name__)
        if process.returncode is None:
            try:
                process.wait(timeout=max(0.0, cleanup_end - time.monotonic()))
            except BaseException as error:
                cleanup_errors.append(type(error).__name__)
        try:
            if reader.is_alive():
                reader.join(timeout=max(0.0, cleanup_end - time.monotonic()))
            if reader.is_alive():
                cleanup_errors.append("ReaderCleanupIncomplete")
            elif process.stdout is not None:
                process.stdout.close()
        except BaseException as error:
            cleanup_errors.append(type(error).__name__)
        cleanup_finished = time.monotonic()
        if cleanup_finished > cleanup_end:
            cleanup_errors.append("OriginalCleanupDeadline")
    record.update({"returncode": process.returncode, "elapsed_seconds": time.monotonic() - start,
                   "timed_out": timed_out, "log_overflow": overflow.is_set(),
                   "reader_complete": not reader.is_alive(),
                   "reader_errors": list(reader_errors), "cleanup_errors": cleanup_errors,
                   "primary_error_class": type(primary).__name__ if primary is not None else None,
                   "primary_error_message": str(primary)[:4096] if primary is not None else None,
                   "cleanup_started_monotonic": cleanup_started,
                   "cleanup_original_end_monotonic": cleanup_end,
                   "cleanup_finished_monotonic": cleanup_finished,
                   "cleanup_complete": process.returncode is not None and not reader.is_alive() and
                       not cleanup_errors and cleanup_finished <= cleanup_end})
    try:
        record["log_binding"] = binding(log)
    except Exception as error:
        record["log_binding_error_class"] = type(error).__name__
        if primary is None:
            primary = error
    # Log binding is ancillary and may fail after the work/cleanup record.
    # Retain an earlier primary, otherwise publish this late primary truthfully.
    record["primary_error_class"] = type(primary).__name__ if primary is not None else None
    record["primary_error_message"] = str(primary)[:4096] if primary is not None else None
    if primary is not None and not isinstance(primary, Exception):
        raise primary
    try:
        require(primary is None and record["cleanup_complete"] and not reader_errors and
                not timed_out and not overflow.is_set() and process.returncode == 0 and
                "log_binding" in record, "command failed; inspect retained attempt log")
    except QualificationError as error:
        if primary is not None:
            raise error from primary
        raise
    return b"".join(chunks)


def validate_probe(value: dict[str, Any], plan: dict[str, Any], runtime: str, prefix: Path) -> None:
    require(value.get("schema") == "cigar.installed-sdk-probe.v1" and value.get("runtime") == runtime, "invalid installed probe")
    package = Path(value["package_root"])
    require(package.is_relative_to(prefix) and package.resolve() == package, "SDK loaded outside fresh installation")
    worker = Path(value["worker_path"])
    require(worker.is_relative_to(package) and worker.resolve() == worker, "native fallback outside installed SDK")
    require(value["package_version"] == plan["python_version" if runtime == "python" else "node_version"], "installed package version mismatch")
    version = tuple(map(int, value["runtime_version"].split(".")))
    require((version[:2] == (3, 14) if runtime == "python" else version[0] == 24 and version >= (24, 10, 0)), "unsupported installed runtime")
    require(value.get("tamper_refusal") == "WorkerIntegrity" and
            value.get("worker_sha256") == value.get("restored_sha256") == plan["worker_sha256"], "native integrity test failed")
    require(value.get("optional_dependencies_absent") is True, "optional exporters/parser dependencies installed unexpectedly")
    isolated = value.get("isolated_telemetry", {})
    require(isolated.get("schema") == "cigar.telemetry-consumer.v1" and isolated.get("cleanup_complete") is True and
            isolated.get("state") == "closed" and isolated.get("recorded") == isolated.get("submitted") == 1 and
            all(isolated.get(key) == 0 for key in ("partial", "unknown", "discarded", "in_flight")),
            "installed telemetry worker lifecycle failed")
    capability = value["capabilities"]
    require(capability.get("worker_source") == "bundled" and capability.get("worker_available") is True and
            capability.get("platform") == plan["platform"] and capability.get("error_code") is None, "installed platform mismatch")
    validate_manifest(value["manifest"], value["worker_sha256"], plan)
    handshake = value["handshake"]
    require(handshake.get("protocol") == plan["protocol"] and handshake.get("core_version") == plan["core_version"], "observed native handshake mismatch")


def verify_installed_files(archive_path: Path, package: Path, runtime: str) -> int:
    """Bind SDK bytes to the submitted archive; exclude installer-generated metadata/pyc."""
    checked = 0

    def check(relative: str, payload: bytes) -> None:
        nonlocal checked
        destination = package / relative
        require(destination.resolve(strict=True) == destination and destination.is_relative_to(package),
                "installed SDK file escaped package")
        require(binding(destination)["sha256"] == hashlib.sha256(payload).hexdigest(), "installed SDK bytes differ from archive")
        checked += 1

    if runtime == "python":
        with zipfile.ZipFile(archive_path) as zip_archive:
            for zip_item in zip_archive.infolist():
                if zip_item.filename.startswith("cigar_sdk/") and not zip_item.is_dir():
                    check(zip_item.filename.removeprefix("cigar_sdk/"), zip_archive.read(zip_item))
    else:
        with tarfile.open(archive_path, "r:gz") as tar_archive:
            for tar_item in tar_archive:
                if tar_item.isfile():
                    handle = tar_archive.extractfile(tar_item)
                    if handle is None:
                        raise QualificationError("npm archive file missing")
                    with handle:
                        check(tar_item.name.removeprefix("package/"), handle.read())
    require(checked > 0, "empty installed SDK inventory")
    return checked


def validate_maintenance_probe(value: dict[str, Any], plan: dict[str, Any], runtime: str,
                               phase: str, mode: str, directory: Path, package: Path) -> None:
    common = {"schema", "runtime", "phase", "mode", "directory", "package_root", "worker_path", "worker_sha256",
              "revision", "provenance", "encoder_refusal", "pending", "following_call_completed", "cleanup_complete",
              "database_sha256"}
    extra = {"identity", "old_revision", "proof"} if phase == "prepare" else {"receipt_status", "stale_cas_refusal"}
    require(set(value) == common | extra and value.get("schema") == "cigar.installed-maintenance-probe.v1" and
            value.get("runtime") == runtime and value.get("phase") == phase and value.get("mode") == mode,
            "invalid installed maintenance probe")
    require(value.get("directory") == str(directory) and value.get("package_root") == str(package),
            "maintenance probe installation/store mismatch")
    worker = Path(value["worker_path"])
    require(worker.is_relative_to(package) and worker.resolve(strict=True) == worker and
            binding(worker)["sha256"] == value.get("worker_sha256") == plan["worker_sha256"],
            "maintenance probe worker mismatch")
    require(value.get("encoder_refusal") == "LimitExceeded" and type(value.get("pending")) is int and
            value["pending"] == 0 and value.get("following_call_completed") is True and
            value.get("cleanup_complete") is True, "installed admission or cleanup failed")
    require(value.get("database_sha256") == binding(directory / "broker.sqlite3")["sha256"],
            "maintenance probe database mismatch")
    require(isinstance(value.get("revision"), dict) and value["revision"].get("version") == "2", "wrong source revision")
    if phase == "prepare":
        require(value["proof"].get("status") == "admitted" and value["old_revision"].get("version") == "1",
                "initial checked receipt missing")
    else:
        require(value["stale_cas_refusal"] == "Conflict" and value["receipt_status"] in {"admitted", "unknown"},
                "restored receipt/CAS check failed")


def qualify_maintenance(plan: dict[str, Any], output: Path, consumer: Path, installed_python: str,
                        probes: dict[str, dict[str, Any]], copied: dict[str, Path], execute: Any,
                        tools: dict[str, Path]) -> dict[str, Any]:
    fixture = strict_json(copied[str(tools["fixture"])].read_bytes())
    require(fixture.get("schema") == "cigar.installed-maintenance-fixture.v1", "wrong maintenance fixture")
    expectation = output / "maintenance-expected.json"
    write_json(expectation, fixture["expectation"])
    node_actor = consumer / "maintenance.mjs"
    shutil.copyfile(copied[str(tools["node"])], node_actor)
    root = output / "maintenance"
    root.mkdir(mode=0o700)
    evidence: dict[str, Any] = {"schema": "cigar.installed-maintenance-qualification.v1", "cases": [], "release_qualified": False}
    for runtime in ("python", "node"):
        package = Path(probes[runtime]["package_root"])
        if runtime == "python":
            entry = Path(installed_python).parent / ("cigar-store.exe" if os.name == "nt" else "cigar-store")
            cli = [str(entry)]
        else:
            entry = package / "dist/store-cli.js"
            cli = [plan["node"]["path"], str(entry)]
            if os.name != "nt":
                shim = consumer / "node_modules/.bin/cigar-store"
                require(shim.is_symlink() and shim.resolve(strict=True) == entry, "npm store shim target mismatch")
                cli = [plan["node"]["path"], str(shim)]
        evidence[runtime + "_entrypoint"] = binding(entry)
        for mode in ("sqlite-checkpoint.v1", "sqlite-rows.v1"):
            label = runtime + "-" + mode.removesuffix(".v1")
            case = root / label
            case.mkdir(mode=0o700)
            source, backup, restored = [case / name for name in ("source", "backup", "restored")]
            seed_path = case / "seed.json"
            actors = [installed_python, "-I", str(copied[str(tools["python"])])] if runtime == "python" else [plan["node"]["path"], str(node_actor)]

            def actor(phase: str, directory: Path, actual_mode: str, receipt_mode: str = "retained") -> dict[str, Any]:
                args = [*actors, "--phase", phase, "--mode", actual_mode, "--directory", str(directory),
                        "--fixture", str(copied[str(tools["fixture"])])]
                if phase == "activate":
                    args.extend(["--seed", str(seed_path), "--receipts", receipt_mode])
                report = strict_json(execute(args, label + "-" + phase + "-" + directory.name, consumer))
                validate_maintenance_probe(report, plan, runtime, phase, actual_mode, directory, package)
                require(report["provenance"] == fixture["provenance"], "installed provenance differs")
                write_json(case / (phase + "-" + directory.name + ".json"), report)
                return report

            def decode(directory: Path, stage: str) -> dict[str, Any]:
                destination = case / (stage + "-decode.json")
                execute([plan["python"]["path"], "-I", str(copied[str(tools["decoder"])]),
                         "--database", str(directory / "broker.sqlite3"), "--expected", str(expectation),
                         "--output", str(destination)], label + "-" + stage + "-decoder")
                decoded = strict_json(destination.read_bytes())
                require(decoded.get("status") == "verified-development-evidence" and decoded.get("input_stable") is True,
                        "independent installed store decode failed")
                return decoded

            seed = actor("prepare", source, mode)
            write_json(seed_path, seed)
            original = binding(source / "broker.sqlite3")
            states = {"source": decode(source, "source")}
            require(states["source"].get("sequence") == 4 and states["source"].get("anchor_sequence") == 1 and
                    states["source"].get("journal_records") == 3 and
                    states["source"].get("sqlite_schema") == (1 if mode == "sqlite-checkpoint.v1" else 3),
                    "actual pruned journal or codec witness missing")
            commands: list[dict[str, Any]] = []

            def operate(operation: str, input_path: Path, destination: Path | None = None) -> str:
                args = [*cli, operation, "--domain", fixture["domain"], "--mode", mode,
                        "--source", str(input_path), "--timeout", "10"]
                if destination:
                    args.extend(["--destination", str(destination)])
                report = strict_json(execute(args, label + "-cli-" + operation, consumer))
                require(report.get("schema") == "cigar.store-cli.v1" and report.get("status") == "verified" and
                        report.get("operation") == operation and report.get("worker_stopped") is True and
                        report.get("activated") is False, "installed CLI failed or activated output")
                digest = report.get("result", {}).get("evidence_sha256")
                expected_mode = "sqlite-rows.v1" if operation == "migrate-to-rows" else mode
                require(report.get("result", {}).get("mode") == expected_mode and
                        report.get("result", {}).get("verified") is True and
                        report.get("result", {}).get("source_modified") is False, "CLI native result differs")
                require(isinstance(digest, str) and HEX.fullmatch(digest) is not None, "CLI evidence digest invalid")
                commands.append(report)
                return cast(str, digest)

            digest = operate("verify", source)
            require(operate("backup", source, backup) == digest and binding(backup / "broker.sqlite3")["sha256"] == original["sha256"],
                    "installed backup differs")
            states["backup"] = decode(backup, "backup")
            backup_before = binding(backup / "broker.sqlite3")
            require(operate("restore", backup, restored) == digest, "installed restore digest differs")
            states["restored_before_activation"] = decode(restored, "restored-before")
            activation = actor("activate", restored, mode)
            require(activation["receipt_status"] == "admitted" and activation["revision"]["epoch"] != seed["old_revision"]["epoch"],
                    "restored proof or epoch failed")
            states["restored_after_activation"] = decode(restored, "restored-after")
            migrated_activation = None
            if mode == "sqlite-checkpoint.v1":
                migrated = case / "migrated"
                require(operate("migrate-to-rows", backup, migrated) == digest, "installed migration digest differs")
                states["migrated_before_activation"] = decode(migrated, "migrated-before")
                migrated_activation = actor("activate", migrated, "sqlite-rows.v1", "discarded")
                require(migrated_activation["receipt_status"] == "unknown", "migration invented a historical receipt")
                states["migrated_after_activation"] = decode(migrated, "migrated-after")
            require(binding(source / "broker.sqlite3") == original and binding(backup / "broker.sqlite3") == backup_before,
                    "original or backup changed during maintenance")
            evidence["cases"].append({"runtime": runtime, "mode": mode, "seed": seed, "commands": commands,
                                      "activation": activation, "migrated_activation": migrated_activation,
                                      "independent_states": states, "original": original, "backup": backup_before})
    return evidence


def qualify(plan_path: Path, output: Path) -> dict[str, Any]:
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and not output.exists() and
            not output.is_symlink() and not output.is_relative_to(ROOT), "output must be new, canonical and outside checkout")
    output.mkdir(mode=0o700)
    receipt: dict[str, Any] = {"schema": "cigar.installed-sdk-qualification.v1", "started_at": datetime.now(timezone.utc).isoformat(),
                              "passed": False, "release_qualified": False, "attempts": [],
                              "scope": "one-platform offline clean install, native integrity, six public fixture journeys and four installed maintenance cases"}
    sources: list[dict[str, Any]] = []
    try:
        receipt["plan"] = binding(plan_path)
        plan = strict_json(plan_path.read_bytes())
        sources = validate_plan(plan)
        owned = [Path(__file__).resolve(), ROOT / "tools/installed_sdk_python_probe.py", ROOT / "tools/installed_sdk_node_probe.mjs"]
        maintenance_tools = {"python": ROOT / "tools/installed_sdk_maintenance_python.py",
                             "node": ROOT / "tools/installed_sdk_maintenance_node.mjs",
                             "fixture": ROOT / "tools/fixtures/installed-maintenance-v1.json",
                             "decoder": ROOT / "benchmarks/store_state_evidence.py"}
        owned.extend(maintenance_tools.values())
        sources.extend(binding(path) for path in owned)
        receipt["inputs"] = sources
        receipt["kind"] = plan["kind"]
        receipt["declared_source_commit"] = plan["source_commit"]
        inputs = output / "inputs"
        inputs.mkdir()
        copied: dict[str, Path] = {}
        for index, source in enumerate(sources):
            directory = inputs / str(index)
            directory.mkdir()
            destination = directory / Path(source["path"]).name
            shutil.copyfile(source["path"], destination)
            require(binding(destination)["sha256"] == source["sha256"], "input copy changed")
            copied[source["path"]] = destination
        write_json(output / "plan.json", plan)

        def local(key: str) -> Path:
            return copied[plan[key]["path"]]

        receipt["archives"] = {"python": inspect_wheel(local("wheel"), plan, sdk=True),
                               "node": inspect_npm(local("npm"), plan, sdk=True),
                               "python_dependencies": [inspect_wheel(copied[item["path"]], plan, sdk=False) for item in plan["python_dependencies"]],
                               "node_dependencies": [inspect_npm(copied[item["path"]], plan, sdk=False) for item in plan["node_dependencies"]]}
        home = output / "home"
        home.mkdir()
        (home / "tmp").mkdir()
        (home / "npm-user.conf").write_text("", encoding="utf8")
        (home / "npm-global.conf").write_text("", encoding="utf8")
        environment = clean_environment(home)
        attempts = receipt["attempts"]

        def execute(command: list[str], label: str, cwd: Path = output) -> bytes:
            return run(command, cwd, environment, output / (label + ".log"), attempts)

        # Execute the original pinned runtimes (a copied executable may lose its runtime libraries).
        python = plan["python"]["path"]
        node = plan["node"]["path"]
        venv = output / "python"
        execute([python, "-I", "-m", "venv", str(venv)], "python-venv")
        installed_python = str(venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
        execute([installed_python, "-I", "-m", "pip", "install", "--no-index", "--no-deps", "--no-cache-dir",
                 *[str(copied[item["path"]]) for item in plan["python_dependencies"]], str(local("wheel"))], "python-install")
        execute([installed_python, "-I", "-m", "pip", "check"], "python-dependencies")
        consumer = output / "node"
        consumer.mkdir()
        write_json(consumer / "package.json", {"name": "cigar-exact-archive-consumer", "version": "1.0.0", "private": True, "type": "module"})
        execute([node, plan["npm_cli"]["path"], "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund",
                 "--cache", str(home / "npm-cache"), "--registry", "https://registry.npmjs.org/",
                 *[str(copied[item["path"]]) for item in plan["node_dependencies"]], str(local("npm"))], "node-install", consumer)
        py_probe = copied[str(owned[1])]
        node_probe = consumer / "probe.mjs"
        shutil.copyfile(copied[str(owned[2])], node_probe)
        probes = {"python": strict_json(execute([installed_python, "-I", str(py_probe)], "python-probe")),
                  "node": strict_json(execute([node, str(node_probe)], "node-probe", consumer))}
        for runtime, probe in probes.items():
            validate_probe(probe, plan, runtime, venv if runtime == "python" else consumer)
        receipt["probes"] = probes
        launcher = consumer / "demo.mjs"
        shutil.copyfile(local("node_launcher"), launcher)
        receipt["journeys"] = []
        for runtime in ("python", "node"):
            for application in ("department", "engineering", "launch"):
                label = runtime + "-" + application
                command = ([installed_python, "-I", "-m", "cigar_sdk.examples.reference_apps", application, "--fixture", str(local("fixture"))]
                           if runtime == "python" else [node, str(launcher), application, str(local("fixture"))])
                raw = execute(command, label, consumer if runtime == "node" else output)
                journal = strict_json(raw)
                require(journal.get("runtime") == runtime and journal.get("application") == application, "wrong application journal")
                write_json(output / (label + ".json"), journal)
                result = strict_json(execute([python, "-I", str(local("oracle")), "--fixture", str(local("fixture")),
                                              "--journal", str(output / (label + ".json"))], label + "-oracle"))
                require(result.get("schema") == "cigar.reference-app-evaluation.v1" and
                        result.get("fixture_checks_passed") is True and result.get("release_qualification") is False and
                        result.get("runtime") == runtime and result.get("application") == application,
                        "independent fixture oracle failed")
                receipt["journeys"].append({"runtime": runtime, "application": application, "oracle": result})
        receipt["maintenance"] = qualify_maintenance(plan, output, consumer, installed_python, probes, copied, execute, maintenance_tools)
        receipt["installed_inventory"] = {}
        receipt["archive_file_counts_verified"] = {}
        for runtime, probe in probes.items():
            package = Path(probe["package_root"])
            receipt["archive_file_counts_verified"][runtime] = verify_installed_files(
                local("wheel" if runtime == "python" else "npm"), package, runtime)
            receipt["installed_inventory"][runtime] = [binding(path) for path in sorted(package.rglob("*")) if path.is_file()]
        receipt["npm_lock"] = binding(consumer / "package-lock.json")
        receipt["passed"] = True
    except Exception as error:
        receipt["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        try:
            receipt["inputs_stable"] = all(binding(Path(item["path"])) == item for item in sources)
            receipt["plan_stable"] = binding(plan_path) == receipt.get("plan")
        except Exception:
            receipt["inputs_stable"] = False
        receipt["passed"] = bool(receipt["passed"] and receipt.get("inputs_stable") and receipt.get("plan_stable"))
        receipt["finished_at"] = datetime.now(timezone.utc).isoformat()
        write_json(output / "result.json", receipt)
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    receipt = qualify(arguments.plan, arguments.output)
    print(json.dumps({"passed": receipt["passed"], "release_qualified": False, "receipt": str(arguments.output / "result.json")}))
    raise SystemExit(0 if receipt["passed"] else 1)


if __name__ == "__main__":
    main()
