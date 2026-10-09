"""Versioned observed native compact-copy maintenance, never implicit activation.

Every process is the original returned handle in the actor's private group.
The independent verifier runs separately; no SQLite connection belongs here.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Callable, cast

from durable_acceptance import MAX_RUNTIME_FILE, binding, canonical, strict_record
from durable_acceptance import decode
from durable_acceptance_fixture import encoded
from durable_acceptance_trust import executable_binding
from compact_copy_evidence import read_bound, strict_identity

PROFILE = "compact-copy-maintenance-resume.v4"
EXECUTION_SCHEMA = "cigar.acceptance-execution-registration.v5"
RESULT_SCHEMA = "cigar.acceptance-controller-result.v5"
MAX_STDIO = 1024 * 1024
COMPACTION_FIELDS = {"worker", "timeout_seconds", "max_checkpoint_bytes", "max_cells", "max_proof_bytes", "preflight_flag", "copy_flag", "completion_protocol"}


def admit_compactor(value: Any, maximum_database_bytes: int, *, historical: bool = False) -> dict[str, Any]:
    strict_record(value, COMPACTION_FIELDS, "ClosedMatchedCompactorRequired")
    executable_binding(value["worker"])
    worker_path = Path(value["worker"]["path"])
    if any(part in {".aws", ".ssh", ".gnupg", ".codex", ".hol-support"} for part in worker_path.parts) or worker_path.name.startswith(".env"):
        raise ValueError("ProtectedCompactorExecutablePath")
    if binding(canonical(Path(value["worker"]["path"])), maximum=MAX_RUNTIME_FILE) != value["worker"]:
        raise ValueError("MatchedCompactorExecutableChanged")
    for key, maximum in [("timeout_seconds", 60), ("max_checkpoint_bytes", 512 * 1024**2),
                         ("max_cells", 4_000_000), ("max_proof_bytes", 4 * 1024**3)]:
        if type(value[key]) is not int or not 1 <= value[key] <= maximum:
            raise ValueError("MatchedCompactorBoundsRequired")
    if type(maximum_database_bytes) is not int or not 4096 <= maximum_database_bytes <= 1024**3:
        raise ValueError("IndependentCompactorDatabaseBound")
    protocols = {
        "owned-fd-release-byte.v1": ("--broker-compact-capabilities-gated", "--broker-compact-copy-gated"),
        "owned-stdio-release-byte.v2": ("--broker-compact-capabilities-stdio-v2", "--broker-compact-copy-stdio-v2"),
    }
    pair = protocols.get(value["completion_protocol"]) if type(value["completion_protocol"]) is str else None
    if value["max_proof_bytes"] < 65536 or pair != (value["preflight_flag"], value["copy_flag"]):
        raise ValueError("ObservedGatedCompactorRequired")
    if not historical and value["completion_protocol"] != "owned-stdio-release-byte.v2":
        raise ValueError("LegacyCompactorExecutionUnavailable")
    if not historical and (sys.platform not in ("darwin", "linux") or any(not hasattr(os, name) for name in ("waitid", "WNOWAIT", "WEXITED", "WNOHANG", "P_PID"))):
        raise ValueError("ObservedCompactorPlatformUnavailable")
    return cast(dict[str, Any], value)


def private_bytes(path: Path, body: bytes, maximum: int) -> None:
    if len(body) > maximum:
        raise ValueError("PrivateCompactorRecordBound")
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600), "wb") as handle:
        handle.write(body)
        handle.flush()
        os.fsync(handle.fileno())


def original_reservation(handle: Any) -> Any:
    if handle.returncode is not None or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise ValueError("OriginalCompactorReservationRequired")
    state = os.waitid(os.P_PID, handle.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    if state is not None and (state.si_pid != handle.pid or state.si_code not in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED)):
        raise ValueError("OriginalCompactorReservationLost")
    return state


def invoke_native(worker: dict[str, Any], flag: str, frame: bytes, directory: Path,
                  resources: Any, *, until: float, spawn: Callable[..., Any] = subprocess.Popen,
                  admission: Callable[[str, Any, dict[str, Any], float], dict[str, Any]] | None = None) -> dict[str, Any]:
    """Observe before releasing stdin; retain bounded partial streams on every failure."""
    if flag not in ("--broker-compact-capabilities-stdio-v2", "--broker-compact-copy-stdio-v2") or len(frame) > 65537:
        raise ValueError("ClosedNativeCompactorCommandRequired")
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise ValueError("ExclusiveCompactorChildOwnershipRequired")
    role = "compactor-preflight" if "capabilities" in flag else "compactor-copy"
    directory.mkdir(mode=0o700)
    frame = frame if frame else b"\n"
    if not frame.endswith(b"\n") or frame.count(b"\n") != 1:
        raise ValueError("SingleNativeCompactorRequestRequired")
    command = [worker["path"], flag, "owned-stdio-release-byte.v2"]
    receipt: dict[str, Any] = {"role": role, "argv": command, "started_ns": str(time.monotonic_ns()),
                               "status": "pending", "cleanup_complete": False}
    handle = None
    threads: list[threading.Thread] = []
    errors: list[str] = []
    stdout_ready = threading.Event()
    release_ready = threading.Event()
    stop_input = threading.Event()
    release_written = threading.Event()
    stdout_frame = bytearray()
    gate_released = False
    terminal_requested = False
    primary: BaseException | None = None
    try:
        private_bytes(directory / "command.json", encoded({"argv": command, "stdin_sha256": hashlib.sha256(frame).hexdigest(),
                                                           "worker": worker, "completion_protocol": "owned-stdio-release-byte.v2",
                                                           "group": "inherited-private-guardian"}), 65536)
        private_bytes(directory / "stdin.json", frame, 65537)
        if binding(Path(worker["path"]), maximum=MAX_RUNTIME_FILE) != worker:
            raise ValueError("MatchedCompactorExecutableChanged")
        handle = spawn(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        receipt["pid"] = handle.pid
        # Gated metadata / request-waiting copy cannot race past this OS observation.
        receipt["identity"] = (resources.register(role, handle, worker) if admission is None else
                               resources.register(role, handle, worker, deadline=until))
        receipt["observed_ns"] = str(time.monotonic_ns())
        if admission is not None:
            receipt["input_delivery"] = {"attempted": False, "accepted_bytes": 0, "flushed": False,
                                         "finished_ns": None, "delivery_uncertain": False}
            receipt["root_admission"] = admission(role, handle, worker, until)
            if receipt["root_admission"]["role"] != role or receipt["root_admission"]["pid"] != handle.pid:
                raise ValueError("OriginalCompactorAdmissionJoinRequired")
        def drain(pipe: Any, path: Path) -> None:
            total = 0
            try:
                with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                    while body := pipe.read1(4096):
                        total += len(body)
                        remaining = max(0, MAX_STDIO - (total - len(body)))
                        stream.write(body[:remaining])
                        if path.name == "stdout":
                            stdout_frame.extend(body[:remaining])
                            if b"\n" in stdout_frame:
                                if not stdout_frame.endswith(b"\n") or stdout_frame.count(b"\n") != 1:
                                    raise ValueError("SingleNativeCompactorFrameRequired")
                                stdout_ready.set()
                        if total > MAX_STDIO:
                            raise ValueError("NativeCompactorOutputBound")
            except BaseException as error:
                errors.append(type(error).__name__)
            finally:
                pipe.close()
        def write_input() -> None:
            try:
                remaining = memoryview(frame)
                if admission is not None:
                    receipt["input_delivery"]["attempted"] = True
                    receipt["input_delivery"]["started_ns"] = str(time.monotonic_ns())
                while remaining:
                    if time.monotonic() >= until:
                        raise ValueError("NativeCompactorInputDeadline")
                    written = handle.stdin.write(remaining)
                    if type(written) is not int or written <= 0:
                        raise ValueError("NativeCompactorInputShortWrite")
                    if admission is not None:
                        receipt["input_delivery"]["accepted_bytes"] += written
                    remaining = remaining[written:]
                handle.stdin.flush()
                if admission is not None:
                    receipt["input_delivery"].update(flushed=True, finished_ns=str(time.monotonic_ns()))
                if not release_ready.wait(max(0.0, until - time.monotonic())):
                    raise ValueError("NativeCompactorReleaseDeadline")
                if stop_input.is_set():
                    return
                if handle.stdin.write(b"\x01") != 1:
                    raise ValueError("NativeCompactorReleaseShortWrite")
                handle.stdin.flush()
                handle.stdin.close()
                release_written.set()
            except BaseException as error:
                if admission is not None:
                    receipt["input_delivery"]["error_class"] = type(error).__name__
                    receipt["input_delivery"]["delivery_uncertain"] = receipt["input_delivery"]["attempted"]
                errors.append(type(error).__name__)
            finally:
                if admission is None:
                    handle.stdin.close()
                else:
                    try:
                        handle.stdin.close()
                    except BaseException as secondary:
                        receipt["input_delivery"]["close_error_class"] = type(secondary).__name__
                        errors.append(type(secondary).__name__)
        callbacks: list[tuple[Callable[..., object], tuple[Any, ...]]] = [
            (drain, (handle.stdout, directory / "stdout")),
            (drain, (handle.stderr, directory / "stderr")), (write_input, ())]
        for callback, args in callbacks:
            thread = threading.Thread(target=callback, args=args, daemon=True)
            thread.start()
            threads.append(thread)
        while True:
            state = original_reservation(handle)
            if errors:
                raise ValueError("NativeCompactorStreamFailure")
            if stdout_ready.is_set() and not gate_released:
                if state is not None:
                    raise ValueError("NativeCompactorCompletionGateExitedEarly")
                # Full work remains sampled until a complete result is visible.
                receipt["completion_sample"] = (resources.request({"operation": "sample", "role": role, "pid": handle.pid})
                    if admission is None else resources.request({"operation": "sample", "role": role, "pid": handle.pid}, deadline=until))
                resources.begin_terminal(role, handle) if admission is None else resources.begin_terminal(role, handle, deadline=until)
                receipt["closing_ns"] = str(time.monotonic_ns())
                release_ready.set()
                if not release_written.wait(max(0.0, until - time.monotonic())):
                    raise ValueError("NativeCompactorReleaseDeadline")
                gate_released = True
                receipt["gate_released_ns"] = str(time.monotonic_ns())
            if state is not None and all(not thread.is_alive() for thread in threads):
                break
            if time.monotonic() >= until:
                raise ValueError("NativeCompactorDeadline")
            time.sleep(0.005)
        receipt["returncode"] = handle.wait(timeout=max(0.001, until - time.monotonic()))
        observed_code = state.si_status if state.si_code == os.CLD_EXITED else -state.si_status
        receipt["waitid_terminal"] = {"pid": state.si_pid, "code": state.si_code, "status": state.si_status}
        if handle.returncode != observed_code:
            raise ValueError("OriginalCompactorTerminalMismatch")
        if not gate_released or not stdout_frame.endswith(b"\n") or stdout_frame.count(b"\n") != 1:
            raise ValueError("SingleNativeCompactorFrameRequired")
        decode(bytes(stdout_frame), maximum=65536)
        terminal_requested = True
        resources.terminal(role, handle) if admission is None else resources.terminal(role, handle, deadline=until)
        receipt["owned_terminal_ns"] = str(time.monotonic_ns())
        receipt["cleanup_complete"] = True
        if handle.returncode != 0:
            raise ValueError("NativeCompactorTerminalFailure")
        receipt["status"] = "ok"
        return receipt
    except BaseException as error:
        primary = error
        receipt.update(status="error", primary_error_class=type(error).__name__)
        setattr(error, "compactor_witness", receipt)
        raise
    finally:
        stop_input.set()
        release_ready.set()
        cleanup_errors = []
        cleanup_end = time.monotonic() + 5 if admission is not None else None
        if handle is not None:
            try:
                if handle.returncode is None:
                    if original_reservation(handle) is None:
                        if admission is not None and role in resources.identities:
                            try:
                                resources.begin_terminal(role, handle, deadline=cleanup_end)
                            except BaseException as secondary:
                                cleanup_errors.append(type(secondary).__name__)
                        handle.kill()
                    receipt["returncode"] = handle.wait(timeout=5 if cleanup_end is None else max(0, cleanup_end - time.monotonic()))
                for thread in threads:
                    thread.join(timeout=1 if cleanup_end is None else max(0, cleanup_end - time.monotonic()))
                if any(thread.is_alive() for thread in threads):
                    raise ValueError("NativeCompactorStreamCleanupIncomplete")
                if role in resources.identities and not terminal_requested:
                    terminal_requested = True
                    resources.terminal(role, handle) if admission is None else resources.terminal(role, handle, deadline=cleanup_end)
                elif role in resources.identities:
                    raise ValueError("CompactorResourceTerminalUnverified")
                receipt["cleanup_complete"] = not cleanup_errors
            except BaseException as error:
                cleanup_errors.append(type(error).__name__)
                receipt["cleanup_complete"] = False
            for index, pipe in ((2, handle.stdin), (0, handle.stdout), (1, handle.stderr)):
                if pipe is not None and (index >= len(threads) or not threads[index].is_alive()):
                    try:
                        pipe.close()
                    except BaseException as error:
                        cleanup_errors.append(type(error).__name__)
                        receipt["cleanup_complete"] = False
        receipt.update(finished_ns=str(time.monotonic_ns()), stream_error_classes=errors,
                       cleanup_error_classes=cleanup_errors)
        try:
            private_bytes(directory / "terminal.json", encoded(receipt), 65536)
        except BaseException as error:
            receipt["receipt_error_class"] = type(error).__name__
            if primary is None:
                raise
        if primary is None and cleanup_errors:
            raise ValueError("NativeCompactorCleanupFailure")


def bound_closed_source(path: Path, maximum: int, until: float) -> dict[str, Any]:
    """Separate pre-operation witness; not substituted for verifier-window identities."""
    value, _ = read_bound(path, maximum, until)
    strict_identity(value, maximum)
    return {"path": str(path), "identity": value, "observed_ns": str(time.monotonic_ns())}


def retain_closed_file(source: Path, destination: Path, maximum: int, until: float) -> dict[str, Any]:
    """Separate retained copy after terminal owner; never chmod a proved copy."""
    before, _ = read_bound(source, maximum, until)
    from compact_copy_evidence import visible_identity
    visible = visible_identity(source, maximum)
    if visible != {name: value for name, value in before.items() if name != "sha256"}:
        raise ValueError("ClosedCompactionCopyDrift")
    with os.fdopen(os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)), "rb") as reader:
        opened = os.fstat(reader.fileno())
        actual = {"size": opened.st_size, "device": str(opened.st_dev), "inode": str(opened.st_ino),
                  "mode": opened.st_mode, "mtime_ns": str(opened.st_mtime_ns), "ctime_ns": str(opened.st_ctime_ns)}
        if actual != visible or opened.st_nlink != 1 or (hasattr(os, "getuid") and opened.st_uid != os.getuid()):
            raise ValueError("ClosedCompactionOpenedIdentityMismatch")
        return _retain_open_file(reader, source, destination, maximum, until, before)


def _retain_open_file(reader: Any, source: Path, destination: Path, maximum: int, until: float,
                      before: dict[str, Any]) -> dict[str, Any]:
    with os.fdopen(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600), "wb") as writer:
        total = 0
        while body := reader.read(65536):
            if time.monotonic() >= until:
                raise ValueError("ClosedCompactionCopyDeadline")
            total += len(body)
            if total > maximum:
                raise ValueError("ClosedCompactionCopyBound")
            writer.write(body)
        writer.flush()
        os.fsync(writer.fileno())
    after, _ = read_bound(source, maximum, until)
    copied, _ = read_bound(destination, maximum, until)
    if before != after or (before["sha256"], before["size"]) != (copied["sha256"], copied["size"]):
        raise ValueError("ClosedCompactionCopyDrift")
    return {"original": {"path": str(source), "identity": before}, "retained": {"path": str(destination), "identity": copied}}


def compact_closed(specification: dict[str, Any], source: Path, destination: Path, retained: Path,
                   expected: dict[str, Any], domain: str, mode: str, maximum_database_bytes: int,
                   resources: Any, verify_separately: Callable[[dict[str, Any], Path], dict[str, Any]],
                   *, spawn: Callable[..., Any] = subprocess.Popen,
                   graph: dict[str, Any] | None = None,
                   retention: dict[str, Any] | None = None,
                   deadline: float | None = None,
                   registered_checkpoint_bytes: int | None = None,
                   admission: Callable[[str, Any, dict[str, Any], float], dict[str, Any]] | None = None) -> dict[str, Any]:
    """No activation: actual native frame, original source and new output retained."""
    from compact_copy_evidence import no_sidecars
    if registered_checkpoint_bytes is not None:
        from durable_acceptance_checkpoint_contract import storage_contract, require_compactor_storage_contract
        require_compactor_storage_contract(specification, storage_contract(maximum_database_bytes, registered_checkpoint_bytes))
    specification = admit_compactor(specification, maximum_database_bytes)
    if mode not in ("sqlite-checkpoint.v1", "sqlite-rows.v1") or type(domain) is not str:
        raise ValueError("MatchedCompactorStoreProfileRequired")
    source = canonical(source, directory=True)
    if destination.exists() or destination.is_symlink() or retained.exists() or retained.is_symlink():
        raise ValueError("FreshCompactionDestinationsRequired")
    if destination.parent.resolve(strict=True) != destination.parent or retained.parent.resolve(strict=True) != retained.parent:
        raise ValueError("CanonicalCompactionDestinationsRequired")
    if destination == source or destination.is_relative_to(source) or retained.is_relative_to(source):
        raise ValueError("CompactionDestinationInsideOriginalSource")
    until = time.monotonic() + specification["timeout_seconds"] if deadline is None else deadline
    if not time.monotonic() < until <= time.monotonic() + specification["timeout_seconds"]:
        raise ValueError("BoundedCompactionDeadlineRequired")
    database = source / "broker.sqlite3"
    no_sidecars(database)
    original = bound_closed_source(database, maximum_database_bytes, until)
    retained.mkdir(mode=0o700)
    witness: dict[str, Any] = {"schema": "cigar.acceptance-compaction-action.v1", "profile": PROFILE,
                               "started_ns": str(time.monotonic_ns()), "status": "pending", "activated": False,
                               "source_pre_operation": original, "native_attempts": [],
                               "primary_application_bytes_excluded": True, "physical_write_bytes": None}
    primary = None
    try:
        preflight = invoke_native(specification["worker"], specification["preflight_flag"], b"",
                                  retained / "preflight", resources, until=until, spawn=spawn, admission=admission)
        witness["native_attempts"].append(preflight)
        capabilities = decode((retained / "preflight/stdout").read_bytes(), maximum=65536)
        strict_record(capabilities, {"schema", "capability", "supported"}, "ClosedCompactorCapabilitiesRequired")
        if capabilities["schema"] != "cigar.storage-compact-capabilities.v1" or capabilities["capability"] != "storage.compact-copy.v1" or capabilities["supported"] is not True:
            raise ValueError("ActualCompactCapabilityRequiredBeforeEffects")
        witness["preflight_finished_ns"] = str(time.monotonic_ns())
        storage = {"max_database_bytes": maximum_database_bytes,
                   "max_checkpoint_bytes": specification["max_checkpoint_bytes"], "max_journal_records": 3}
        request = {"schema": "cigar.storage-compact-request.v1", "required_capability": "storage.compact-copy.v1",
                   "domain": domain, "mode": mode,
                   "source": {"directory": str(source), "create_directory": False, **storage},
                   "destination": {"directory": str(destination), "create_directory": True, **storage},
                   "timeout_seconds": specification["timeout_seconds"], "max_cells": specification["max_cells"],
                   "max_proof_bytes": specification["max_proof_bytes"]}
        if graph is not None:
            request["graph"] = decode(encoded(graph))
        if retention is not None:
            request["retention"] = decode(encoded(retention))
        operation = invoke_native(specification["worker"], specification["copy_flag"], encoded(request),
                                  retained / "copy", resources, until=until, spawn=spawn, admission=admission)
        witness["native_attempts"].append(operation)
        witness["copy_finished_ns"] = str(time.monotonic_ns())
        no_sidecars(database)
        final_source = bound_closed_source(database, maximum_database_bytes, until)
        if original["identity"] != final_source["identity"]:
            raise ValueError("OriginalSourceChangedDuringCompaction")
        witness["source_post_operation"] = final_source
        proof_directory = retained / "comparison"
        proof_directory.mkdir(mode=0o700)
        (proof_directory / "source").mkdir(mode=0o700)
        (proof_directory / "output").mkdir(mode=0o700)
        copies = {"source": retain_closed_file(database, proof_directory / "source/broker.sqlite3", maximum_database_bytes, until),
                  "output": retain_closed_file(destination / "broker.sqlite3", proof_directory / "output/broker.sqlite3", maximum_database_bytes, until),
                  "manifest": retain_closed_file(destination / "manifest.json", proof_directory / "output/manifest.json", 65536, until),
                  "native_report": retain_closed_file(retained / "copy/stdout", proof_directory / "compact-native.json", 65536, until)}
        private_bytes(proof_directory / "expected.json", encoded(expected), 4 * 1024**2)
        expected_identity, _ = read_bound(proof_directory / "expected.json", 4 * 1024**2, until)
        inputs = {name: value["retained"] for name, value in copies.items()}
        inputs["expected"] = {"path": str(proof_directory / "expected.json"), "identity": expected_identity}
        verification_request = {"schema": "cigar.compact-copy-native-evidence-request.v2", "input_profile": "owned-closed-native-copies.v2",
                                "mode": mode, "domain": domain, "inputs": inputs,
                                "limits": {"max_database_bytes": maximum_database_bytes, "max_cells": specification["max_cells"],
                                           "max_proof_bytes": specification["max_proof_bytes"], "timeout_seconds": specification["timeout_seconds"]}}
        private_bytes(proof_directory / "compact-request.json", encoded(verification_request), 65536)
        witness["retained_files"] = copies
        witness["hash_copy_finished_ns"] = str(time.monotonic_ns())
        witness["comparison"] = verify_separately(verification_request, proof_directory)
        if witness["comparison"].get("schema") != "cigar.compact-copy-native-evidence.v2" or witness["comparison"].get("status") != "verified-closed-copy-evidence":
            raise ValueError("IndependentNativeCompactionComparisonRequired")
        witness["verification_finished_ns"] = str(time.monotonic_ns())
        no_sidecars(database)
        no_sidecars(destination / "broker.sqlite3")
        final_originals = {}
        for role in ("source", "output", "manifest"):
            descriptor = copies[role]["original"]
            maximum = 65536 if role == "manifest" else maximum_database_bytes
            identity, _ = read_bound(Path(descriptor["path"]), maximum, until)
            if identity != descriptor["identity"]:
                raise ValueError("OriginalCompactionInputChangedBeforeActivation")
            final_originals[role] = {"path": descriptor["path"], "identity": identity,
                                     "observed_ns": str(time.monotonic_ns())}
        if final_originals["source"]["identity"] != original["identity"]:
            raise ValueError("OriginalSourceChangedBeforeActivation")
        no_sidecars(database)
        no_sidecars(destination / "broker.sqlite3")
        witness["originals_before_activation"] = final_originals
        witness.update(status="verified-closed-before-activation",
                       finished_ns=str(time.monotonic_ns()), destination_directory=str(destination))
        return witness
    except BaseException as error:
        primary = error
        if getattr(error, "compactor_witness", None) is not None:
            witness["failed_native_attempt"] = getattr(error, "compactor_witness")
        witness.update(status="error", primary_error_class=type(error).__name__, finished_ns=str(time.monotonic_ns()))
        setattr(error, "compaction_witness", witness)
        raise
    finally:
        try:
            private_bytes(retained / "action.json", encoded(witness), 1024 * 1024)
        except BaseException as error:
            witness["action_receipt_error_class"] = type(error).__name__
            if primary is None:
                raise
