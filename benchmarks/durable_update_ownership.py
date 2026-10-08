"""Bounded synthetic actor ownership; no native PID inference or mutation retry."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any, BinaryIO, Callable, cast

CONTROL_LIMIT = 65536
PID_LIMIT = (1 << 31) - 1


def control_encoded(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, "DuplicateGuardianControlField")
        result[key] = value
    return result


def read_control(path: Path) -> dict[str, Any]:
    require(not path.is_symlink() and path.is_file(), "GuardianControlRegularFile")
    with path.open("rb") as stream:
        body = stream.read(CONTROL_LIMIT + 1)
    require(len(body) <= CONTROL_LIMIT, "GuardianControlBound")
    value = json.loads(body, object_pairs_hook=unique_object)
    require(type(value) is dict, "GuardianControlObject")
    return cast(dict[str, Any], value)


def publish_control(path: Path, value: dict[str, Any]) -> None:
    """Publish only a complete bounded file, refusing an existing destination."""
    body = control_encoded(value)
    require(len(body) <= CONTROL_LIMIT, "GuardianControlBound")
    temporary = path.with_name(path.name + ".pending")
    with temporary.open("xb") as stream:
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())
    os.link(temporary, path)  # Atomic and never overwrites an earlier receipt.
    temporary.unlink()


def validate_birth(
    value: dict[str, Any], supervisor_pid: int, command_sha256: str
) -> dict[str, Any]:
    require(
        set(value)
        == {
            "schema",
            "supervisor_pid",
            "actor_pid",
            "launch_group",
            "command_sha256",
            "actor_private_session",
        },
        "GuardianBirthFields",
    )
    require(value["schema"] == "cigar.durable-guardian-birth.v1", "GuardianBirthSchema")
    require(
        all(
            type(value[key]) is int and 0 < value[key] <= PID_LIMIT
            for key in ("supervisor_pid", "actor_pid", "launch_group")
        ),
        "GuardianBirthPid",
    )
    require(
        value["supervisor_pid"] == supervisor_pid
        and value["launch_group"] == supervisor_pid
        and value["actor_pid"] != supervisor_pid,
        "GuardianBirthIdentity",
    )
    require(
        type(value["command_sha256"]) is str
        and value["command_sha256"] == command_sha256,
        "GuardianCommandIdentity",
    )
    require(value["actor_private_session"] is False, "ActorMustInheritPrivateGroup")
    return value


def validate_status(value: dict[str, Any], birth: dict[str, Any]) -> dict[str, Any]:
    require(
        set(value)
        == {
            "schema",
            "supervisor_pid",
            "actor_pid",
            "returncode",
            "birth_sha256",
            "actor_reaped",
        },
        "GuardianStatusFields",
    )
    require(
        value["schema"] == "cigar.durable-guardian-terminal.v1", "GuardianStatusSchema"
    )
    require(
        type(value["supervisor_pid"]) is int
        and value["supervisor_pid"] == birth["supervisor_pid"]
        and type(value["actor_pid"]) is int
        and value["actor_pid"] == birth["actor_pid"],
        "GuardianStatusIdentity",
    )
    require(
        type(value["returncode"]) is int and -signal.NSIG < value["returncode"] <= 255,
        "GuardianActorReturncode",
    )
    require(
        type(value["birth_sha256"]) is str
        and value["birth_sha256"] == hashlib.sha256(control_encoded(birth)).hexdigest(),
        "GuardianBirthDigest",
    )
    require(value["actor_reaped"] is True, "GuardianActorMustBeReaped")
    return value


def guardian(command_path: Path) -> None:
    """Explicit private test driver, with a living leader until group cleanup."""
    own_pid = os.getpid()
    require(os.getpgrp() == own_pid, "GuardianPrivateGroupRequired")
    started = time.monotonic()
    # Default safety bound also covers malformed controls and spawn failures.
    lifetime = 10.0

    def terminate_self_group(*_arguments: Any) -> None:
        require(
            os.getpgrp() == own_pid and os.getpid() == own_pid,
            "GuardianSelfGroupOwnershipLost",
        )
        os.killpg(own_pid, signal.SIGKILL)

    signal.signal(signal.SIGALRM, terminate_self_group)
    signal.setitimer(signal.ITIMER_REAL, lifetime)
    try:
        config = read_control(command_path)
        require(
            set(config) == {"schema", "command", "command_sha256", "timeout_seconds"},
            "GuardianCommandFields",
        )
        require(
            config["schema"] == "cigar.durable-guardian-command.v1",
            "GuardianCommandSchema",
        )
        command = config["command"]
        require(
            type(command) is list
            and 0 < len(command) <= 64
            and all(type(item) is str and "\0" not in item for item in command),
            "GuardianCommandArguments",
        )
        require(
            type(config["timeout_seconds"]) in (int, float)
            and 0 < config["timeout_seconds"] <= 600,
            "GuardianDeadlineBound",
        )
        require(
            config["command_sha256"]
            == hashlib.sha256(control_encoded({"command": command})).hexdigest(),
            "GuardianCommandIdentity",
        )
        timeout = float(config["timeout_seconds"])
        lifetime = timeout + 10
        signal.setitimer(
            signal.ITIMER_REAL, max(0.001, started + lifetime - time.monotonic())
        )
        actor = subprocess.Popen(
            command,
            stdin=0,
            stdout=1,
            stderr=2,
            close_fds=True,
            start_new_session=False,
        )
        birth = {
            "schema": "cigar.durable-guardian-birth.v1",
            "supervisor_pid": own_pid,
            "actor_pid": actor.pid,
            "launch_group": own_pid,
            "command_sha256": config["command_sha256"],
            "actor_private_session": False,
        }
        publish_control(command_path.parent / "guardian-birth.json", birth)
        # Only the actor (and its inherited descendants) retain the data pipes.
        for descriptor in (0, 1, 2):
            os.close(descriptor)
        actor_returncode = actor.wait(
            timeout=max(0.001, started + timeout + 5 - time.monotonic())
        )
        publish_control(
            command_path.parent / "guardian-terminal.json",
            {
                "schema": "cigar.durable-guardian-terminal.v1",
                "supervisor_pid": own_pid,
                "actor_pid": actor.pid,
                "returncode": actor_returncode,
                "actor_reaped": True,
                "birth_sha256": hashlib.sha256(control_encoded(birth)).hexdigest(),
            },
        )
        while time.monotonic() < started + lifetime:
            time.sleep(min(0.05, max(0, started + lifetime - time.monotonic())))
    finally:
        # Never just exit while descendants may remain. This leader is still
        # alive and owns its launch group, including itself. No PID guessing.
        terminate_self_group()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def stop_owned(process: subprocess.Popen[bytes], record: dict[str, Any]) -> None:
    """Main-thread only; the original unreaped setsid launch reserves PGID=pid."""
    require(process.returncode is None, "ReapedOwnerSignalForbidden")
    require(record["private_session_launch"] is True, "PrivateLaunchRequired")
    # Popen.returncode alone is insufficient if another reaper consumed status.
    # None from waitid still confirms a running child; ECHILD forbids signaling.
    try:
        reservation = terminal_unreaped(process)
    except ChildProcessError:
        record["ownership_reservation_lost"] = True
        raise
    record["reservation_checked_before_signal"] = True
    record["reservation_terminal_status"] = reservation
    try:
        group = os.getpgid(process.pid)
        require(group == process.pid, "PrivateGroupMismatch")
        record["group_witness"] = "observed-private-group"
    except ProcessLookupError:
        # Darwin cannot inspect an exited, unreaped owner. Its original Popen
        # still reserves the successful setsid launch's PID/private group.
        group = process.pid
        record["group_witness"] = "private-launch-exited-unreaped-owner"
    record["cleanup_pgid"] = group
    record["owner_returncode_at_signal"] = process.returncode
    try:
        os.killpg(group, signal.SIGKILL)
        record["group_signal_sent"] = True
    except ProcessLookupError:
        record["group_already_gone"] = True


def terminal_unreaped(process: subprocess.Popen[bytes]) -> dict[str, int] | None:
    """Observe only the original owned leader; never wait/poll/reap it here.

    Python 3.14 supports waitid(WNOWAIT) on the declared Darwin/Linux profile.
    Missing primitives are refused before launch; no guessed process scan.
    """
    require(process.returncode is None, "OwnerAlreadyReaped")
    status = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    if status is None:
        return None
    require(
        type(status.si_pid) is int and status.si_pid == process.pid,
        "OwnedTerminalPidMismatch",
    )
    require(
        type(status.si_code) is int
        and status.si_code in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED),
        "OwnedTerminalCode",
    )
    require(
        type(status.si_status) is int and 0 <= status.si_status <= 255,
        "OwnedTerminalStatus",
    )
    require(
        status.si_code == os.CLD_EXITED or 0 < status.si_status < signal.NSIG,
        "OwnedTerminalSignal",
    )
    return {
        "pid": status.si_pid,
        "code": status.si_code,
        "status": status.si_status,
        "expected_returncode": status.si_status
        if status.si_code == os.CLD_EXITED
        else -status.si_status,
    }


def run_actor(
    command: list[str],
    payload: bytes,
    directory: Path,
    *,
    timeout: float = 300,
    stdout_limit: int = 64 * 1024 * 1024,
    stderr_limit: int = 1024 * 1024,
    before_work: Callable[[dict[str, Any], float], dict[str, Any]] | None = None,
    on_reserved: Callable[[subprocess.Popen[bytes], dict[str, Any], dict[str, Any], float, float], None] | None = None,
    cancellation_event: threading.Event | None = None,
) -> dict[str, Any]:
    require(cancellation_event is None or threading.current_thread() is threading.main_thread(),
            "MainThreadOwnedCancellationRequired")
    require(cancellation_event is None or (isinstance(cancellation_event, threading.Event) and before_work is not None),
            "RootSignedCancellationEventRequired")
    require(cancellation_event is None or not cancellation_event.is_set(),
            "OriginalActorCancellationBeforeLaunch")
    require(on_reserved is None or before_work is not None, "OriginalSignedBeforeWorkRequiredForReservation")
    require(os.name == "posix", "PrivateSessionQualificationRequiresPosix")
    require(
        signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
        "ExclusiveChildReaperRequired",
    )
    require(
        all(
            hasattr(os, name)
            for name in (
                "waitid",
                "P_PID",
                "WEXITED",
                "WNOHANG",
                "WNOWAIT",
                "CLD_EXITED",
                "CLD_KILLED",
                "CLD_DUMPED",
            )
        ),
        "NonreapingObservationRequired",
    )
    require(type(timeout) in (int, float) and 0 < timeout <= 600, "ActorDeadlineBound")
    require(
        type(payload) is bytes and len(payload) <= 4 * 1024 * 1024, "ActorInputBound"
    )
    require(
        all(
            type(limit) is int and 0 < limit <= 64 * 1024 * 1024
            for limit in (stdout_limit, stderr_limit)
        ),
        "ActorOutputBound",
    )
    require(
        directory.is_absolute() and directory.resolve(strict=True) == directory,
        "CanonicalActorDirectory",
    )
    require(
        type(command) is list
        and 0 < len(command) <= 64
        and all(type(item) is str and "\0" not in item for item in command),
        "GuardianCommandArguments",
    )
    command_digest = hashlib.sha256(control_encoded({"command": command})).hexdigest()
    config = {
        "schema": "cigar.durable-guardian-command.v1",
        "command": command,
        "command_sha256": command_digest,
        "timeout_seconds": timeout,
    }
    config_body = control_encoded(config)
    require(len(config_body) <= CONTROL_LIMIT, "GuardianControlBound")
    receipt_path = directory / "actor-ownership.json"
    command_path = directory / "guardian-command.json"
    birth_path = directory / "guardian-birth.json"
    status_path = directory / "guardian-terminal.json"
    require(
        all(
            not path.exists() and not path.is_symlink()
            for path in (
                receipt_path,
                directory / "raw.json",
                directory / "stderr.log",
                command_path,
                birth_path,
                status_path,
                birth_path.with_name(birth_path.name + ".pending"),
                status_path.with_name(status_path.name + ".pending"),
            )
        ),
        "ExistingActorOutputsForbidden",
    )
    receipt_handle = receipt_path.open("x")
    record: dict[str, Any] = {
        "schema": "cigar.durable-actor-ownership.v1",
        "command": command,
        "timeout_seconds": timeout,
        "pid": None,
        "returncode": None,
        "supervisor_pid": None,
        "supervisor_returncode": None,
        "actor_pid": None,
        "actor_returncode": None,
        "private_session_launch": False,
        "cleanup_pgid": None,
        "stdout_limit": stdout_limit,
        "stderr_limit": stderr_limit,
        "group_signal_sent": False,
        "cleanup_errors": [],
        "primary_error": None,
        "mutation_retry": False,
        "mutation_outcome_inferred": False,
        "complete": False,
        "cleanup_complete": False,
        "reader_complete": False,
        "writer_complete": False,
        "release_qualified": False,
    }
    started = time.monotonic()
    deadline = started + timeout
    gate_end = min(deadline, started + 5)
    process: subprocess.Popen[bytes] | None = None
    workers: list[threading.Thread] = []
    started_workers: list[threading.Thread] = []
    io_start_attempted = False
    io_errors: list[str] = []
    overflow = threading.Event()
    writer_done = threading.Event()
    paths = {"stdout": directory / "raw.json", "stderr": directory / "stderr.log"}
    birth: dict[str, Any] | None = None
    actor_status: dict[str, Any] | None = None
    helper = Path(__file__).resolve(strict=True)
    supervisor_command = [
        sys.executable,
        "-I",
        "-B",
        str(helper),
        "--guardian",
        str(command_path),
    ]
    try:
        # Reserve output before spawn; always retain partial bytes on failures.
        handles: dict[str, BinaryIO] = {}
        try:
            for name, path in paths.items():
                handles[name] = path.open("xb")
            with command_path.open("xb") as config_stream:
                config_stream.write(config_body)
            if before_work is not None:
                require(time.monotonic() < gate_end, "OriginalRoleWorkGateDeadline")
            process = subprocess.Popen(
                supervisor_command,
                cwd=directory,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            record.update(
                supervisor_pid=process.pid,
                supervisor_command=supervisor_command,
                helper_sha256=hashlib.sha256(helper.read_bytes()).hexdigest(),
                guardian_interpreter={
                    "path": sys.executable,
                    "resolved_path": str(Path(sys.executable).resolve(strict=True)),
                    "bytes": Path(sys.executable).stat().st_size,
                    "sha256": hashlib.sha256(
                        Path(sys.executable).read_bytes()
                    ).hexdigest(),
                },
                private_session_launch=True,
                launch_group=process.pid,
                input_bytes=len(payload),
            )

            def consume(name: str, pipe: Any, limit: int) -> None:
                total = 0
                try:
                    with handles[name] as output:
                        while block := pipe.read1(8192):
                            available = limit - total
                            if available > 0:
                                piece = block[:available]
                                output.write(piece)
                                total += len(piece)
                            if len(block) > available:
                                overflow.set()
                                break
                except Exception as error:
                    io_errors.append("Reader" + type(error).__name__)

            def send() -> None:
                assert process is not None and process.stdin is not None
                try:
                    position = 0
                    if before_work is not None:
                        require(time.monotonic() < gate_end, "OriginalRoleWorkGateDeadline")
                        record["work_released_ns"] = str(time.monotonic_ns())
                    while position < len(payload):
                        require(cancellation_event is None or not cancellation_event.is_set(),
                                "OriginalActorCancellationBeforeInput")
                        position += os.write(
                            process.stdin.fileno(), payload[position : position + 65536]
                        )
                except Exception as error:
                    io_errors.append("Writer" + type(error).__name__)
                finally:
                    try:
                        process.stdin.close()
                    except OSError as error:
                        io_errors.append("WriterClose" + type(error).__name__)
                    writer_done.set()

            assert process.stdout is not None and process.stderr is not None
            workers = [
                threading.Thread(
                    target=consume,
                    args=("stdout", process.stdout, stdout_limit),
                    daemon=True,
                ),
                threading.Thread(
                    target=consume,
                    args=("stderr", process.stderr, stderr_limit),
                    daemon=True,
                ),
                threading.Thread(target=send, daemon=True),
            ]
            if before_work is not None:
                while not birth_path.exists():
                    require(time.monotonic() < gate_end, "OriginalRoleWorkGateDeadline")
                    time.sleep(0.005)
                birth = validate_birth(read_control(birth_path), process.pid, command_digest)
                record.update(actor_birth=birth, actor_pid=birth["actor_pid"], pid=birth["actor_pid"])
                proof = before_work(birth, gate_end)
                require(time.monotonic() < gate_end, "OriginalRoleWorkGateDeadline")
                require(type(proof) is dict and set(proof) == {"path", "bytes", "sha256"}, "RetainedOriginalRoleProofRequired")
                record["work_admission"] = proof
                if on_reserved is not None:
                    on_reserved(process, birth, proof, gate_end, deadline)
                    require(time.monotonic() < gate_end, "OriginalRoleWorkGateDeadline")
            require(cancellation_event is None or not cancellation_event.is_set(),
                    "OriginalActorCancellationBeforeInput")
            for worker in workers:
                io_start_attempted = True
                worker.start()
                started_workers.append(worker)
            while True:
                if cancellation_event is not None and cancellation_event.is_set():
                    record["primary_error"] = "OriginalActorCancellationRequested"
                    record["cancellation_observed_ns"] = str(time.monotonic_ns())
                    record["cancellation_signal_owner"] = "original-root-main-thread"
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    record["primary_error"] = "ActorDeadlineExceeded"
                    break
                if overflow.is_set():
                    record["primary_error"] = "ActorOutputExceeded"
                    break
                if io_errors:
                    record["primary_error"] = io_errors[0]
                    break
                if birth is None and birth_path.exists():
                    birth = validate_birth(
                        read_control(birth_path), process.pid, command_digest
                    )
                    record.update(
                        actor_birth=birth,
                        actor_pid=birth["actor_pid"],
                        pid=birth["actor_pid"],
                    )
                if actor_status is None and status_path.exists():
                    if birth is None:
                        raise ValueError("GuardianStatusWithoutBirth")
                    actor_status = validate_status(read_control(status_path), birth)
                    record.update(
                        actor_terminal=actor_status,
                        actor_returncode=actor_status["returncode"],
                        returncode=actor_status["returncode"],
                    )
                if writer_done.is_set() and not any(
                    worker.is_alive() for worker in workers[:2]
                ):
                    try:
                        terminal = terminal_unreaped(process)
                    except ChildProcessError:
                        record["ownership_reservation_lost"] = True
                        record["primary_error"] = "OwnedChildNotWaitable"
                        break
                    if terminal is not None:
                        record["terminal_observation"] = terminal
                        record["primary_error"] = "GuardianExitedBeforeCleanup"
                        break
                    if actor_status is not None:
                        record["actor_terminal_before_cleanup"] = True
                        record["supervisor_alive_before_cleanup"] = True
                        break
                time.sleep(min(0.01, remaining))
        except BaseException as error:
            if record["primary_error"] is None:
                record["primary_error"] = type(error).__name__ + ":" + str(error)
            raise
        finally:
            # All signaling precedes the first successful wait. Even a normally
            # exited leader may have descendants that closed both output pipes.
            if process is not None:
                try:
                    require(
                        not record.get("ownership_reservation_lost"),
                        "OwnedChildNotWaitable",
                    )
                    stop_owned(process, record)
                except Exception as error:
                    record["cleanup_errors"].append(
                        type(error).__name__ + ":" + str(error)
                    )
                cleanup_deadline = time.monotonic() + 5
                for worker in started_workers:
                    try:
                        worker.join(timeout=max(0, cleanup_deadline - time.monotonic()))
                    except Exception as error:
                        record["cleanup_errors"].append("Join" + type(error).__name__)
                record["started_threads"] = len(started_workers)
                record["reader_complete"] = len(started_workers) == 3 and not any(
                    worker.is_alive() for worker in workers[:2]
                )
                record["writer_complete"] = writer_done.is_set()
                try:
                    process.wait(timeout=max(0.01, cleanup_deadline - time.monotonic()))
                except (OSError, subprocess.TimeoutExpired) as error:
                    record["cleanup_errors"].append(type(error).__name__)
                record["supervisor_returncode"] = process.returncode
                if (
                    actor_status is not None
                    and actor_status["returncode"] != 0
                    and record["primary_error"] is None
                ):
                    record["primary_error"] = "ActorExitNonzero"
                if (
                    record.get("terminal_observation") is not None
                    and process.returncode
                    != record["terminal_observation"]["expected_returncode"]
                ):
                    record["cleanup_errors"].append("TerminalWaitStatusMismatch")
                if (
                    record.get("group_signal_sent") is True
                    and process.returncode != -signal.SIGKILL
                ):
                    record["cleanup_errors"].append("SupervisorTerminationMismatch")
                # No group signal from this point onwards: owner may be reaped.
                if len(started_workers) < 3 or writer_done.is_set():
                    try:
                        if process.stdin is not None:
                            process.stdin.close()
                    except OSError as error:
                        record["cleanup_errors"].append(
                            "InputClose" + type(error).__name__
                        )
                for index, stream in enumerate((process.stdout, process.stderr)):
                    if len(workers) <= index or not workers[index].is_alive():
                        try:
                            if stream is not None:
                                stream.close()
                        except OSError as error:
                            record["cleanup_errors"].append(
                                "StreamClose" + type(error).__name__
                            )
            for handle in handles.values():
                if not handle.closed and not any(
                    worker.is_alive() for worker in workers
                ):
                    try:
                        handle.close()
                    except OSError as error:
                        record["cleanup_errors"].append(
                            "OutputClose" + type(error).__name__
                        )
    except Exception as error:
        if record["primary_error"] is None:
            record["primary_error"] = type(error).__name__ + ":" + str(error)
    finally:
        record["elapsed_seconds"] = time.monotonic() - started
        record["io_errors"] = list(io_errors)
        record["output_overflow"] = overflow.is_set()
        record["outputs_stable_at_finalize"] = not any(
            worker.is_alive() for worker in started_workers
        )
        record["outputs"] = {
            name: {
                "bytes": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
            for name, path in paths.items()
            if path.is_file()
        }
        record["controls"] = {}
        for path in (
            command_path,
            birth_path,
            status_path,
            birth_path.with_name(birth_path.name + ".pending"),
            status_path.with_name(status_path.name + ".pending"),
        ):
            if path.is_symlink():
                record["controls"][path.name] = {"symlink": True, "qualified": False}
            elif path.is_file():
                with path.open("rb") as stream:
                    body = stream.read(CONTROL_LIMIT + 1)
                record["controls"][path.name] = {
                    "path": str(path),
                    "bytes": path.stat().st_size,
                    "prefix_bytes": len(body),
                    "prefix_sha256": hashlib.sha256(body).hexdigest(),
                    "complete_body": len(body) <= CONTROL_LIMIT,
                    "sha256": hashlib.sha256(body).hexdigest()
                    if len(body) <= CONTROL_LIMIT
                    else None,
                }
                if len(body) > CONTROL_LIMIT:
                    record["cleanup_errors"].append("GuardianControlBound")
        record["cleanup_complete"] = bool(
            not record["cleanup_errors"]
            and (
                record.get("group_signal_sent") is True
                or record.get("group_already_gone") is True
            )
            and record["reader_complete"]
            and record["writer_complete"]
            and record["outputs_stable_at_finalize"]
            and type(record["supervisor_returncode"]) is int
        )
        record["complete"] = bool(
            record["cleanup_complete"]
            and record["primary_error"] is None
            and not io_errors
            and record["returncode"] == 0
            and record.get("actor_terminal_before_cleanup") is True
            and record.get("supervisor_alive_before_cleanup") is True
        )
        if (before_work is not None and process is not None and record["primary_error"] is not None
                and not io_start_attempted and not started_workers and not any(worker.ident is not None or worker.is_alive() for worker in workers)
                and "work_released_ns" not in record):
            pipes_closed = {name: stream is not None and stream.closed for name, stream in
                (("stdin", process.stdin), ("stdout", process.stdout), ("stderr", process.stderr))}
            output_files_closed = {name: handle.closed for name, handle in handles.items()}
            disposal_complete = bool(not record["cleanup_errors"] and all(pipes_closed.values())
                and set(output_files_closed) == {"stdout", "stderr"} and all(output_files_closed.values())
                and record["private_session_launch"] is True
                and record.get("reservation_checked_before_signal") is True
                and record["cleanup_pgid"] == process.pid
                and (record.get("group_signal_sent") is True or record.get("group_already_gone") is True)
                and record["supervisor_returncode"] == -signal.SIGKILL)
            record["pre_work_disposal"] = {"schema": "cigar.original-pre-work-disposal.v1",
                "profile": "reserved-private-group-zero-io.v1", "complete": disposal_complete,
                "supervisor_pid": process.pid, "supervisor_returncode": process.returncode,
                "started_threads": 0, "input_delivered": False, "pipes_closed": pipes_closed,
                "output_files_closed": output_files_closed,
                "reservation_checked_before_signal": record.get("reservation_checked_before_signal") is True,
                "cleanup_pgid": record["cleanup_pgid"], "group_signal_sent": record["group_signal_sent"],
                "group_already_gone": record.get("group_already_gone") is True,
                "cleanup_errors": list(record["cleanup_errors"]), "output_capture_started": False,
                "unread_pipe_output_qualified": False, "case_execution_complete": False,
                "acceptance_authenticated": False, "release_qualified": False}
        with receipt_handle:
            receipt_handle.write(json.dumps(record, indent=2) + "\n")
    return record


if __name__ == "__main__":
    require(
        len(sys.argv) == 3 and sys.argv[1] == "--guardian",
        "ExplicitGuardianInvocationRequired",
    )
    guardian(Path(sys.argv[2]))
