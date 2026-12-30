"""Private, bounded process observations for registered acceptance cohorts.

Only original spawn handles may introduce identities. This is not a process scan
or a supervisor. The unchanged ownership guardian remains the cleanup authority.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
from pathlib import Path
import sys
import time
import subprocess
import threading
from typing import Any, Callable

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from process_observer import ProcessObserver
from durable_acceptance import MAX_RUNTIME_FILE, binding, decode, strict_record
from durable_acceptance_fixture import encoded
from durable_update_ownership import control_encoded, publish_control
from durable_acceptance_trust import executable_binding

ROLES = {"actor", "resource-monitor", "native-initial", "native-maintenance", "native-final", "compactor-preflight", "compactor-copy"}
PRIVATE_CONTROL_PROFILE = "cigar.development-private-resource-controls.v1"


def role_allowed(role: Any) -> bool:
    return type(role) is str and (role in ROLES or (role.startswith("protocol-") and role[9:].isdigit() and 0 <= int(role[9:]) <= 512))


def integer(value: Any, minimum: int, maximum: int) -> bool:
    return type(value) is int and minimum <= value <= maximum


class ExecutableObserver:
    def __init__(self, observer: Any | None = None) -> None:
        self.observer = ProcessObserver() if observer is None else observer
        self.lib: Any | None = None
        if sys.platform == "darwin":
            self.lib = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
            self.lib.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
            self.lib.proc_pidpath.restype = ctypes.c_int

    def executable(self, pid: int) -> Path:
        if sys.platform == "linux":
            return Path(os.readlink(f"/proc/{pid}/exe")).resolve(strict=True)
        if sys.platform != "darwin" or self.lib is None:
            raise ValueError("ExecutableObserverPlatformUnsupported")
        buffer = ctypes.create_string_buffer(4096)
        size = self.lib.proc_pidpath(pid, buffer, len(buffer))
        if not 0 < size < len(buffer):
            raise ValueError("NativeExecutableUnavailable")
        return Path(os.fsdecode(buffer.value)).resolve(strict=True)

    def identify(self, pid: int, executable: dict[str, Any]) -> dict[str, Any]:
        executable_binding(executable)
        if not integer(pid, 1, 2**31 - 1):
            raise ValueError("OwnedSpawnPidRequired")
        started = time.monotonic_ns()
        attempts = 0
        while True:
            attempts += 1
            before = self.observer.birth(pid)
            actual = self.executable(pid)
            if binding(actual, maximum=MAX_RUNTIME_FILE) == executable:
                break
            if time.monotonic_ns() - started >= 200_000_000:
                raise ValueError("ObservedExecutableMismatch")
            time.sleep(0.005)
        sample = self.observer.sample(pid)
        if before != sample["birth_id"] or before != self.observer.birth(pid):
            raise ValueError("ProcessChangedDuringExecutableObservation")
        return {**sample, "executable": executable,
                "observation_started_ns": str(started),
                "observation_finished_ns": str(time.monotonic_ns()),
                "after_exec_attempts": attempts, "after_exec_wait_bound_ns": 200_000_000}


STUDY_CLOSING_PROFILE = "cigar.study-protocol-owned-closing.v1"


def validate_protocol_ending(record: dict[str, Any], role: str, item: dict[str, Any], now_ns: int) -> dict[str, Any]:
    """Closed ending notification, distinct from an original owned terminal."""
    expected: dict[str, Any] = {"pid": item["pid"], "role": role}
    if record.get("completion_profile") == STUDY_CLOSING_PROFILE:
        expected.update(birth_id=item["birth_id"], completion_profile=STUDY_CLOSING_PROFILE,
                        cleanup_deadline_ns=record.get("cleanup_deadline_ns"))
        end = record.get("cleanup_deadline_ns")
        if type(end) is not str or not end.isascii() or not end.isdecimal() or not now_ns < int(end) <= now_ns + 5_000_000_000:
            raise ValueError("StudyProtocolClosingOriginalDeadline")
    elif "completion_profile" in record:
        expected.update(birth_id=item["birth_id"], completion_profile="compact-copy-maintenance-resume.v4")
    if record != expected or type(record["pid"]) is not int:
        raise ValueError("ProtocolClosingIdentityMismatch")
    return expected


class ResourceJournal:
    """Sample identities at an independently scheduled monitor cadence.

    A gap or unavailable live identity invalidates the metric permanently. A
    terminal notification is valid only after the actor's owned handle has closed;
    it is not inferred from a failed OS read. Samples are RSS, never peak guesses.
    """
    def __init__(self, path: Path, observer: Any, *, interval_ns: int, max_gap_ns: int,
                 max_records: int = 100000, max_bytes: int = 32 * 1024 * 1024,
                 clock: Callable[[], int] = time.monotonic_ns) -> None:
        if not integer(interval_ns, 1_000_000, 1_000_000_000) or not integer(max_gap_ns, interval_ns, 5_000_000_000) or not integer(max_records, 1, 100000) or not integer(max_bytes, 1024, 32 * 1024 * 1024):
            raise ValueError("BoundedResourceCadenceRequired")
        self.stream = path.open("xb")
        self.observer, self.clock = observer, clock
        self.interval_ns, self.max_gap_ns = interval_ns, max_gap_ns
        self.max_records, self.max_bytes = max_records, max_bytes
        self.identities: dict[str, dict[str, Any]] = {}
        self.seen: set[tuple[int, str]] = set()
        self.records = self.bytes = 0
        self.last_ns: int | None = None
        self.failure: str | None = None
        self.journal_failure: str | None = None
        self.peaks: dict[str, int] = {}
        self.ending: set[str] = set()
        self.ending_started: dict[str, int] = {}
        self.sampled_total_peak = 0

    def append(self, value: dict[str, Any]) -> None:
        body = encoded({"sequence": self.records, **value})
        if self.records >= self.max_records or self.bytes + len(body) > self.max_bytes:
            self.journal_failure = "ResourceJournalBound"
            self.failure = self.failure or self.journal_failure
            raise ValueError(self.journal_failure)
        self.stream.write(body)
        self.stream.flush()
        self.records += 1
        self.bytes += len(body)

    def register(self, role: str, pid: int, executable: dict[str, Any], *, spawn_owned: bool) -> dict[str, Any]:
        if self.failure is not None:
            raise ValueError("ResourceCaseTerminal")
        try:
            if not role_allowed(role) or role in self.identities or spawn_owned is not True:
                raise ValueError("OriginalOwnedSpawnRequired")
            observed: dict[str, Any] = self.observer.identify(pid, executable)
            if (pid, observed["birth_id"]) in self.seen:
                raise ValueError("ResourceIdentityReused")
            self.seen.add((pid, observed["birth_id"]))
            self.identities[role] = observed
            self.peaks[role] = observed["rss_bytes"]
            self.append({"kind": "start", "monotonic_ns": str(self.clock()), "role": role, **observed})
            return observed
        except Exception as error:
            self.failure = self.failure or type(error).__name__
            raise

    def terminal(self, role: str, pid: int, birth_id: str, returncode: int, *, owned_handle_terminal: bool) -> None:
        if self.failure is not None:
            raise ValueError("ResourceCaseTerminal")
        try:
            item = self.identities.get(role)
            if item is None or not integer(pid, 1, 2**31 - 1) or (pid, birth_id) != (item["pid"], item["birth_id"]) or not integer(returncode, -255, 255) or owned_handle_terminal is not True:
                raise ValueError("OwnedTerminalIdentityRequired")
            self.append({"kind": "terminal", "role": role, "pid": pid, "birth_id": birth_id, "returncode": returncode, "monotonic_ns": str(self.clock())})
            del self.identities[role]
            self.ending.discard(role)
            if role in self.ending_started and self.clock() - self.ending_started.pop(role) > self.max_gap_ns:
                raise ValueError("ClosingTerminalObservationGap")
        except Exception as error:
            self.failure = self.failure or type(error).__name__
            raise

    def begin_terminal(self, role: str, pid: int) -> None:
        if self.failure is not None or role not in self.identities or self.identities[role]["pid"] != pid or not integer(pid, 1, 2**31 - 1):
            self.failure = self.failure or "InvalidClosingIdentity"
            raise ValueError("OwnedClosingIdentityRequired")
        self.ending.add(role)
        self.ending_started[role] = self.clock()
        self.append({"kind": "closing", "role": role, "pid": pid, "monotonic_ns": str(self.clock()), "terminal": False})

    def sample(self) -> dict[str, Any]:
        if self.failure is not None:
            raise ValueError("ResourceCaseTerminal")
        now = self.clock()
        try:
            if self.last_ns is not None and (now < self.last_ns or now - self.last_ns > self.max_gap_ns):
                raise ValueError("ResourceObservationGap")
            samples = {}
            for role, item in self.identities.items():
                try:
                    current = self.observer.observer.sample(item["pid"])
                except Exception as error:
                    if role in self.ending:
                        # No invented zero RSS or terminal status. Original handle
                        # terminal proof remains required before metric completion.
                        if now - self.ending_started[role] > self.max_gap_ns:
                            raise ValueError("ClosingTerminalObservationGap") from error
                        self.append({"kind": "closing-missing-observation", "role": role, "monotonic_ns": str(now), "error_class": type(error).__name__, "terminal": False})
                        continue
                    raise
                if current["birth_id"] != item["birth_id"]:
                    raise ValueError("ResourcePidReused")
                samples[role] = current
                self.peaks[role] = max(self.peaks.get(role, 0), current["rss_bytes"])
            self.append({"kind": "sample", "monotonic_ns": str(now), "processes": samples})
            self.sampled_total_peak = max(self.sampled_total_peak, sum(item["rss_bytes"] for item in samples.values()))
            self.last_ns = now
            return samples
        except Exception as error:
            self.failure = self.failure or type(error).__name__
            try:
                self.append({"kind": "error", "monotonic_ns": str(now), "error_class": type(error).__name__})
            except Exception:
                pass  # Preserve the original observation failure when journal is full.
            raise

    def close(self) -> dict[str, Any]:
        self.stream.close()
        return {"complete": self.failure is None and not self.identities, "failure": self.failure,
                "journal_failure": self.journal_failure,
                "sampled_peak_rss_bytes": self.peaks, "sampled_total_peak_rss_bytes": self.sampled_total_peak, "records": self.records,
                "journal_sha256": hashlib.sha256(Path(self.stream.name).read_bytes()).hexdigest()}


def publish(path: Path, value: dict[str, Any], *, private: bool = False) -> None:
    if type(private) is not bool:
        raise ValueError("PlainPrivateResourceFlagRequired")
    body = encoded(value)
    if len(body) > 16 * 1024:
        raise ValueError("ResourceControlBound")
    if not private:
        publish_control(path, value)
        return
    body = control_encoded(value)
    if len(body) > 16 * 1024:
        raise ValueError("ResourceControlBound")
    pending = path.with_name(path.name + ".pending")
    with os.fdopen(os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600), "wb") as stream:
        stream.write(body)
        stream.flush()
        os.fsync(stream.fileno())
    os.link(pending, path)
    pending.unlink()


def recorded_study_admission(directory: Path, end: float) -> dict[str, Any]:
    """Small controls reference the full original private admission record."""
    import stat
    import provider_signed_bridge as bridge
    path = directory / "study-monitor-admission.json"
    bridge.require(directory.resolve(strict=True) == directory
                   and stat.S_IMODE(directory.lstat().st_mode) == 0o700
                   and directory.lstat().st_uid == os.getuid()
                   and not path.is_symlink() and stat.S_IMODE(path.lstat().st_mode) == 0o600
                   and path.lstat().st_uid == os.getuid(), "PrivateStudyAdmissionRecordRequired")
    return bridge.binding(path, end)


class ResourceStartFailure(RuntimeError):
    def __init__(self, witness: dict[str, Any]) -> None:
        super().__init__("ResourceMonitorInitializationFailed")
        self.witness = witness


class ResourceClient:
    """Original monitor handle; finite file controls contain no SDK authorities."""
    def __init__(self, directory: Path, specification: dict[str, Any], *, python: str, private_controls: bool = False,
                 before_work: Callable[[int, int, float], dict[str, Any]] | None = None,
                 study_bootstrap: dict[str, Any] | None = None) -> None:
        if study_bootstrap is not None and before_work is not None:
            raise ValueError("RootStudyMonitorExclusiveRouteRequired")
        startup_end = time.monotonic() + 5 if before_work is not None else None
        self.study_bootstrap = study_bootstrap
        if study_bootstrap is not None:
            from provider_study_resource_client import open_window
            opened = open_window(study_bootstrap)
            startup_end = int(opened["original_deadline_ns"]) / 1_000_000_000
            if time.monotonic() >= startup_end:
                raise ValueError("ResourceControlDeadline")
        self.study_admission_record: dict[str, Any] | None = None
        self.work_admission: dict[str, Any] | None = None
        self.work_released_ns: str | None = None
        self.study_input_attempt: dict[str, Any] | None = None
        if type(private_controls) is not bool or "private_control_profile" in specification:
            raise ValueError("ExplicitPrivateResourceControlsRequired")
        self.private_controls = private_controls
        if private_controls:
            specification = {**specification, "private_control_profile": PRIVATE_CONTROL_PROFILE}
        if "execution_registration" in specification:
            from durable_acceptance_rules import validate_execution_rules
            validate_execution_rules(specification["execution_registration"])
        directory.mkdir(mode=0o700)
        self.directory, self.serial = directory, 0
        self.lock = threading.Lock()
        self.failure: str | None = None
        self.identities: dict[str, dict[str, Any]] = {}
        publish(directory / "monitor-config.json", specification, private=self.private_controls)
        self.stdout = (directory / "monitor.stdout").open("xb")
        try:
            self.stderr = (directory / "monitor.stderr").open("xb")
        except BaseException:
            self.stdout.close()
            raise
        try:
            self.command = [python, "-I", "-B", str(Path(__file__).resolve()),
                            "--signed-monitor" if before_work is not None or study_bootstrap is not None else "--monitor", str(directory)]
            if startup_end is not None and time.monotonic() >= startup_end:
                raise ValueError("ResourceControlDeadline")
            self.process = subprocess.Popen(self.command, stdout=self.stdout, stderr=self.stderr,
                                            stdin=subprocess.PIPE if before_work is not None or study_bootstrap is not None else None)
            if before_work is not None or study_bootstrap is not None:
                assert startup_end is not None
                if study_bootstrap is not None:
                    from provider_study_resource_client import admit_monitor
                    self.work_admission = admit_monitor(study_bootstrap, self.process, startup_end, directory)
                    self.study_admission_record = recorded_study_admission(directory, startup_end)
                else:
                    assert before_work is not None
                    self.work_admission = before_work(self.process.pid, os.getpid(), startup_end)
                if time.monotonic() >= startup_end:
                    raise ValueError("ResourceControlDeadline")
                if self.process.stdin is None:
                    raise ValueError("OriginalMonitorInputUnavailable")
                if study_bootstrap is None:
                    self.work_released_ns = str(time.monotonic_ns())
                    self.process.stdin.write(b"R")
                else:
                    import selectors
                    fd = self.process.stdin.fileno()
                    os.set_blocking(fd, False)
                    with selectors.DefaultSelector() as selected:
                        selected.register(fd, selectors.EVENT_WRITE)
                        if not selected.select(max(0, startup_end - time.monotonic())) or time.monotonic() >= startup_end:
                            raise ValueError("ResourceControlDeadline")
                        attempt_started = time.monotonic_ns()
                        self.study_input_attempt = {"attempted_bytes": 1, "completed_bytes": None,
                            "started_ns": str(attempt_started), "finished_ns": None, "error_class": None}
                        try:
                            completed = os.write(fd, b"R")
                            self.study_input_attempt["completed_bytes"] = completed
                        except BaseException as write_error:
                            self.study_input_attempt["error_class"] = type(write_error).__name__
                            raise
                        finally:
                            self.study_input_attempt["finished_ns"] = str(time.monotonic_ns())
                        if completed != 1:
                            raise ValueError("OriginalStudyMonitorReleaseWrite")
                        self.work_released_ns = str(attempt_started)
                self.process.stdin.close()
                if study_bootstrap is not None:
                    publish(directory / "study-monitor-input.json", {"attempt": self.study_input_attempt,
                        "admission": self.study_admission_record, "acceptance_authenticated": False}, private=True)
            remaining = 5 if startup_end is None else startup_end - time.monotonic()
            if remaining <= 0:
                raise ValueError("ResourceControlDeadline")
            self.ready = self._await(directory / "ready.json", remaining, original_deadline=startup_end)
            if startup_end is not None and time.monotonic() >= startup_end:
                raise ValueError("ResourceControlDeadline")
            if self.ready["monitor"]["pid"] != self.process.pid:
                raise ValueError("OriginalMonitorHandleMismatch")
        except BaseException as error:
            witness: dict[str, Any] = {"error_class": type(error).__name__, "cleanup_complete": False}
            handle = getattr(self, "process", None)
            if handle is not None:
                witness["pid"] = handle.pid
                if study_bootstrap is not None:
                    cleanup_end = time.monotonic() + 5
                    cleanup_errors: list[str] = []
                    try:
                        if handle.returncode is None:
                            state = os.waitid(os.P_PID, handle.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                            if state is not None and state.si_pid != handle.pid:
                                raise ValueError("OriginalMonitorReservationLost")
                            if state is None or state.si_code not in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED):
                                handle.kill()
                    except BaseException as cleanup:
                        cleanup_errors.append(type(cleanup).__name__)
                    try:
                        if handle.returncode is None:
                            handle.wait(timeout=max(0, cleanup_end - time.monotonic()))
                    except BaseException as cleanup:
                        cleanup_errors.append(type(cleanup).__name__)
                    witness.update(returncode=handle.returncode, cleanup_errors=cleanup_errors,
                                   cleanup_complete=handle.returncode is not None and not cleanup_errors)
                else:
                    try:
                        if handle.returncode is None:
                            state = os.waitid(os.P_PID, handle.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                            if state is not None and state.si_pid != handle.pid:
                                raise ValueError("OriginalMonitorReservationLost")
                            if state is None or state.si_code not in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED):
                                handle.kill()  # Original child, no descendants/pressure yet.
                            handle.wait(timeout=5)
                        witness.update(returncode=handle.returncode, cleanup_complete=True)
                    except Exception as cleanup:
                        witness["cleanup_error_class"] = type(cleanup).__name__
            if handle is not None and handle.stdin is not None:
                try:
                    handle.stdin.close()
                except Exception as cleanup:
                    witness.update(stdin_close_error_class=type(cleanup).__name__, cleanup_complete=False)
            witness.update(work_admission=(self.study_admission_record if study_bootstrap is not None else self.work_admission),
                           work_released_ns=self.work_released_ns,
                           work_blocked=self.work_released_ns is None, study_input_attempt=self.study_input_attempt)
            if study_bootstrap is None:
                self.stdout.close()
                self.stderr.close()
            else:
                for stream in (self.stdout, self.stderr):
                    try:
                        stream.close()
                    except BaseException as cleanup:
                        witness.setdefault("stream_cleanup_errors", []).append(type(cleanup).__name__)
                        witness["cleanup_complete"] = False
            try:
                publish(directory / "monitor-startup-failure.json", witness, private=True)
            except Exception as receipt_error:
                witness["receipt_write_error_class"] = type(receipt_error).__name__
            raise ResourceStartFailure(witness) from error

    def _await(self, path: Path, timeout: float, *, original_deadline: float | None = None) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        if original_deadline is not None:
            deadline = min(deadline, original_deadline)
        while not path.exists():
            if time.monotonic() >= deadline:
                raise ValueError("ResourceControlDeadline")
            time.sleep(0.005)
        if path.is_symlink():
            raise ValueError("ResourceControlSymlink")
        value: dict[str, Any] = decode(path.read_bytes(), maximum=16 * 1024)
        if original_deadline is not None and time.monotonic() >= deadline:
            raise ValueError("ResourceControlDeadline")
        if value.get("status") != "ok":
            self.failure = "ResourceMonitorFailure"
            raise ValueError(self.failure)
        return value

    def request(self, value: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
        if self.failure is not None:
            raise ValueError("ResourceCaseTerminal")
        if deadline is not None and deadline <= time.monotonic():
            raise ValueError("ResourceControlDeadline")
        with self.lock:
            serial = self.serial
            self.serial += 1
            publish(self.directory / f"request-{serial:04d}.json", value, private=self.private_controls)
            try:
                timeout = self.ready.get("pressure_timeout_ns", 5_000_000_000) / 1e9 if value.get("operation") == "pressure-start" else 5
                if deadline is not None:
                    timeout = min(timeout, deadline - time.monotonic())
                    if timeout <= 0:
                        raise ValueError("ResourceControlDeadline")
                result = self._await(self.directory / f"response-{serial:04d}.json", timeout,
                                     original_deadline=deadline)
                if deadline is not None and time.monotonic() >= deadline:
                    raise ValueError("ResourceControlDeadline")
                return result
            except Exception as error:
                self.failure = self.failure or type(error).__name__
                raise

    def register(self, role: str, handle: Any, executable: dict[str, Any], *,
                 deadline: float | None = None) -> dict[str, Any]:
        # The caller has the actual original returned Popen handle, not a scanned PID.
        if handle.returncode is not None:
            self.failure = self.failure or "OriginalLiveSpawnHandleRequired"
            raise ValueError("OriginalLiveSpawnHandleRequired")
        result: dict[str, Any] = self.request({"operation": "register", "role": role, "pid": handle.pid, "executable": executable}, deadline=deadline)["identity"]
        self.identities[role] = result
        return result

    def terminal(self, role: str, handle: Any, *, deadline: float | None = None) -> None:
        item = self.identities[role]
        if handle.returncode is None:
            self.failure = self.failure or "OriginalTerminalSpawnHandleRequired"
            raise ValueError("OriginalTerminalSpawnHandleRequired")
        self.request({"operation": "terminal", "role": role, "pid": handle.pid, "birth_id": item["birth_id"], "returncode": handle.returncode}, deadline=deadline)
        del self.identities[role]

    def begin_terminal(self, role: str, handle: Any, *, deadline: float | None = None) -> None:
        self.request({"operation": "closing", "role": role, "pid": handle.pid}, deadline=deadline)

    def close(self) -> dict[str, Any]:
        primary = None
        result: dict[str, Any] = {"complete": False}
        try:
            result = self.request({"operation": "stop"})
        except Exception as error:
            primary = error
        try:
            # Monitor owns no native processes; guardian covers its lifetime if it hangs.
            self.process.wait(timeout=5)
        except Exception as error:
            if primary is None:
                primary = error
        self.stdout.close()
        self.stderr.close()
        result.update(monitor_terminal={"pid": self.process.pid, "returncode": self.process.returncode}, actor_terminal_pending=True, ready=self.ready)
        result["observations_complete"] = result.get("observations_complete") is True and self.process.returncode == 0
        result["complete"] = False  # Controller must join actual guardian actor terminal.
        if primary is not None:
            result.update(complete=False, error_class=type(primary).__name__)
        return result


def monitor(directory: Path) -> None:
    config = decode((directory / "monitor-config.json").read_bytes(), maximum=16 * 1024)
    strict_record(config, {"interval_ns", "max_gap_ns", "max_records", "max_bytes", "deadline_ns", "pressure", "actor_pid", "actor_executable"} | ({"execution_registration"} if "execution_registration" in config else set()) | ({"private_control_profile"} if "private_control_profile" in config else set()), "ClosedMonitorConfigRequired")
    private = "private_control_profile" in config
    if private and config["private_control_profile"] != PRIVATE_CONTROL_PROFILE:
        raise ValueError("PrivateResourceControlProfileRequired")
    def emit(path: Path, value: dict[str, Any]) -> None:
        publish(path, value, private=private)
    if "execution_registration" in config:
        from durable_acceptance_rules import validate_execution_rules
        validate_execution_rules(config["execution_registration"])
    if not integer(config["deadline_ns"], 1_000_000_000, 310_000_000_000):
        raise ValueError("MonitorDeadlineBound")
    observer = ExecutableObserver()
    journal = ResourceJournal(directory / "samples.jsonl", observer, interval_ns=config["interval_ns"], max_gap_ns=config["max_gap_ns"], max_records=config["max_records"], max_bytes=config["max_bytes"])
    pressure = None
    deadline = time.monotonic_ns() + config["deadline_ns"]
    serial = 0
    primary = None
    try:
        actor = observer.identify(config["actor_pid"], config["actor_executable"])
        journal.identities["actor"] = actor
        journal.peaks["actor"] = actor["rss_bytes"]
        journal.seen.add((actor["pid"], actor["birth_id"]))
        journal.append({"kind": "start", "role": "actor", "monotonic_ns": str(time.monotonic_ns()), **actor, "ownership": "guardian-actor-birth-crosscheck-required"})
        monitor_executable = binding(Path(sys.executable).resolve(), maximum=MAX_RUNTIME_FILE)
        monitor_identity = journal.register("resource-monitor", os.getpid(), monitor_executable, spawn_owned=True)
        emit(directory / "ready.json", {"status": "ok", "actor": actor, "monitor": monitor_identity, "pressure_timeout_ns": config["pressure"]["specification"]["timeout_ns"]})
        while time.monotonic_ns() < deadline:
            request_path = directory / f"request-{serial:04d}.json"
            if request_path.exists():
                request = decode(request_path.read_bytes(), maximum=16 * 1024)
                operation = request.get("operation")
                response: dict[str, Any] = {"status": "ok"}
                if operation == "register":
                    strict_record(request, {"operation", "role", "pid", "executable"}, "ClosedResourceRegistrationRequired")
                    response["identity"] = journal.register(request["role"], request["pid"], request["executable"], spawn_owned=True)
                elif operation == "terminal":
                    strict_record(request, {"operation", "role", "pid", "birth_id", "returncode"}, "ClosedResourceTerminalRequired")
                    journal.terminal(request["role"], request["pid"], request["birth_id"], request["returncode"], owned_handle_terminal=True)
                elif operation == "closing":
                    strict_record(request, {"operation", "role", "pid"}, "ClosedResourceClosingRequired")
                    journal.begin_terminal(request["role"], request["pid"])
                elif operation == "sample":
                    strict_record(request, {"operation", "role", "pid"}, "ClosedResourceCompletionSampleRequired")
                    if request["role"] not in ("compactor-preflight", "compactor-copy") or request["role"] not in journal.identities or journal.identities[request["role"]]["pid"] != request["pid"]:
                        raise ValueError("OriginalCompactorCompletionIdentityRequired")
                    response["observation"] = journal.sample()
                elif operation == "pressure-start":
                    strict_record(request, {"operation"}, "ClosedPressureControlRequired")
                    if pressure is not None:
                        raise ValueError("PressureAllocationNotRetryable")
                    from durable_acceptance_phases import PressureVolume
                    pressure = PressureVolume(config["pressure"]["specification"], Path(config["pressure"]["output"]), journal_path=directory / "pressure-samples.jsonl")
                    response["action"] = pressure.activate(observation=journal.sample)
                elif operation == "pressure-check":
                    strict_record(request, {"operation"}, "ClosedPressureControlRequired")
                    if pressure is None:
                        raise ValueError("SustainedPressureRequired")
                    response["observation"] = pressure.checkpoint()
                elif operation == "stop":
                    strict_record(request, {"operation"}, "ClosedResourceStopRequired")
                    # End host sampling before actor exit, not a fabricated terminal event.
                    journal.append({"kind": "coverage-ended", "role": "actor", "monotonic_ns": str(time.monotonic_ns()), "host_terminal_proof": "pending-guardian"})
                    del journal.identities["actor"]
                    journal.append({"kind": "coverage-ended", "role": "resource-monitor", "monotonic_ns": str(time.monotonic_ns()), "terminal_proof": "pending-original-monitor-handle"})
                    del journal.identities["resource-monitor"]
                    cleanup = pressure.close() if pressure is not None else None
                    if pressure is not None:
                        publish_control(directory / "pressure-result.json", {"cleanup": cleanup, "sample_count": len(pressure.samples)})
                    response.update(complete=False, observations_complete=not journal.identities and journal.failure is None and (cleanup is None or cleanup["cleanup_complete"]), pressure=cleanup, coverage_terminal_pending=["actor", "resource-monitor"])
                    emit(directory / f"response-{serial:04d}.json", response)
                    return
                else:
                    raise ValueError("RegisteredResourceOperationRequired")
                emit(directory / f"response-{serial:04d}.json", response)
                serial += 1
            for role, item in list(journal.identities.items()):
                ending = directory / (role + ".ending.json")
                if role.startswith("protocol-") and ending.exists() and role not in journal.ending:
                    record = decode(ending.read_bytes(), maximum=1024)
                    expected = validate_protocol_ending(record, role, item, time.monotonic_ns())
                    journal.begin_terminal(role, item["pid"])
                    if "completion_profile" in record:
                        emit(directory / (role + ".ending-observed.json"), {**expected, "closing_recorded": True})
            journal.sample()
            if pressure is not None and pressure.active:
                pressure.checkpoint()
            time.sleep(config["interval_ns"] / 1e9)
        raise ValueError("ResourceMonitorLifetimeExpired")
    except Exception as error:
        primary = type(error).__name__
        response_path = directory / f"response-{serial:04d}.json"
        if not response_path.exists():
            emit(response_path, {"status": "error", "error_class": primary})
        raise
    finally:
        cleanup = pressure.close() if pressure is not None else None
        result = journal.close()
        emit(directory / "monitor-result.json", {**result, "primary_error_class": primary, "pressure_cleanup": cleanup})


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("--monitor", "--signed-monitor"):
        raise ValueError("ExplicitMonitorModeRequired")
    if sys.argv[1] == "--signed-monitor":
        # No identity, observation journal or ready file exists before ROOT release.
        if sys.stdin.buffer.read(2) != b"R":
            raise ValueError("RootOriginalMonitorWorkReleaseRequired")
    monitor(Path(sys.argv[2]))
