"""SDK-free original-process observations; no publisher or isolation authority.

Only Darwin/Linux are supported. Callers must supply owned original PIDs;
this module never scans processes or reads credential files. Darwin argument
observation decodes argc entries only, never the environment tail.
"""
from __future__ import annotations

import copy
import ctypes
import os
import re
import struct
import stat
import time
import sys
from pathlib import Path
from typing import Any, Callable, cast

from endurance_clock_evidence import ClockObserver
import provider_inventory as inventory
from process_observer import BsdInfo as BsdInfo, ProcessObserver as ProcessObserver, encoded as encoded


def require(value: object, code: str) -> None:
    if not value:
        raise ValueError(code)


def sysctl_name(name: bytes, maximum: int = 128) -> bytes:
    library = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    library.sysctlbyname.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
    size = ctypes.c_size_t(maximum)
    output = ctypes.create_string_buffer(maximum)
    require(library.sysctlbyname(name, output, ctypes.byref(size), None, 0) == 0 and 0 < size.value <= maximum,
            "BootObservationUnavailable")
    return output.raw[:size.value].rstrip(b"\0")



def command_failure_details(error: BaseException) -> dict[str, int | str] | None:
    """Original syscall scalars only; never retain argument or environment bytes."""
    if type(error) is not ValueError or str(error) != "OriginalCommandObservationUnavailable":
        return None
    value = getattr(error, "darwin_command_failure", None)
    if type(value) is not dict or set(value) != {"schema", "pid", "returncode", "errno", "returned_bytes", "capacity_bytes", "started_ns", "finished_ns"}:
        return None
    if value["schema"] != "cigar.darwin-command-failure.v1":
        return None
    for name, low, high in (("pid", 1, 2**31 - 1), ("returncode", -1, 0), ("errno", 0, 4096), ("returned_bytes", 0, 2**64 - 1), ("capacity_bytes", 65536, 65536)):
        if type(value[name]) is not int or not low <= value[name] <= high:
            return None
    for name in ("started_ns", "finished_ns"):
        if type(value[name]) is not str or re.fullmatch(r"[1-9][0-9]{0,19}", value[name]) is None:
            return None
    if int(value["started_ns"]) > int(value["finished_ns"]):
        return None
    return cast(dict[str, int | str], dict(value))


def command(pid: int) -> list[str]:
    """Observe only the explicitly supplied owned synthetic PID, not a process scan.

    Darwin KERN_PROCARGS2 contains a bounded argument block followed by environment;
    only argc arguments are decoded. The environment tail is never decoded/emitted.
    The first window's benign subprocess environments contain no credentials.
    """
    require(type(pid) is int and 0 < pid < 2**31, "OriginalPidRequired")
    if sys.platform == "linux":
        path = Path(f"/proc/{pid}/cmdline")
        with path.open("rb") as stream:
            raw = stream.read(16385)
        require(0 < len(raw) <= 16384 and raw.endswith(b"\0"), "BoundedCommandUnavailable")
        fields = raw[:-1].split(b"\0")
    elif sys.platform == "darwin":
        library = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        library.sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p,
                                  ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
        mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2, original PID.
        size = ctypes.c_size_t(65536)
        output = ctypes.create_string_buffer(size.value)
        started_ns: int | None = None
        finished_ns: int | None = None
        observed_errno: int | None = None
        diagnostic_secondary: str | None = None
        try:
            started_ns = time.monotonic_ns()
        except BaseException as diagnostic_error:
            diagnostic_secondary = type(diagnostic_error).__name__[:128]
        try:
            ctypes.set_errno(0)
        except BaseException as diagnostic_error:
            diagnostic_secondary = type(diagnostic_error).__name__[:128]
        returncode = library.sysctl(mib, 3, output, ctypes.byref(size), None, 0)
        try:
            observed_errno = ctypes.get_errno()
        except BaseException as diagnostic_error:
            diagnostic_secondary = type(diagnostic_error).__name__[:128]
        try:
            finished_ns = time.monotonic_ns()
        except BaseException as diagnostic_error:
            diagnostic_secondary = type(diagnostic_error).__name__[:128]
        if not (returncode == 0 and 4 < size.value <= 65536):
            error = ValueError("OriginalCommandObservationUnavailable")
            try:
                if diagnostic_secondary is None and started_ns is not None and finished_ns is not None and observed_errno is not None:
                    setattr(error, "darwin_command_failure", {
                        "schema": "cigar.darwin-command-failure.v1", "pid": pid,
                        "returncode": int(returncode), "errno": observed_errno,
                        "returned_bytes": size.value, "capacity_bytes": 65536,
                        "started_ns": str(started_ns), "finished_ns": str(finished_ns)})
                if diagnostic_secondary is not None:
                    setattr(error, "darwin_command_diagnostic_secondary_class", diagnostic_secondary)
            except BaseException as diagnostic_error:
                try:
                    setattr(error, "darwin_command_diagnostic_secondary_class", type(diagnostic_error).__name__[:128])
                except BaseException:
                    pass
            raise error
        raw = output.raw[:size.value]
        count = struct.unpack("=i", raw[:4])[0]
        require(0 < count <= 32, "CommandCountBound")
        offset = raw.find(b"\0", 4) + 1
        require(offset > 4, "CommandExecutableRequired")
        while offset < len(raw) and raw[offset] == 0:
            offset += 1
        fields = []
        for _ in range(count):
            end = raw.find(b"\0", offset)
            require(offset <= end < 16384, "CommandFrameBound")
            fields.append(raw[offset:end])
            offset = end + 1
    else:
        raise ValueError("ObserverPlatformUnsupported")
    require(0 < len(fields) <= 32, "CommandCountBound")
    arguments = [field.decode("ascii", errors="strict") for field in fields]
    require(all(len(item) <= 8192 and all(32 <= ord(char) <= 126 for char in item) for item in arguments),
            "CanonicalCommandRequired")
    return arguments


def executable(pid: int) -> Path:
    require(type(pid) is int and 0 < pid < 2**31, "OriginalPidRequired")
    if sys.platform == "linux":
        return Path(os.readlink(f"/proc/{pid}/exe")).resolve(strict=True)
    require(sys.platform == "darwin", "ObserverPlatformUnsupported")
    library = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    library.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    library.proc_pidpath.restype = ctypes.c_int
    output = ctypes.create_string_buffer(4096)
    require(0 < library.proc_pidpath(pid, output, len(output)) < len(output), "ExecutableObservationUnavailable")
    return Path(os.fsdecode(output.value)).resolve(strict=True)


def observation_deadline(original_deadline: float | None = None) -> float:
    end = time.monotonic() + 5
    if original_deadline is not None:
        require(type(original_deadline) in (int, float) and 0 < original_deadline <= end,
                "OriginalObservationDeadline")
        end = original_deadline
    inventory.deadline(end)
    return end


def executable_hash(path: Path, *, original_deadline: float | None = None) -> dict[str, Any]:
    """Fresh bounded streamed bytes; path replacement and read drift are refused."""
    end = observation_deadline(original_deadline)
    require(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(),
            "CanonicalObservedExecutable")
    inventory.deadline(end)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), "ObservedExecutableRegularRequired")
        count, checksum = inventory.file_hash(fd, inventory.MAX_RUNTIME_FILE, end)
        require(inventory.identity(before) == inventory.identity(os.fstat(fd)), "ObservedExecutableReadDrift")
        require(path.resolve(strict=True) == path and not path.is_symlink()
                and inventory.identity(path.lstat()) == inventory.identity(before), "ObservedExecutablePathDrift")
        inventory.deadline(end)
        return {"path": str(path), "bytes": count, "sha256": checksum}
    finally:
        os.close(fd)


def observe(pid: int, *, original_deadline: float | None = None) -> dict[str, Any]:
    require(type(pid) is int and 0 < pid < 2**31, "OriginalPidRequired")
    end = observation_deadline(original_deadline)
    observer, clock = ProcessObserver(), ClockObserver()
    before = observer.birth(pid)
    path = executable(pid)
    inventory.deadline(end)
    executable_binding = executable_hash(path, original_deadline=end)
    inventory.deadline(end)
    argv = command(pid)
    inventory.deadline(end)
    boot = (Path("/proc/sys/kernel/random/boot_id").read_text().strip() if sys.platform == "linux"
            else sysctl_name(b"kern.bootsessionuuid").decode("ascii"))
    require(re.fullmatch(r"[a-fA-F0-9-]{36}", boot), "BootObservationUnavailable")
    inventory.deadline(end)
    sample = clock.sample()
    require(before == observer.birth(pid) and path == executable(pid) and argv == command(pid), "ProcessObservationDrift")
    inventory.deadline(end)
    return {"pid": pid, "birth": before, "executable": executable_binding, "argv": argv, "boot": boot,
            "monotonic_ns": str(sample["monotonic_ns"]), "monotonic_end_ns": str(sample["monotonic_end_ns"]),
            "continuous_ns": str(sample["boot_time_ns"])}


def observe_group(pids: tuple[int, ...], *, original_deadline: float | None = None,
                  closed_check: Callable[[tuple[dict[str, Any], ...]], None] | None = None) -> tuple[dict[str, Any], ...]:
    """One joint fresh snapshot; identical executable bytes are read once locally.

    Both original descriptors remain open through all final process/path guards.
    No executable binding or observation is retained for a subsequent call.
    """
    require(all(type(value) is int and 0 < value < 2**31 for value in pids)
            and 2 <= len(pids) <= 3 and len(set(pids)) == len(pids), "OriginalJointPidsRequired")
    end = observation_deadline(original_deadline)
    processes = [ProcessObserver() for _ in pids]
    clocks = [ClockObserver() for _ in pids]
    births: list[str] = []
    paths: list[Path] = []
    commands: list[list[str]] = []
    descriptors: list[int] = []
    identities: list[tuple[int, ...]] = []
    bindings: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    try:
        for value, process in zip(pids, processes):
            inventory.deadline(end)
            births.append(process.birth(value))
            path = executable(value)
            require(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(),
                    "CanonicalObservedExecutable")
            paths.append(path)
            commands.append(command(value))
            inventory.deadline(end)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            descriptors.append(fd)
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode), "ObservedExecutableRegularRequired")
            require(inventory.identity(path.lstat()) == inventory.identity(before), "ObservedExecutablePathDrift")
            identities.append(inventory.identity(before))
        for index, (path, fd) in enumerate(zip(paths, descriptors)):
            inventory.deadline(end)
            previous = next((prior for prior in range(index)
                             if path == paths[prior] and identities[index] == identities[prior]), None)
            if previous is not None:
                bindings.append(dict(bindings[previous]))
            else:
                count, checksum = inventory.file_hash(fd, inventory.MAX_RUNTIME_FILE, end)
                bindings.append({"path": str(path), "bytes": count, "sha256": checksum})
        for value, process, clock, birth, path, argv, fd, identity, binding in zip(
                pids, processes, clocks, births, paths, commands, descriptors, identities, bindings):
            inventory.deadline(end)
            require(inventory.identity(os.fstat(fd)) == identity, "ObservedExecutableReadDrift")
            require(path.resolve(strict=True) == path and not path.is_symlink()
                    and inventory.identity(path.lstat()) == identity, "ObservedExecutablePathDrift")
            boot = (Path("/proc/sys/kernel/random/boot_id").read_text().strip() if sys.platform == "linux"
                    else sysctl_name(b"kern.bootsessionuuid").decode("ascii"))
            require(re.fullmatch(r"[a-fA-F0-9-]{36}", boot), "BootObservationUnavailable")
            inventory.deadline(end)
            sample = clock.sample()
            require(birth == process.birth(value) and path == executable(value) and argv == command(value),
                    "ProcessObservationDrift")
            observations.append({"pid": value, "birth": birth, "executable": binding, "argv": argv, "boot": boot,
                "monotonic_ns": str(sample["monotonic_ns"]), "monotonic_end_ns": str(sample["monotonic_end_ns"]),
                "continuous_ns": str(sample["boot_time_ns"])})
        # A caller may create its request while every original FD remains held.
        # Final guards still run after the callback; no observation grants authority.
        if closed_check is not None:
            closed_check(tuple(copy.deepcopy(row) for row in observations))
        # Recheck BOTH originals after the second clock/identity observation.
        for value, process, birth, path, argv, fd, identity in zip(
                pids, processes, births, paths, commands, descriptors, identities):
            inventory.deadline(end)
            require(inventory.identity(os.fstat(fd)) == identity, "ObservedExecutableReadDrift")
            require(path.resolve(strict=True) == path and not path.is_symlink()
                    and inventory.identity(path.lstat()) == identity, "ObservedExecutablePathDrift")
            require(birth == process.birth(value) and path == executable(value) and argv == command(value),
                    "ProcessObservationDrift")
        require(len({item["boot"] for item in observations}) == 1, "JointBootObservationDrift")
        inventory.deadline(end)
        return tuple(observations)
    finally:
        primary = sys.exception()
        cleanup_error: OSError | None = None
        for fd in descriptors:
            try:
                os.close(fd)
            except OSError as error:
                cleanup_error = error if cleanup_error is None else cleanup_error
        if cleanup_error is not None and primary is None:
            raise cleanup_error


def observe_pair(pid: int, parent_pid: int, *, original_deadline: float | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    observations = observe_group((pid, parent_pid), original_deadline=original_deadline)
    return observations[0], observations[1]
