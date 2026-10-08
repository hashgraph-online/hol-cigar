"""SDK-free original-process observations; no publisher or isolation authority.

Only Darwin/Linux are supported. Callers must supply owned original PIDs;
this module never scans processes or reads credential files. Darwin argument
observation decodes argc entries only, never the environment tail.
"""
from __future__ import annotations

import ctypes
import os
import re
import struct
import stat
import time
import sys
from pathlib import Path
from typing import Any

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
        require(library.sysctl(mib, 3, output, ctypes.byref(size), None, 0) == 0 and 4 < size.value <= 65536,
                "OriginalCommandObservationUnavailable")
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
