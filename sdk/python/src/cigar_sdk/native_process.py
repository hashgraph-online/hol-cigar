"""SDK-free original-process observations; no publisher or isolation authority.

Only Darwin/Linux are supported. Callers must supply owned original PIDs;
this module never scans processes or reads credential files.
Derived from the qualified provider process/birth implementation; packaged without benchmark imports. Darwin argument
observation decodes argc entries only, never the environment tail.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import stat
import struct
import sys
import time
from pathlib import Path
from typing import Any

import cigar_sdk.native_admission as admission


def encoded(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


class BsdInfo(ctypes.Structure):
    # SDK sys/proc_info.h: PROC_PIDTBSDINFO. Never emit names, owners or IDs.
    _fields_ = [
        ("words", ctypes.c_uint32 * 12),
        ("names", ctypes.c_char * 48),
        ("scheduling", ctypes.c_uint32 * 6),
        ("start_seconds", ctypes.c_uint64),
        ("start_microseconds", ctypes.c_uint64),
    ]


def linux_birth(stat: str, boot_id: str, pid: int) -> str:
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

    def __init__(self) -> None:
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
            with Path("/proc/sys/kernel/random/boot_id").open("rb") as stream:
                self.boot_id = stream.read(129).decode("ascii").strip()
            require(
                re.fullmatch(r"[0-9a-f-]{36}", self.boot_id),
                "OS boot identity unavailable",
            )

    def birth(self, pid: int) -> str:
        if sys.platform == "darwin":
            info = BsdInfo()
            size = ctypes.sizeof(info)
            require(
                self.lib.proc_pidinfo(pid, 3, 0, ctypes.byref(info), size) == size
                and info.words[3] == pid
                and info.start_seconds > 0,
                "OS process start unavailable",
            )
            return hashlib.sha256(encoded(["darwin", pid, info.start_seconds, info.start_microseconds])).hexdigest()
        with Path(f"/proc/{pid}/stat").open("rb") as stream:
            data = stream.read(8193).decode("ascii")
        require(len(data) <= 8192, "unbounded process stat")
        return linux_birth(data, self.boot_id, pid)


def require(value: object, code: str) -> None:
    if not value:
        raise ValueError(code)


def sysctl_name(name: bytes, maximum: int = 128) -> bytes:
    library = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    library.sysctlbyname.argtypes = [
        ctypes.c_char_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    size = ctypes.c_size_t(maximum)
    output = ctypes.create_string_buffer(maximum)
    require(
        library.sysctlbyname(name, output, ctypes.byref(size), None, 0) == 0 and 0 < size.value <= maximum,
        "BootObservationUnavailable",
    )
    return output.raw[: size.value].rstrip(b"\0")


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
        library.sysctl.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        mib = (ctypes.c_int * 3)(1, 49, pid)  # CTL_KERN, KERN_PROCARGS2, original PID.
        size = ctypes.c_size_t(65536)
        output = ctypes.create_string_buffer(size.value)
        require(
            library.sysctl(mib, 3, output, ctypes.byref(size), None, 0) == 0 and 4 < size.value <= 65536,
            "OriginalCommandObservationUnavailable",
        )
        raw = output.raw[: size.value]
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
    require(
        all(len(item) <= 8192 and all(32 <= ord(char) <= 126 for char in item) for item in arguments),
        "CanonicalCommandRequired",
    )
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
        require(type(original_deadline) in (int, float) and 0 < original_deadline <= end, "OriginalObservationDeadline")
        end = original_deadline
    admission.check(end)
    return end


def executable_hash(path: Path, *, original_deadline: float | None = None) -> dict[str, Any]:
    end = observation_deadline(original_deadline)
    require(
        path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(),
        "CanonicalObservedExecutable",
    )
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(
            stat.S_ISREG(before.st_mode) and 0 < before.st_size <= admission.MAX_RUNTIME,
            "ObservedExecutableRegularRequired",
        )
        digest = hashlib.sha256()
        count = 0
        while True:
            admission.check(end)
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            count += len(chunk)
            require(count <= admission.MAX_RUNTIME, "ObservedExecutableGrowth")
            digest.update(chunk)

        def identity(row: os.stat_result) -> tuple[int, ...]:
            return (
                row.st_dev,
                row.st_ino,
                row.st_mode,
                row.st_uid,
                row.st_gid,
                row.st_size,
                row.st_mtime_ns,
                row.st_ctime_ns,
            )

        require(
            count == before.st_size and identity(before) == identity(os.fstat(fd)) == identity(path.lstat()),
            "ObservedExecutableDrift",
        )
        admission.check(end)
        return {"path": str(path), "bytes": count, "sha256": digest.hexdigest()}
    finally:
        os.close(fd)


def observe(pid: int, *, original_deadline: float | None = None) -> dict[str, Any]:
    require(type(pid) is int and 0 < pid < 2**31, "OriginalPidRequired")
    end = observation_deadline(original_deadline)
    observer = ProcessObserver()
    before = observer.birth(pid)
    path = executable(pid)
    admission.check(end)
    executable_binding = executable_hash(path, original_deadline=end)
    admission.check(end)
    argv = command(pid)
    admission.check(end)
    if sys.platform == "linux":
        with Path("/proc/sys/kernel/random/boot_id").open("rb") as stream:
            boot = stream.read(129).decode("ascii").strip()
    else:
        boot = sysctl_name(b"kern.bootsessionuuid").decode("ascii")
    require(re.fullmatch(r"[a-fA-F0-9-]{36}", boot), "BootObservationUnavailable")
    admission.check(end)
    sampled = time.monotonic_ns()
    require(
        before == observer.birth(pid) and path == executable(pid) and argv == command(pid), "ProcessObservationDrift"
    )
    admission.check(end)
    return {
        "pid": pid,
        "birth": before,
        "executable": executable_binding,
        "argv": argv,
        "boot": boot,
        "monotonic_ns": str(sampled),
        "monotonic_end_ns": str(time.monotonic_ns()),
    }
