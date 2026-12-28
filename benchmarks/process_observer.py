"""OS birth and resident memory observations without workload or SDK imports."""

import ctypes
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from typing import cast


def require(condition: object, message: str) -> None:
    if not condition:
        raise ValueError(message)


def encoded(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    ).encode()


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


def birth_failure_details(error: BaseException) -> dict[str, int | str | bool] | None:
    """Bounded diagnostic fields only; never infer absence or grant authority."""
    if type(error) is not ValueError or str(error) != "OS process start unavailable":
        return None
    value = getattr(error, "darwin_birth_failure", None)
    keys = {"schema", "pid", "errno", "returned_bytes", "expected_bytes",
            "pid_matches", "start_time_present", "observed_ns"}
    if type(value) is not dict or set(value) != keys:
        return None
    if type(value["schema"]) is not str or value["schema"] != "cigar.darwin-birth-failure.v1":
        return None
    for name, low, high in (("pid", 1, 2**31 - 1), ("errno", 0, 4096),
                            ("returned_bytes", -1, 65536), ("expected_bytes", 1, 65536)):
        if type(value[name]) is not int or not low <= value[name] <= high:
            return None
    if value["expected_bytes"] != ctypes.sizeof(BsdInfo):
        return None
    if any(type(value[name]) is not bool for name in ("pid_matches", "start_time_present")):
        return None
    observed = value["observed_ns"]
    if type(observed) is not str or re.fullmatch(r"[1-9][0-9]{0,19}", observed) is None:
        return None
    return cast(dict[str, int | str | bool], dict(value))


def linux_birth(stat: str, boot_id: str, pid: int) -> str:
    closing = stat.rfind(")")
    require(
        closing > 0 and stat.split("(", 1)[0].strip() == str(pid),
        "invalid process stat",
    )
    values = stat[closing + 1 :].split()
    require(len(values) >= 20 and values[19].isdigit(), "missing OS process start")
    return hashlib.sha256(encoded(["linux", boot_id, pid, values[19]])).hexdigest()


class ProcessMemoryCounters(ctypes.Structure):
    # PROCESS_MEMORY_COUNTERS uses SIZE_T (pointer-sized) after two DWORDs.
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("faults", ctypes.c_uint32),
        ("peak", ctypes.c_size_t),
        ("working_set", ctypes.c_size_t),
        ("quota_and_pagefile", ctypes.c_size_t * 6),
    ]


class WindowsObserver:
    """Keep the same process object open across both liveness checks and RSS."""

    def __init__(self) -> None:
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        handle, dword = ctypes.c_void_p, ctypes.c_uint32
        filetime = ctypes.POINTER(ctypes.c_uint64)
        for function, result, args in (
            (self.api.OpenProcess, handle, [dword, ctypes.c_int, dword]),
            (self.api.GetProcessTimes, ctypes.c_int, [handle, filetime, filetime, filetime, filetime]),
            (self.api.K32GetProcessMemoryInfo, ctypes.c_int, [handle, ctypes.POINTER(ProcessMemoryCounters), dword]),
            (self.api.WaitForSingleObject, dword, [handle, dword]),
            (self.api.CloseHandle, ctypes.c_int, [handle]),
        ):
            function.argtypes, function.restype = args, result

    def read(self, pid: int, *, memory: bool) -> tuple[str, int]:
        require(type(pid) is int and 0 < pid < 2**32, "invalid observed PID")
        # SYNCHRONIZE and PROCESS_QUERY_LIMITED_INFORMATION. No inherited handles.
        handle = self.api.OpenProcess(0x100000 | 0x1000, False, pid)
        require(handle, "process handle unavailable")
        try:
            require(self.api.WaitForSingleObject(handle, 0) == 258, "process not live")
            times = [ctypes.c_uint64() for _ in range(4)]
            require(self.api.GetProcessTimes(handle, *(ctypes.byref(t) for t in times))
                    and times[0].value > 0, "OS process start unavailable")
            counters = ProcessMemoryCounters()
            if memory:
                counters.cb = ctypes.sizeof(counters)
                require(self.api.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)
                        and counters.working_set > 0, "RSS unavailable")
            require(self.api.WaitForSingleObject(handle, 0) == 258, "process exited during observation")
            birth = hashlib.sha256(encoded(["win32", pid, times[0].value])).hexdigest()
            return birth, int(counters.working_set)
        finally:
            require(self.api.CloseHandle(handle), "process handle close failed")


class ProcessObserver:
    """Read a start identity before and after RSS to detect reuse during sampling."""

    def __init__(self) -> None:
        require(sys.platform in ("darwin", "linux", "win32"), "OS observer profile unsupported")
        if sys.platform == "win32":
            self.windows = WindowsObserver()
        elif sys.platform == "darwin":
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

    def birth(self, pid: int) -> str:
        if sys.platform == "win32":
            return self.windows.read(pid, memory=False)[0]
        if sys.platform == "darwin":
            info = BsdInfo()
            size = ctypes.sizeof(info)
            # Capture errno immediately from this one original probe. No retry,
            # PID scan, process name/environment or raw start identity is emitted.
            ctypes.set_errno(0)
            returned = self.lib.proc_pidinfo(pid, 3, 0, ctypes.byref(info), size)
            error_number = ctypes.get_errno()
            if returned != size or info.words[3] != pid or info.start_seconds <= 0:
                error = ValueError("OS process start unavailable")
                vars(error)["darwin_birth_failure"] = {
                    "schema": "cigar.darwin-birth-failure.v1", "pid": pid, "errno": error_number,
                    "returned_bytes": returned, "expected_bytes": size, "pid_matches": info.words[3] == pid,
                    "start_time_present": info.start_seconds > 0, "observed_ns": str(time.monotonic_ns()),
                }
                raise error
            return hashlib.sha256(encoded(["darwin", pid, info.start_seconds, info.start_microseconds])).hexdigest()
        try:
            data = Path(f"/proc/{pid}/stat").read_text()
        except FileNotFoundError as error:
            raise ValueError("OS process start unavailable") from error
        require(len(data) <= 8192, "unbounded process stat")
        return linux_birth(data, self.boot_id, pid)

    def sample(self, pid: int) -> dict[str, int | str]:
        require(type(pid) is int and pid > 0, "invalid observed PID")
        if sys.platform == "win32":
            birth, rss = self.windows.read(pid, memory=True)
            return {"pid": pid, "birth_id": birth, "rss_bytes": rss}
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
        require(rss > 0 and birth == self.birth(pid), "process changed during RSS sample")
        return {"pid": pid, "birth_id": birth, "rss_bytes": rss}
