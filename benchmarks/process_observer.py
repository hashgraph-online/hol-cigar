"""Lightweight unchanged OS birth/RSS primitives; no workload or SDK imports."""

import ctypes
import hashlib
import json
import re
import sys
from pathlib import Path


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
            self.boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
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
        data = Path(f"/proc/{pid}/stat").read_text()
        require(len(data) <= 8192, "unbounded process stat")
        return linux_birth(data, self.boot_id, pid)

    def sample(self, pid: int) -> dict[str, int | str]:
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
        require(rss > 0 and birth == self.birth(pid), "process changed during RSS sample")
        return {"pid": pid, "birth_id": birth, "rss_bytes": rss}
