"""Exercise OS parsers using only synthetic records, with no process discovery."""

from __future__ import annotations

import ctypes
import hashlib
import io
import struct
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from cigar_sdk import native_process as native

BOOT = "10101010-1010-1010-1010-101010101010"
PID = 1234


def test_linux_stat_handles_parentheses_and_rejects_invalid_samples():
    record = "1234 (synthetic) (worker)) R " + "0 " * 18 + "150 999"
    expected = hashlib.sha256(native.encoded(["linux", BOOT, PID, "150"])).hexdigest()
    assert native.linux_birth(record, BOOT, PID) == expected
    for text in ("", "1234 (foo) R", record.replace("150", "NA"), record.replace("1234", "11")):
        with pytest.raises(ValueError):
            native.linux_birth(text, BOOT, PID)


@pytest.fixture
def binary(tmp_path):
    path = tmp_path.resolve() / "synthetic"
    path.write_bytes(b"native-observer-fixture")
    return path


@pytest.fixture
def linux(monkeypatch, binary):
    proc = f"/proc/{PID}"
    files = {
        "/proc/sys/kernel/random/boot_id": (BOOT + "\n").encode(),
        proc + "/stat": b"1234 (process) R " + b"0 " * 18 + b"57",
        proc + "/cmdline": b"synthetic\x00--graph\x00",
    }
    original = Path.open

    def open_file(self, *args, **kwargs):
        if self.as_posix().startswith("/proc/"):
            return io.BytesIO(files[self.as_posix()])
        return original(self, *args, **kwargs)

    readlink = native.os.readlink
    monkeypatch.setattr(native.sys, "platform", "linux")
    monkeypatch.setattr(Path, "open", open_file)
    monkeypatch.setattr(
        native.os, "readlink", lambda path, *a, **kw: str(binary) if path == proc + "/exe" else readlink(path, *a, **kw)
    )
    return files


@pytest.mark.skipif(not hasattr(native.os, "O_NOFOLLOW"), reason="requires POSIX file descriptors")
def test_linux_observation_binds_one_process(linux, binary, monkeypatch):
    result = native.observe(PID)
    assert result["pid"] == PID and result["boot"] == BOOT
    assert result["argv"] == ["synthetic", "--graph"]
    assert result["executable"] == native.executable_hash(binary)
    assert int(result["monotonic_ns"]) <= int(result["monotonic_end_ns"])
    calls = iter(("first", "second"))
    monkeypatch.setattr(native.ProcessObserver, "birth", lambda *_: next(calls))
    with pytest.raises(ValueError, match="ProcessObservationDrift"):
        native.observe(PID)


def test_linux_observer_refuses_invalid_frames(linux):
    for payload in (b"", b"not terminated", b"x" * 8193 + b"\x00", b"x\x00" * 33, b"hidden\narg\x00"):
        linux[f"/proc/{PID}/cmdline"] = payload
        with pytest.raises(ValueError):
            native.command(PID)
    linux[f"/proc/{PID}/stat"] = b"0" * 8193
    with pytest.raises(ValueError, match="unbounded"):
        native.ProcessObserver().birth(PID)
    linux["/proc/sys/kernel/random/boot_id"] = b"missing\n"
    with pytest.raises(ValueError, match="boot identity"):
        native.ProcessObserver()


@pytest.fixture
def darwin(monkeypatch, binary):
    fixture = SimpleNamespace(command=struct.pack("=i", 2) + b"/test/program\x00\x00test\x00--graph\x00unused\x00")

    def pidinfo(pid, flavor, argument, address, size):
        info = address._obj
        info.words[3] = pid
        info.start_seconds = 1000
        info.start_microseconds = 45
        return size

    def procpath(pid, output, size):
        output.value = bytes(binary)
        return len(output.value)

    def put(output, size, data):
        output.raw = data
        size._obj.value = len(data)
        return 0

    library = SimpleNamespace(
        proc_pidinfo=Mock(side_effect=pidinfo),
        proc_pidpath=Mock(side_effect=procpath),
        sysctl=Mock(side_effect=lambda _mib, _n, out, size, *_: put(out, size, fixture.command)),
        sysctlbyname=Mock(side_effect=lambda name, out, size, *_: put(out, size, BOOT.encode() + b"\0")),
    )
    monkeypatch.setattr(native.sys, "platform", "darwin")
    monkeypatch.setattr(ctypes, "CDLL", lambda *_args, **_kwargs: library)
    return fixture


@pytest.mark.skipif(not hasattr(native.os, "O_NOFOLLOW"), reason="requires POSIX file descriptors")
def test_darwin_observation_reads_only_argc_and_checks_identity(darwin, binary):
    result = native.observe(PID)
    assert result["argv"] == ["test", "--graph"]
    assert result["boot"] == BOOT
    assert result["executable"]["path"] == str(binary)
    assert result["birth"] == hashlib.sha256(native.encoded(["darwin", PID, 1000, 45])).hexdigest()


def test_darwin_rejects_missing_or_unbounded_fields(darwin):
    for data in (
        struct.pack("=i", 0) + b"x",
        struct.pack("=i", 33) + b"x",
        struct.pack("=i", 1) + b"no-path-end",
        struct.pack("=i", 1) + b"bin\x00unfinished",
    ):
        darwin.command = data
        with pytest.raises(ValueError):
            native.command(PID)


def test_unsupported_profile_and_invalid_pids_fail_before_os_reads(monkeypatch):
    monkeypatch.setattr(native.sys, "platform", "unsupported")
    for fn in (native.command, native.executable, native.observe):
        for pid in (True, 0, -1, 2**31):
            with pytest.raises(ValueError, match="OriginalPidRequired"):
                fn(pid)
        with pytest.raises(ValueError, match=r"unsupported|Unsupported"):
            fn(PID)
