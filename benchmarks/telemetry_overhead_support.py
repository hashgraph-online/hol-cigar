"""Bounded public-fixture receipts; no SDK imports or qualification claims."""

from __future__ import annotations

import hashlib
import json
import os
import selectors
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

MAX_RECEIPT = 4 * 1024 * 1024


def require(value, reason="OverheadContract"):
    if not value:
        raise ValueError(reason)


def tick(value):
    if type(value) is str:
        require(value.isascii() and value.isdigit() and 1 <= len(value) <= 20 and str(int(value)) == value)
        value = int(value)
    require(type(value) is int and 0 <= value < 2**64)
    return value


def receipt_numbers(value, key=""):
    if key.endswith("_ns") and value is not None:
        if type(value) is list:
            return [str(tick(item)) for item in value]
        return str(tick(value))
    if type(value) is dict:
        return {name: receipt_numbers(child, name) for name, child in value.items()}
    if type(value) is list:
        return [receipt_numbers(child) for child in value]
    return value


def encoded(value):
    return (json.dumps(receipt_numbers(value), allow_nan=False, sort_keys=True, separators=(",", ":")) + "\n").encode()


def identity(info):
    return [
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
        info.st_uid,
        info.st_mode,
        info.st_nlink,
    ]


def strict_pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, "OverheadDuplicateJsonKey")
        result[key] = value
    return result


def strict_constant(_value):
    raise ValueError("OverheadNonfiniteJson")


def json_depth(value, depth=0):
    require(depth <= 16)
    if type(value) is dict:
        for child in value.values():
            json_depth(child, depth + 1)
    elif type(value) is list:
        require(len(value) <= 20_000)
        for child in value:
            json_depth(child, depth + 1)


class SnapshotRace(ValueError):
    pass


def _snapshot_join(left, right, mutable_snapshot):
    if identity(left) != identity(right):
        if mutable_snapshot:
            raise SnapshotRace("OverheadSnapshotReplaced")
        raise ValueError("OverheadInputChanged")


def _read_json(path, limit, mutable_snapshot):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= limit)
    # NONBLOCK prevents an intervening FIFO replacement from blocking before
    # the opened-FD type check. It does not change regular-file read semantics.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        opened = os.fstat(fd)
        require(stat.S_ISREG(opened.st_mode) and 0 <= opened.st_size <= limit)
        _snapshot_join(before, opened, mutable_snapshot)
        chunks, count = [], 0
        while True:
            body = os.read(fd, min(65536, limit + 1 - count))
            if not body:
                break
            chunks.append(body)
            count += len(body)
            require(count <= limit)
        after = os.fstat(fd)
        require(stat.S_ISREG(after.st_mode) and 0 <= after.st_size <= limit)
        _snapshot_join(opened, after, mutable_snapshot)
        lexical = path.lstat()
        require(stat.S_ISREG(lexical.st_mode) and 0 <= lexical.st_size <= limit)
        _snapshot_join(opened, lexical, mutable_snapshot)
    finally:
        os.close(fd)
    value = json.loads(b"".join(chunks), object_pairs_hook=strict_pairs, parse_constant=strict_constant)
    json_depth(value)
    return value


def read_json(path, limit=MAX_RECEIPT, *, mutable_snapshot=False):
    # Only the explicitly mutable aggregate role retries a complete FD read.
    for attempt in range(3 if mutable_snapshot else 1):
        try:
            return _read_json(path, limit, mutable_snapshot)
        except SnapshotRace:
            if not mutable_snapshot or attempt == 2:
                raise
    raise ValueError("OverheadSnapshotUnavailable")


def publish(path, value, *, replace=False, limit=MAX_RECEIPT):
    """Exclusive records; only explicitly bounded latest aggregate may replace."""
    path = Path(path)
    body = encoded(value)
    require(len(body) <= limit)
    target = path.with_name(path.name + ".pending") if replace else path
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(body)
        while view:
            n = os.write(fd, view)
            require(n > 0)
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    if replace:
        os.replace(target, path)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    return {"path": str(path), "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def authenticate(pin, budget=None):
    path = Path(pin["path"])
    if budget:
        budget.check()
    before = path.lstat()
    require(
        stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= 512 * 1024 * 1024 and before.st_size == pin["bytes"]
    )
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        require(identity(before) == identity(os.fstat(fd)))
        while body := os.read(fd, 1024 * 1024):
            if budget:
                budget.check()
            h.update(body)
        require(identity(before) == identity(os.fstat(fd)) == identity(path.lstat()))
    finally:
        os.close(fd)
    require(h.hexdigest() == pin["sha256"])
    return {"pin": pin, "identity": identity(before)}


def same_prepost(pins, initial, budget=None):
    final = [authenticate(pin, budget) for pin in pins]
    require(final == initial, "OverheadInputChanged")
    return final


class Budget:
    """One original work end and one immutable first-observed failure allowance."""

    def __init__(self, start_ns, end_ns, first_failure=None):
        require(type(start_ns) is int and type(end_ns) is int and 0 <= start_ns < end_ns < 2**64)
        self.start_ns, self.end_ns = start_ns, end_ns
        self.first = None
        self._winner = {}
        self.first_failure = first_failure

    def fail(self, error):
        now = time.monotonic_ns()
        candidate = {
            "observed_ns": now,
            "error_type": type(error).__name__,
            "work_end_ns": self.end_ns,
            "failure_end_ns": min(now, self.end_ns) + 5_000_000_000,
        }
        winner = self._winner.setdefault("first", candidate)
        self.first = winner
        if winner is candidate:
            signal.setitimer(signal.ITIMER_REAL, max(0.000001, (self.limit() - time.monotonic_ns()) / 1e9))
            if self.first_failure is not None:
                try:
                    candidate["failure_end_ns"] = self.first_failure(candidate["failure_end_ns"])
                except BaseException as secondary:
                    candidate["ledger_error_type"] = type(secondary).__name__
                    candidate["failure_end_ns"] = min(candidate["failure_end_ns"], time.monotonic_ns())
            signal.setitimer(signal.ITIMER_REAL, max(0.000001, (self.limit() - time.monotonic_ns()) / 1e9))
        return winner

    def adopt(self, first):
        require(self.first is None and type(first) is dict)
        limit = tick(first["failure_end_ns"])
        require(limit <= self.end_ns + 5_000_000_000)
        self._winner["first"] = {**first, "failure_end_ns": limit}
        self.first = self._winner["first"]
        signal.setitimer(signal.ITIMER_REAL, max(0.000001, (limit - time.monotonic_ns()) / 1e9))

    def limit(self):
        return self.first["failure_end_ns"] if self.first else self.end_ns

    def check(self):
        if time.monotonic_ns() >= self.limit():
            raise TimeoutError("OverheadOriginalDeadline")

    def seconds(self, maximum=None):
        self.check()
        value = (self.limit() - time.monotonic_ns()) / 1e9
        return max(0, min(value, maximum)) if maximum is not None else max(0, value)

    def alarm(self, *_):
        error = TimeoutError("OverheadOriginalDeadline")
        self.fail(error)
        signal.setitimer(signal.ITIMER_REAL, max(0.000001, (self.limit() - time.monotonic_ns()) / 1e9))
        raise error


def own_identity(pid=None, *, end_ns=None):
    from cigar_sdk.native_process import observe

    pid = os.getpid() if pid is None else pid
    end = min(time.monotonic() + 1, end_ns / 1e9 if end_ns is not None else time.monotonic() + 1)
    observed = observe(pid, original_deadline=end)
    return {
        **observed,
        "group": os.getpgid(pid),
        "session": os.getsid(pid),
        "uid": os.getuid(),
        "observed_ns": time.monotonic_ns(),
    }


def overlap(blocked_ns, intervals, observed_still_flight_ns):
    """Only same-language monotonic domain; a whole successful call after block."""
    blocked_ns, observed_still_flight_ns = tick(blocked_ns), tick(observed_still_flight_ns)
    for row in intervals:
        require(type(row) is dict and row["status"] in ("ok", "error", "harness_error"))
        began, ended = tick(row["begin_ns"]), tick(row["end_ns"])
        require(began <= ended)
        if row["status"] == "ok" and blocked_ns <= began < ended <= observed_still_flight_ns:
            return True
    return False


def settle_receipt(mode, before, after, closed, has_overlap):
    require(mode in ("disabled", "healthy", "outage"))
    require(type(has_overlap) is bool)
    if mode == "disabled":
        return before is None and after is None and closed is None and not has_overlap
    require(type(before) is dict and type(after) is dict and type(closed) is dict)
    require(type(has_overlap) is bool)
    for row in (before, after, closed):
        require(type(row["in_flight"]) is int and row["in_flight"] >= 0)
        require(type(row["cleanup_complete"]) is bool)
        require(type(row["submitted"]) is int and row["submitted"] >= 0)
        require(type(row["buffer"]["queued"]) is int and row["buffer"]["queued"] >= 0)
    base = before["state"] == "ready" and before["in_flight"] == 0 and before["buffer"]["queued"] == 0
    ended = closed["cleanup_complete"] and closed["in_flight"] == 0
    if mode == "healthy":
        return base and ended and after["state"] == "ready" and after["submitted"] > before["submitted"]
    return base and ended and after["state"] == "failed" and after["reason"] == "timeout" and has_overlap


def native_processes(pids, budget):
    """Whole owned PGID metadata, with known births around RSS; no global census."""
    from cigar_sdk.native_process import ProcessObserver

    require(sys.platform == "darwin", "OverheadRssObserverPlatformNotAdmitted")
    require(len(pids) <= 48 and all(type(pid) is int and pid > 0 for pid in pids))
    observer = ProcessObserver()
    births = {}
    for pid in pids:
        try:
            births[pid] = observer.birth(pid)
        except OSError, ValueError:
            births[pid] = None  # Exited or unobservable, never fabricate zero RSS.
    process = subprocess.Popen(
        ["/bin/ps", "-g", str(os.getpgrp()), "-o", "pid=,ppid=,pgid=,rss="],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    observed_pid = process.pid
    selector = selectors.DefaultSelector()
    buffers = [bytearray(), bytearray()]
    deadline = min(budget.limit(), time.monotonic_ns() + 1_000_000_000)
    try:
        for index, stream in enumerate((process.stdout, process.stderr)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, index)
        while selector.get_map() or process.poll() is None:
            budget.check()
            require(time.monotonic_ns() < deadline, "OverheadSamplerDeadline")
            for key, _ in selector.select(min(0.01, max(0, (deadline - time.monotonic_ns()) / 1e9))):
                body = os.read(key.fileobj.fileno(), 4096)
                if not body:
                    selector.unregister(key.fileobj)
                    continue
                require(len(buffers[key.data]) + len(body) <= (32768 if key.data == 0 else 4096))
                buffers[key.data].extend(body)
        stdout, stderr = bytes(buffers[0]), bytes(buffers[1])
        require(not stderr and process.returncode in (0, 1))
    except BaseException as error:
        budget.fail(error)
        raise
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=budget.seconds())
        selector.close()
        process.stdout.close()
        process.stderr.close()
    rows = []
    for line in stdout.decode("ascii", "strict").splitlines():
        fields = line.split()
        require(len(fields) == 4)
        pid, ppid, group, rss = map(int, fields)
        require(pid > 0 and group == os.getpgrp() and rss >= 0 and len(rows) < 64)
        if pid == observed_pid:
            rows.append({"pid": pid, "role": "reaped-sampler-helper", "rss_kib": rss, "returncode": process.returncode})
            continue
        try:
            after = observer.birth(pid)
        except OSError, ValueError:
            after = None
        before = births.get(pid)
        rows.append(
            {
                "pid": pid,
                "ppid": ppid,
                "group": group,
                "rss_kib": rss,
                "birth_before": before,
                "birth_after": after,
                "birth_joined": before is not None and before == after,
                "role": "owned-group-member; newly discovered members need boundary provenance",
            }
        )
    seen = {row["pid"] for row in rows if row["role"] != "reaped-sampler-helper"}
    missing = sorted(set(pids) - seen)
    complete = not missing and all(row.get("birth_joined", True) for row in rows)
    return {
        "resource_sample_complete": complete,
        "missing_known_pids": missing,
        "unknown_or_changed_birth_pids": [row["pid"] for row in rows if row.get("birth_joined") is False],
        "observed_ns": time.monotonic_ns(),
        "group": os.getpgrp(),
        "rows": rows,
        "sampler_pid": observed_pid,
        "sampler_returncode": process.returncode,
        "scope": "complete current owned PGID snapshot only; separate sessions not surveyed",
    }
