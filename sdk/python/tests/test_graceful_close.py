"""Synthetic owned channels: no native worker or closed-store qualification."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest

from cigar_sdk import LocalBrokerError, LocalContextBroker
from cigar_sdk.context import _WorkerChannel


class Pipe:
    def __init__(self, process, output=False):
        self.process, self.output, self.closed = process, output, False

    def write(self, frame):
        self.process.send(frame)
        return len(frame)

    def flush(self):
        pass

    def readline(self, _limit):
        return self.process.responses.get(timeout=2)

    def read(self, _count):
        if self.process.ended.is_set() and self.process.responses.empty():
            return b""
        try:
            return self.process.responses.get(timeout=2)
        except queue.Empty:
            if self.process.ended.is_set():
                return b""
            raise

    def close(self):
        if self.output and self.process.mode == "close-error":
            raise OSError("synthetic pipe close error")
        self.closed = True


class Process:
    def __init__(self, mode="ok"):
        self.mode = mode
        self.stdin, self.stdout = Pipe(self), Pipe(self, True)
        self.responses = queue.Queue()
        self.ended = threading.Event()
        self.active_started = threading.Event()
        self.close_started = threading.Event()
        self.returncode = None
        self.frames = []
        self.kills = 0

    def reply(self, request, result):
        self.responses.put(
            json.dumps(
                {
                    "protocol": "cigar.context-broker.v1",
                    "id": request["id"],
                    "outcome": {"status": "ok", "result": result},
                    "timing": {"queue_us": 0, "service_us": 0},
                }
            ).encode()
            + b"\n"
        )

    def send(self, frame):
        request = json.loads(frame)
        self.frames.append(request)
        if request["command"]["op"] != "close":
            self.active_started.set()
            return
        self.close_started.set()
        if self.mode == "missing":
            return
        self.reply(request, True if self.mode == "bad-ack" else None)
        self.responses.put(b"extra\n" if self.mode == "extra" else b"")
        self.returncode = 7 if self.mode == "nonzero" else 0
        self.ended.set()

    def kill(self):
        self.kills += 1
        if self.returncode is None:
            self.returncode = -9
        self.responses.put(b"")
        self.ended.set()

    def wait(self, timeout=None):
        if not self.ended.wait(timeout):
            raise subprocess.TimeoutExpired("synthetic-worker", timeout)
        return self.returncode

    def poll(self):
        return self.returncode


def broker(process, timeout=0.1):
    value = object.__new__(LocalContextBroker)
    with (
        patch("cigar_sdk.context.resolve_local_worker", return_value=Path("/synthetic-worker")),
        patch("cigar_sdk.context.subprocess.Popen", return_value=process),
    ):
        _WorkerChannel.__init__(value, "/synthetic-worker", timeout, ())
    return value


def test_graceful_ack_original_exit_and_stream_join_without_kill():
    process = Process()
    value = broker(process)
    value.close_gracefully(timeout_seconds=1)
    value.close_gracefully(timeout_seconds=1)
    assert [frame["command"] for frame in process.frames] == [{"op": "close"}]
    assert process.kills == 0 and process.returncode == 0
    assert value.cleanup_complete and not value._thread.is_alive()
    assert process.stdin.closed and process.stdout.closed
    with pytest.raises(LocalBrokerError) as caught:
        value.source_revision("docs")
    assert caught.value.code == "Closed" and caught.value.dispatched is False


def test_active_timeout_abort_does_not_deadlock_graceful_drain():
    process = Process()
    value = broker(process)
    with ThreadPoolExecutor(2) as executor:
        active = executor.submit(value.source_revision, "docs")
        assert process.active_started.wait(1)
        graceful = executor.submit(value.close_gracefully, timeout_seconds=1)
        with pytest.raises(LocalBrokerError) as caught:
            active.result(timeout=2)
        assert caught.value.code == "Timeout" and caught.value.dispatched is None
        with pytest.raises(LocalBrokerError) as closed:
            graceful.result(timeout=2)
        assert closed.value.code == "Closed"
    assert all(frame["command"]["op"] != "close" for frame in process.frames)
    assert value.cleanup_complete


@pytest.mark.parametrize("mode", ["bad-ack", "extra", "nonzero", "missing"])
def test_close_failure_is_sticky_never_retries(mode):
    process = Process(mode)
    value = broker(process)
    for _ in range(2):
        with pytest.raises(LocalBrokerError) as caught:
            value.close_gracefully(timeout_seconds=0.2)
        assert caught.value.code in {"Transport", "Timeout"}
        assert caught.value.dispatched is None
    assert len(process.frames) == 1
    assert value.cleanup_complete


@pytest.mark.parametrize("timeout", [True, 0, -1, float("inf"), 61, 10**1000])
def test_invalid_graceful_bound_has_no_effect(timeout):
    process = Process()
    value = broker(process)
    try:
        with pytest.raises(LocalBrokerError) as caught:
            value.close_gracefully(timeout_seconds=timeout)
        assert caught.value.code == "InvalidInput" and caught.value.dispatched is False
        assert not process.frames and not value._closing
    finally:
        value.close()


class ObservedLock:
    def __init__(self):
        self.lock = threading.Lock()
        self.count_lock = threading.Lock()
        self.count = 0
        self.drain_started = threading.Event()

    def acquire(self, *, timeout):
        with self.count_lock:
            self.count += 1
            if self.count == 2:
                self.drain_started.set()
        return self.lock.acquire(timeout=timeout)

    def release(self):
        self.lock.release()


def test_active_reply_wins_coalesced_close_and_new_call_is_undispatched():
    process = Process()
    value = broker(process, timeout=2)
    value._lock = ObservedLock()
    with ThreadPoolExecutor(3) as executor:
        active = executor.submit(value.source_revision, "docs")
        assert process.active_started.wait(1)
        first = executor.submit(value.close_gracefully, timeout_seconds=1)
        assert value._lock.drain_started.wait(1)
        second = executor.submit(value.close_gracefully, timeout_seconds=1)
        with pytest.raises(LocalBrokerError) as caught:
            value.source_revision("queued")
        assert caught.value.code == "Closed" and caught.value.dispatched is False
        revision = {"epoch": "e" * 64, "version": "1"}
        process.reply(process.frames[0], revision)
        assert active.result(timeout=2) == revision
        first.result(timeout=2)
        second.result(timeout=2)
    assert [frame["command"]["op"] for frame in process.frames] == ["source_revision", "close"]
    assert process.kills == 0 and value.cleanup_complete


def test_deadline_consumed_on_lock_acquisition_never_enqueues_close():
    process = Process()
    value = broker(process)
    clock = [0.0]

    class ConsumedLock:
        def acquire(self, *, timeout):
            clock[0] = 1.0
            return True

        def release(self):
            pass

    value._lock = ConsumedLock()
    with patch("cigar_sdk.context.time.monotonic", side_effect=lambda: clock[0]):
        with pytest.raises(LocalBrokerError) as caught:
            value.close_gracefully(timeout_seconds=1)
    assert caught.value.code == "Timeout" and caught.value.dispatched is False
    assert not process.frames and value.cleanup_complete


def test_follower_deadline_does_not_cancel_original_attempt():
    process = Process()
    value = broker(process, timeout=2)
    value._lock = ObservedLock()
    with ThreadPoolExecutor(2) as executor:
        active = executor.submit(value.source_revision, "docs")
        assert process.active_started.wait(1)
        closing = executor.submit(value.close_gracefully, timeout_seconds=1)
        assert value._lock.drain_started.wait(1)
        with pytest.raises(LocalBrokerError) as caught:
            value.close_gracefully(timeout_seconds=0.001)
        assert caught.value.code == "Timeout" and caught.value.dispatched is None
        process.reply(process.frames[0], {"version": "1"})
        active.result(timeout=2)
        closing.result(timeout=2)
    assert [frame["command"]["op"] for frame in process.frames] == ["source_revision", "close"]
    assert process.kills == 0


def test_graceful_cleanup_lock_contention_is_finite_and_primary_preserved():
    process = Process("bad-ack")
    value = broker(process)
    original_lock = value._close_lock

    class HeldCleanupLock:
        def __init__(self):
            self.timeouts = []

        def acquire(self, *, timeout):
            self.timeouts.append(timeout)
            return False

        def release(self):
            raise AssertionError("Unacquired cleanup lock")

    held = HeldCleanupLock()
    value._close_lock = held
    try:
        with pytest.raises(LocalBrokerError) as caught:
            value.close_gracefully(timeout_seconds=1)
        assert caught.value.code == "Transport" and caught.value.dispatched is None
        assert len(held.timeouts) == 1 and 0 <= held.timeouts[0] <= 5
        assert value._grace_cleanup_errors == ["CleanupLockTimeout"]
        assert len(process.frames) == 1
    finally:
        value._close_lock = original_lock
        value.close()


def test_original_pipe_close_failure_cannot_qualify_graceful_success():
    process = Process("close-error")
    value = broker(process)
    with pytest.raises(LocalBrokerError) as caught:
        value.close_gracefully(timeout_seconds=1)
    assert caught.value.code == "Transport" and caught.value.dispatched is None
    assert process.returncode == 0 and not value._thread.is_alive()
    assert value._io_cleanup_errors == ["OSError"] and value._io_streams_closed is False
    assert process.stdout.closed is False
    assert len(process.frames) == 1
    assert value.cleanup_complete is False
    process.mode = "ok"
    value.close()
    assert value.cleanup_complete and process.stdin.closed and process.stdout.closed
    assert not value._thread.is_alive() and process.returncode == 0
    assert len(process.frames) == 1
