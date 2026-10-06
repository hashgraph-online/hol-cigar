"""Deterministic channel barriers; synthetic owned process, no native worker."""

from __future__ import annotations

import io
import json
import queue
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest

from cigar_sdk import LocalBrokerConnection, LocalBrokerError, LocalContextBroker, LocalContextClient
from cigar_sdk.context import _WorkerChannel


class Process:
    def __init__(self, release: threading.Event) -> None:
        self.stdin = io.BytesIO()
        self.stdout = io.BytesIO()
        self.release = release
        self.returncode = None

    def kill(self) -> None:
        self.returncode = -9
        self.release.set()

    def wait(self, timeout=None):
        return self.returncode

    def poll(self):
        return self.returncode


@pytest.mark.parametrize("transfer_started", [False, True])
def test_shutdown_wakes_admitted_call_with_exact_transfer_witness(transfer_started):
    release = threading.Event()
    admitted = threading.Event()
    process = Process(release)
    broker = object.__new__(LocalContextBroker)
    original_loop = _WorkerChannel._exchange_loop

    def exchange(channel):
        if transfer_started:

            def read(_limit):
                admitted.set()
                assert release.wait(2)
                return b""

            process.stdout.readline = read
            original_loop(channel)
        else:
            # A job is admitted while its I/O owner has not started transfer.
            assert release.wait(2)
            original_loop(channel)

    with (
        patch("cigar_sdk.context.resolve_local_worker", return_value=Path("/synthetic-worker")),
        patch("cigar_sdk.context.subprocess.Popen", return_value=process),
        patch.object(_WorkerChannel, "_exchange_loop", exchange),
    ):
        _WorkerChannel.__init__(broker, "/synthetic-worker", 3, ())
    original_put = broker._jobs.put_nowait

    def put(job):
        original_put(job)
        if job is not None and not transfer_started:
            admitted.set()

    with patch.object(broker._jobs, "put_nowait", side_effect=put), ThreadPoolExecutor(3) as executor:
        call = executor.submit(broker.source_revision, "docs")
        assert admitted.wait(2)
        closes = [executor.submit(broker.close) for _ in range(2)]
        with pytest.raises(LocalBrokerError) as caught:
            call.result(timeout=2)
        assert caught.value.code == "Closed"
        assert caught.value.dispatched is (None if transfer_started else False)
        for close in closes:
            close.result(timeout=2)
    assert broker.cleanup_complete
    with pytest.raises(LocalBrokerError) as closed:
        broker.source_revision("docs")
    assert closed.value.code == "Closed" and closed.value.dispatched is False


def test_authentication_boundary_cancellation_never_transfers_command():
    cancel = threading.Event()
    client = LocalContextClient(LocalBrokerConnection(12345, "e" * 64, "a" * 64), max_pending=1)
    with (
        patch("cigar_sdk.broker.socket.socket"),
        patch("cigar_sdk.broker._connect"),
        patch.object(client, "_authenticate", side_effect=lambda *_: cancel.set()),
        patch("cigar_sdk.broker._send") as send,
        pytest.raises(LocalBrokerError) as caught,
    ):
        client.source_revision("docs", cancel_event=cancel)
    send.assert_not_called()
    assert caught.value.code == "Cancelled" and caught.value.dispatched is False
    assert client.diagnostics()["pending"] == 0


def test_authentication_boundary_expiry_never_transfers_command():
    client = LocalContextClient(LocalBrokerConnection(12345, "e" * 64, "a" * 64))
    clock = 0

    def authenticate(*_args):
        nonlocal clock
        clock = 31

    with (
        patch("cigar_sdk.broker.socket.socket"),
        patch("cigar_sdk.broker.time.monotonic", side_effect=lambda: clock),
        patch.object(client, "_authenticate", side_effect=authenticate),
        patch("cigar_sdk.broker._send") as send,
        pytest.raises(LocalBrokerError) as caught,
    ):
        client.source_revision("docs")
    send.assert_not_called()
    assert caught.value.code == "Timeout" and caught.value.dispatched is False
    assert client.diagnostics()["pending"] == 0


@pytest.mark.parametrize("cleanup_fails", [False, True])
def test_scoped_cleanup_uses_uncancelled_deadline_and_preserves_body_error(cleanup_fails):
    client = LocalContextClient(LocalBrokerConnection(12345, "e" * 64, "a" * 64), timeout=60)
    cancel = threading.Event()
    primary = RuntimeError("application failure")
    with (
        patch.object(client, "compile", return_value={"ticket": "fixture-ticket"}) as compile_call,
        patch.object(
            client, "forget_ticket", side_effect=LocalBrokerError("Expired") if cleanup_fails else None
        ) as forget,
        pytest.raises(RuntimeError) as caught,
    ):
        with client.scoped_context({"query": "fixture"}, timeout=1, cancel_event=cancel):
            cancel.set()
            raise primary
    assert caught.value is primary
    compile_call.assert_called_once_with({"query": "fixture"}, timeout=1, cancel_event=cancel)
    forget.assert_called_once_with("fixture-ticket", timeout=30)
    assert client.diagnostics()["cleanup_failures"] == int(cleanup_fails)


def test_completed_queued_reply_wins_over_shutdown_before_consumption():
    release = threading.Event()
    ready = threading.Event()
    consume = threading.Event()
    process = Process(release)
    broker = object.__new__(LocalContextBroker)
    loop = _WorkerChannel._exchange_loop

    def exchange(channel):
        assert release.wait(2)
        loop(channel)

    with (
        patch("cigar_sdk.context.resolve_local_worker", return_value=Path("/synthetic-worker")),
        patch("cigar_sdk.context.subprocess.Popen", return_value=process),
        patch.object(_WorkerChannel, "_exchange_loop", exchange),
    ):
        _WorkerChannel.__init__(broker, "/synthetic-worker", 3, ())
    original_get = queue.Queue.get
    original_put = broker._jobs.put_nowait

    def put(job):
        if job is None:
            return original_put(job)
        frame, response = job
        response.put_nowait(
            json.dumps(
                {
                    "protocol": "cigar.context-broker.v1",
                    "id": json.loads(frame)["id"],
                    "timing": {"queue_us": 0, "service_us": 0},
                    "outcome": {"status": "ok", "result": {"epoch": "e" * 64, "version": "0"}},
                }
            ).encode()
            + b"\n"
        )

    def get(value, *args, **kwargs):
        if value is broker._response:
            ready.set()
            assert consume.wait(2)
        return original_get(value, *args, **kwargs)

    with (
        patch.object(broker._jobs, "put_nowait", side_effect=put),
        patch.object(queue.Queue, "get", get),
        ThreadPoolExecutor(1) as executor,
    ):
        result = executor.submit(broker.source_revision, "docs")
        assert ready.wait(2)
        broker.close()
        consume.set()
        assert result.result(timeout=2) == {"epoch": "e" * 64, "version": "0"}
    assert broker.cleanup_complete
