"""Known capture drops, uncertain hooks and primary results remain separate."""

import json
import os
import threading
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import pytest

from cigar_sdk.broker import LocalBrokerConnection, LocalBrokerError, LocalContextBroker, LocalContextClient
from cigar_sdk.telemetry import LocalTelemetryBuffer, OpenTelemetryBridge

OBSERVATION = {
    "operation": "compile",
    "outcome": "ok",
    "dispatch": "completed",
    "total_ms": 1,
    "queue_us": 2,
    "service_us": 3,
    "pending": 0,
}
MAX = 2**53 - 1


class FailedAppend(deque):
    def __init__(self, events=(), *, after=False):
        super().__init__(events)
        self.after = after
        self.attempts = 0

    def append(self, value):
        self.attempts += 1
        if self.after:
            super().append(value)
        raise MemoryError("PRIVATE_DOCUMENT_CREDENTIAL")


@pytest.mark.parametrize("after", [False, True])
def test_known_capture_fault_rolls_back_keeps_old_events_counts_and_opens_permanent_circuit(after):
    buffer = LocalTelemetryBuffer(3)
    buffer.record(**OBSERVATION)
    queue = FailedAppend(buffer._events, after=after)
    buffer._events = queue
    buffer.record(**OBSERVATION)
    for _ in range(1000):
        buffer.record(**OBSERVATION)
    assert queue.attempts == 1
    assert buffer.diagnostics() == {
        "schema": "cigar.telemetry-buffer.v1",
        "capacity": 3,
        "queued": 1,
        "observed": 1002,
        "dropped": 1001,
    }
    assert buffer.capture_diagnostics() == {
        "schema": "cigar.telemetry-capture.v1",
        "circuit_open": True,
        "capture_failures": 1,
    }
    batch = buffer.drain()
    assert [event["sequence"] for event in batch["events"]] == [1]
    assert "PRIVATE" not in json.dumps([batch, buffer.capture_diagnostics()])


def test_invalid_full_and_sequence_exhausted_are_drops_without_capture_fault():
    buffer = LocalTelemetryBuffer(1)
    buffer.record(**(OBSERVATION | {"pending": 129}))
    buffer.record(**OBSERVATION)
    buffer.record(**OBSERVATION)
    assert buffer.diagnostics()["dropped"] == 2
    assert buffer.capture_diagnostics()["circuit_open"] is False
    assert buffer.drain()["events"][0]["sequence"] == 2
    buffer._sequence = MAX - 1
    buffer.record(**OBSERVATION)
    buffer.record(**OBSERVATION)
    buffer._dropped = MAX
    buffer.record(**OBSERVATION)
    assert buffer.diagnostics()["observed"] == buffer.diagnostics()["dropped"] == MAX
    assert buffer.drain()["events"][0]["sequence"] == MAX
    assert buffer.capture_diagnostics()["capture_failures"] == 0


def test_concurrent_records_after_capture_failure_conserve_observations_and_do_not_retry_append():
    buffer = LocalTelemetryBuffer(1024)
    queue = FailedAppend()
    buffer._events = queue
    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(lambda _: buffer.record(**OBSERVATION), range(2000)))
    assert queue.attempts == 1
    assert buffer.diagnostics()["observed"] == buffer.diagnostics()["dropped"] == 2000
    assert buffer.drain()["events"] == []


@pytest.mark.parametrize("after", [False, True])
def test_hook_escaped_fault_is_uncertain_not_a_guessed_buffer_drop_and_future_capture_is_suppressed(after):
    buffer = LocalTelemetryBuffer()
    client = LocalContextClient(LocalBrokerConnection(1, "a" * 64, "b" * 64), telemetry=buffer)
    cancelled = threading.Event()
    cancelled.set()
    original = LocalTelemetryBuffer.record
    attempts = []

    def fail(self, **fields):
        attempts.append(1)
        if after:
            original(self, **fields)
        raise RuntimeError("PRIVATE_QUERY_CREDENTIAL")

    with patch.object(LocalTelemetryBuffer, "record", fail):
        for _ in range(2):
            with pytest.raises(LocalBrokerError, match="Cancelled") as error:
                client.compile({"query": "PRIVATE_QUERY"}, cancel_event=cancelled)
            assert error.value.dispatched is False
    assert attempts == [1]
    assert client.telemetry_diagnostics() == {
        "schema": "cigar.client-telemetry.v1",
        "enabled": True,
        "hook_circuit_open": True,
        "unconfirmed_captures": 1,
        "suppressed": 1,
    }
    batch = buffer.drain()
    assert len(batch["events"]) == int(after) and batch["dropped"] == 0
    assert client.diagnostics()["pending"] == 0
    assert "PRIVATE" not in json.dumps([batch, client.telemetry_diagnostics()])


def test_capture_and_client_telemetry_diagnostics_fork_guards_precede_inherited_locks():
    buffer = LocalTelemetryBuffer()
    client = LocalContextClient(LocalBrokerConnection(1, "a" * 64, "b" * 64), telemetry=buffer)
    with buffer._lock, client._diagnostic_lock, patch("os.getpid", return_value=-1):
        with pytest.raises(ValueError, match="ForkedTelemetryBuffer"):
            buffer.capture_diagnostics()
        with pytest.raises(LocalBrokerError, match="ForkedProcess"):
            client.telemetry_diagnostics()


def test_fault_drops_reach_meter_without_partial_operation_or_retry():
    buffer = LocalTelemetryBuffer()
    buffer._events = FailedAppend()
    buffer.record(**OBSERVATION)
    buffer.record(**OBSERVATION)
    metrics = {}

    class Instrument:
        def __init__(self, name):
            self.name = name

        def add(self, value, attributes=None):
            metrics[self.name] = metrics.get(self.name, 0) + value

        def record(self, value, attributes=None):
            raise AssertionError("no operation event may be published")

    class Meter:
        def create_counter(self, name, **options):
            return Instrument(name)

        def create_histogram(self, name, **options):
            return Instrument(name)

    bridge = OpenTelemetryBridge(Meter())
    assert bridge.record_batch(buffer.drain())["partial"] == 0
    assert metrics == {"cigar.client.telemetry.dropped": 2}
    bridge.record_batch(buffer.drain())
    assert metrics == {"cigar.client.telemetry.dropped": 2}


def test_native_success_and_cancellation_survive_internal_and_hook_capture_faults():
    with LocalContextBroker("capture-fault", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
        for internal in (True, False):
            buffer = LocalTelemetryBuffer()
            if internal:
                buffer._events = FailedAppend()
            client = LocalContextClient(
                broker.grant({"id": "capture-" + str(internal), "allowed_sources": [], "policy_revision": "one"}),
                telemetry=buffer,
            )
            if internal:
                assert client.capabilities()
                assert client.capabilities()
                assert buffer.diagnostics()["dropped"] == 2
                assert client.telemetry_diagnostics()["unconfirmed_captures"] == 0
            else:
                with patch.object(LocalTelemetryBuffer, "record", side_effect=MemoryError("PRIVATE")) as faulty:
                    assert client.capabilities()
                    assert client.capabilities()
                    assert faulty.call_count == 1
                assert client.telemetry_diagnostics()["unconfirmed_captures"] == 1
                assert client.telemetry_diagnostics()["suppressed"] == 1
            cancelled = threading.Event()
            cancelled.set()
            with pytest.raises(LocalBrokerError, match="Cancelled") as error:
                client.compile({"query": "PRIVATE"}, cancel_event=cancelled)
            assert error.value.dispatched is False
            assert client.diagnostics()["pending"] == 0


def test_mutation_ack_and_exact_pending_proposal_survive_hook_fault_without_retry():
    with LocalContextBroker("capture-mutation", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
        buffer = LocalTelemetryBuffer()
        client = LocalContextClient(
            broker.grant(
                {"id": "author", "allowed_sources": ["docs"], "writable_sources": ["docs"], "policy_revision": "one"}
            ),
            telemetry=buffer,
        )
        expected = broker.source_revision("docs")
        documents = [{"id": "doc", "source": "docs", "text": "synthetic proposal"}]
        with patch.object(LocalTelemetryBuffer, "record", side_effect=MemoryError("PRIVATE")) as faulty:
            status = client.propose_source("once", "docs", expected, documents)
            assert status["outcome"]["status"] == "pending"
            assert broker.proposal(status["proposal_id"])["documents"] == [dict(documents[0], start_line=1)]
            assert client.proposal_status("once") == status
            assert faulty.call_count == 1
        assert broker.source_revision("docs") == expected  # Proposal is not admitted evidence.
        assert client.telemetry_diagnostics()["unconfirmed_captures"] == 1
        assert client.telemetry_diagnostics()["suppressed"] == 1


def test_disabled_telemetry_reports_fixed_zero_state_and_no_buffer():
    client = LocalContextClient(LocalBrokerConnection(1, "a" * 64, "b" * 64))
    assert client.telemetry_diagnostics() == {
        "schema": "cigar.client-telemetry.v1",
        "enabled": False,
        "hook_circuit_open": False,
        "unconfirmed_captures": 0,
        "suppressed": 0,
    }
