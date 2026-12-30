"""Closed vocabulary, bounded ownership transfer and independent SDK interop."""

from __future__ import annotations

import copy
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.resources import Resource

from cigar_sdk.broker import LocalBrokerConnection, LocalBrokerError, LocalContextBroker, LocalContextClient
from cigar_sdk.telemetry import LocalTelemetryBuffer, OpenTelemetryBridge, validate_batch

FIXTURE = json.loads((Path(__file__).parents[2] / "fixtures/telemetry-v1.json").read_text())


def record(buffer, **changes):
    buffer.record(**(FIXTURE["observations"][0] | changes))


def test_shared_golden():
    buffer = LocalTelemetryBuffer(3)
    for observation in FIXTURE["observations"]:
        buffer.record(**observation)
    assert buffer.drain() == FIXTURE["batch"]
    assert validate_batch(FIXTURE["batch"]) == FIXTURE["batch"]
    assert buffer.diagnostics() == {
        "schema": "cigar.telemetry-buffer.v1",
        "capacity": 3,
        "queued": 0,
        "observed": 3,
        "dropped": 0,
    }


def test_drop_new_preserves_order_and_releases_drained_references():
    buffer = LocalTelemetryBuffer(2)
    for _ in range(1000):
        record(buffer)
    assert buffer.diagnostics()["queued"] == 2
    assert buffer.diagnostics()["dropped"] == 998
    first = buffer.drain(1)
    first["events"][0]["operation"] = "not retained"
    record(buffer)
    assert [event["sequence"] for event in buffer.drain()["events"]] == [2, 1001]
    assert not buffer._events


@pytest.mark.parametrize("value", [0, 1025, True, 1.5, None])
def test_capacity_and_drain_bounds(value):
    with pytest.raises(ValueError, match="InvalidTelemetryCapacity"):
        LocalTelemetryBuffer(value)
    with pytest.raises(ValueError, match="InvalidTelemetryBatchLimit"):
        LocalTelemetryBuffer().drain(value)


@pytest.mark.parametrize(
    "changes",
    [
        {"pending": 129},
        {"pending": True},
        {"total_ms": float("nan")},
        {"total_ms": float("inf")},
        {"queue_us": -1},
        {"service_us": 2**53},
        {"dispatch": "private"},
        {"dispatch": []},
    ],
)
def test_invalid_observation_drops_without_private_output(changes):
    buffer = LocalTelemetryBuffer()
    record(buffer, **changes)
    assert buffer.diagnostics()["dropped"] == 1
    assert buffer.drain()["events"] == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("source", "PRIVATE_SOURCE"),
        ("operation", "PRIVATE_QUERY"),
        ("outcome", "PRIVATE_ERROR"),
        ("sequence", 0),
        ("dispatch", "ticket"),
        ("pending", 129),
        ("total_ms", float("nan")),
        ("queue_us", -1),
    ],
)
def test_complete_batch_validated_before_export(field, value):
    batch = copy.deepcopy(FIXTURE["batch"])
    batch["events"][-1][field] = value
    with pytest.raises(ValueError, match="InvalidTelemetryBatch"):
        validate_batch(batch)


def test_batch_limit_duplicate_order_and_copy():
    for batch in [
        FIXTURE["batch"] | {"source": "private"},
        FIXTURE["batch"] | {"dropped": True},
        FIXTURE["batch"] | {"events": FIXTURE["batch"]["events"] * 400},
    ]:
        with pytest.raises(ValueError):
            validate_batch(batch)
    data = validate_batch(FIXTURE["batch"])
    data["events"][0]["operation"] = "changed"
    assert FIXTURE["batch"]["events"][0]["operation"] == "compile"
    duplicate = copy.deepcopy(FIXTURE["batch"])
    duplicate["events"][1]["sequence"] = 1
    with pytest.raises(ValueError):
        validate_batch(duplicate)


def test_multithread_capture_and_drain_preserve_observation_counts():
    buffer = LocalTelemetryBuffer(1024)
    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(lambda _: record(buffer), range(2000)))
    data = buffer.drain(1024)
    assert len(data["events"]) == 1024
    assert data["dropped"] == 976
    assert len({event["sequence"] for event in data["events"]}) == 1024
    assert buffer.diagnostics()["observed"] == 2000


def test_fork_guard_precedes_inherited_lock():
    buffer = LocalTelemetryBuffer()
    with buffer._lock, patch("cigar_sdk.telemetry.os.getpid", return_value=-1):
        for action in (buffer.drain, buffer.diagnostics, lambda: record(buffer)):
            with pytest.raises(ValueError, match="ForkedTelemetryBuffer"):
                action()


def test_real_opentelemetry_sdk_interop_and_no_private_attributes():
    reader = InMemoryMetricReader()
    provider = MeterProvider(metric_readers=[reader], resource=Resource({}))
    try:
        bridge = OpenTelemetryBridge(provider.get_meter("cigar.client", "development"))
        assert bridge.record_batch(FIXTURE["batch"])["recorded"] == 3
        metrics = {
            m.name: m for scope in reader.get_metrics_data().resource_metrics[0].scope_metrics for m in scope.metrics
        }
        assert sum(p.value for p in metrics["cigar.client.operations"].data.data_points) == 3
        assert sum(p.count for p in metrics["cigar.client.duration"].data.data_points) == 3
        assert sum(p.count for p in metrics["cigar.client.queue.duration"].data.data_points) == 1
        assert sum(p.count for p in metrics["cigar.client.service.duration"].data.data_points) == 1
        assert metrics["cigar.client.duration"].unit == "ms"
        for metric in metrics.values():
            for point in metric.data.data_points:
                assert set(point.attributes) <= {"cigar.operation", "cigar.outcome", "cigar.dispatch"}
                assert "PRIVATE" not in json.dumps(dict(point.attributes))
        with pytest.raises(ValueError, match="RepeatedTelemetryBatch"):
            bridge.record_batch(FIXTURE["batch"])
    finally:
        provider.shutdown()


def test_meter_failure_opens_circuit_without_replaying_partial_events():
    class Instrument:
        calls = 0

        def add(self, *args):
            self.calls += 1

        def record(self, *args):
            raise RuntimeError("PRIVATE_CREDENTIAL")

    class Meter:
        instrument = Instrument()

        def create_counter(self, *args, **kwargs):
            return self.instrument

        def create_histogram(self, *args, **kwargs):
            return self.instrument

    meter = Meter()
    bridge = OpenTelemetryBridge(meter)
    result = bridge.record_batch(FIXTURE["batch"])
    assert result == {
        "schema": "cigar.telemetry-export.v1",
        "recorded": 0,
        "partial": 1,
        "discarded": 2,
        "circuit_open": True,
    }
    next_batch = copy.deepcopy(FIXTURE["batch"])
    for event in next_batch["events"]:
        event["sequence"] += 3
    assert bridge.record_batch(next_batch)["discarded"] == 3
    assert meter.instrument.calls == 1
    assert "PRIVATE" not in json.dumps(result)


def test_native_lifecycle_captures_once_and_redacts_identity():
    buffer = LocalTelemetryBuffer(32)
    with LocalContextBroker("telemetry", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
        broker.replace_source(
            "PRIVATE_SOURCE",
            broker.source_revision("PRIVATE_SOURCE"),
            [{"id": "PRIVATE_NODE", "source": "PRIVATE_SOURCE", "text": "PRIVATE_DOCUMENT evidence"}],
            {
                "authority": "PRIVATE_EMPLOYEE",
                "upstream_revision": "PRIVATE_REVISION",
                "observed_at_ms": 1,
                "valid_until_ms": None,
                "origin": "host",
                "derived_from": [],
            },
        )
        client = LocalContextClient(
            broker.grant({"id": "PRIVATE_EMPLOYEE", "allowed_sources": ["PRIVATE_SOURCE"], "policy_revision": "one"}),
            telemetry=buffer,
        )
        context = client.compile({"query": "PRIVATE_QUERY", "required": ["PRIVATE_NODE"]})
        client.forget_ticket(context["ticket"])
        with pytest.raises(LocalBrokerError):
            client.revalidate(context["ticket"])
        cancelled = threading.Event()
        cancelled.set()
        with pytest.raises(LocalBrokerError, match="Cancelled"):
            client.compile({"query": "PRIVATE_QUERY"}, cancel_event=cancelled)
        with client._slots:
            # Four slots are configured; occupy the remaining three as well.
            for _ in range(3):
                client._slots.acquire()
            try:
                with pytest.raises(LocalBrokerError, match="Busy"):
                    client.compile({"query": "PRIVATE_QUERY"})
            finally:
                for _ in range(3):
                    client._slots.release()
        batch = buffer.drain()
        assert len(batch["events"]) == 5
        assert batch["events"][0]["queue_us"] is not None
        assert batch["events"][-1]["outcome"] == "overloaded"
        assert batch["events"][-2]["dispatch"] == "not_sent"
        assert "PRIVATE" not in json.dumps(batch)
        assert context["ticket"] not in json.dumps(batch)


def test_instrumentation_failure_preserves_cancelled_error():
    buffer = LocalTelemetryBuffer()
    client = LocalContextClient(LocalBrokerConnection(1, "a" * 64, "b" * 64), telemetry=buffer)
    cancel = threading.Event()
    cancel.set()
    with patch.object(LocalTelemetryBuffer, "record", side_effect=RuntimeError("PRIVATE")):
        with pytest.raises(LocalBrokerError, match="Cancelled") as error:
            client.compile({"query": "private"}, cancel_event=cancel)
        assert error.value.dispatched is False


def test_blocked_isolated_consumer_leaves_native_calls_and_queue_bounded():
    started = threading.Event()
    release = threading.Event()

    class Instrument:
        def add(self, *args):
            started.set()
            if not release.wait(5):
                raise RuntimeError("consumer test watchdog")

        def record(self, *args):
            pass

    class Meter:
        def create_counter(self, *args, **kwargs):
            return Instrument()

        def create_histogram(self, *args, **kwargs):
            return Instrument()

    buffer = LocalTelemetryBuffer(2)
    record(buffer)
    bridge = OpenTelemetryBridge(Meter())
    batch = buffer.drain()
    thread = threading.Thread(target=bridge.record_batch, args=(batch,), daemon=True)
    thread.start()
    try:
        assert started.wait(3)
        with pytest.raises(ValueError, match="TelemetryConsumerBusy"):
            bridge.record_batch(FIXTURE["batch"])
        with LocalContextBroker("telemetry-slow", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
            client = LocalContextClient(
                broker.grant({"id": "agent", "allowed_sources": [], "policy_revision": "one"}), telemetry=buffer
            )
            assert client.capabilities(timeout=3)
            for _ in range(1000):
                record(buffer)
            assert buffer.diagnostics()["queued"] == 2
            assert buffer.diagnostics()["dropped"] == 999
    finally:
        release.set()
        thread.join(timeout=3)
    assert not thread.is_alive()


def test_async_instruments_are_rejected_without_background_backlog():
    class Instrument:
        async def add(self, *args):
            raise AssertionError("must never be scheduled")

        def record(self, *args):
            pass

    class Meter:
        def create_counter(self, *args, **kwargs):
            return Instrument()

        def create_histogram(self, *args, **kwargs):
            return Instrument()

    bridge = OpenTelemetryBridge(Meter())
    assert bridge.record_batch(FIXTURE["batch"])["circuit_open"] is True


def test_drop_counter_failure_does_not_claim_a_partially_recorded_operation():
    class Instrument:
        def add(self, *args):
            raise RuntimeError("private failure")

        def record(self, *args):
            pass

    class Meter:
        def create_counter(self, *args, **kwargs):
            return Instrument()

        def create_histogram(self, *args, **kwargs):
            return Instrument()

    result = OpenTelemetryBridge(Meter()).record_batch(FIXTURE["batch"] | {"dropped": 2})
    assert result["partial"] == 0 and result["discarded"] == 3 and result["circuit_open"]
