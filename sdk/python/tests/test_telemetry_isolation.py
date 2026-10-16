"""Real spawn/pipe lifecycle, bounded ownership, export ambiguity and native independence."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from cigar_sdk.broker import LocalContextBroker, LocalContextClient
from cigar_sdk.telemetry import LocalTelemetryBuffer
from cigar_sdk.telemetry_isolation import IsolatedTelemetryExporter, _decode, _result

FIXTURES = Path(__file__).parent / "fixtures"


def test_worker_target_import_does_not_load_local_runtime():
    import subprocess
    import sys

    module_path = Path(sys.modules[IsolatedTelemetryExporter.__module__].__file__).resolve()
    code = """import importlib,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
assert 'cigar_sdk.local_runtime' not in sys.modules
class RefuseLocalRuntime:
    def find_spec(self,fullname,path=None,target=None):
        if fullname=='cigar_sdk.local_runtime' or fullname.startswith('cigar_sdk.local_runtime.'):
            raise AssertionError('TelemetryWorkerImportedLocalRuntime')
sys.meta_path.insert(0,RefuseLocalRuntime())
module=importlib.import_module('cigar_sdk.telemetry_isolation')
assert Path(module.__file__).resolve()==Path(sys.argv[2]).resolve()
assert module._run_worker.__module__==module.__name__ and callable(module._run_worker)
assert 'cigar_sdk.local_runtime' not in sys.modules
"""
    subprocess.run(
        [sys.executable, "-I", "-B", "-c", code, str(module_path.parents[1]), str(module_path)],
        check=True,
        timeout=10,
    )


def record(buffer):
    buffer.record(
        operation="compile", outcome="ok", dispatch="completed", total_ms=1, queue_us=1, service_us=1, pending=0
    )


def wait(consumer, condition, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = consumer.diagnostics()
        if condition(value):
            return value
        time.sleep(0.01)
    raise AssertionError(f"telemetry condition timed out: {consumer.diagnostics()}")


def test_actual_sdk_spawn_flush_and_private_metadata():
    buffer = LocalTelemetryBuffer(8)
    for _ in range(8):
        record(buffer)
    record(buffer)  # Drop count itself must be acknowledged before flush succeeds.
    consumer = IsolatedTelemetryExporter(buffer, meter_module=FIXTURES / "telemetry_good.py", batch_size=3)
    pid = consumer._process.pid
    try:
        assert consumer.flush(5000)
        data = consumer.diagnostics()
        assert data["submitted"] == data["recorded"] == 8
        assert data["partial"] == data["unknown"] == data["discarded"] == 0
        assert data["buffer"]["dropped"] == 1
        assert set(data["resource"]) == {"sdk_language", "sdk_version", "runtime_version"}
        assert str(pid) not in json.dumps(data)
    finally:
        assert consumer.close(5000)
    assert consumer.diagnostics()["cleanup_complete"]
    assert not consumer._thread.is_alive()
    assert consumer.close(5000)
    assert buffer._consumer is None
    assert buffer.drain()["events"] == []


def test_one_consumer_and_no_manual_drain_while_attached():
    buffer = LocalTelemetryBuffer()
    with IsolatedTelemetryExporter(buffer, meter_module=FIXTURES / "telemetry_good.py") as consumer:
        with pytest.raises(ValueError, match="TelemetryConsumerAlreadyAttached"):
            IsolatedTelemetryExporter(buffer, meter_module=FIXTURES / "telemetry_good.py")
        with pytest.raises(ValueError, match="TelemetryConsumerAttached"):
            buffer.drain()
        assert consumer.flush(5000)
    assert buffer.drain()["events"] == []


@pytest.mark.parametrize(
    "name,reason", [("telemetry_startup_hang.py", "timeout"), ("telemetry_startup_fail.py", "startup")]
)
def test_startup_failure_retains_bounded_unsent_queue(name, reason):
    buffer = LocalTelemetryBuffer(2)
    record(buffer)
    consumer = IsolatedTelemetryExporter(buffer, meter_module=FIXTURES / name, timeout_ms=1000)
    try:
        data = wait(consumer, lambda value: value["state"] == "failed")
        assert data["reason"] == reason
        assert data["submitted"] == data["unknown"] == 0
        assert data["buffer"]["queued"] == 1
        assert not consumer.flush(100)
        assert "PRIVATE" not in json.dumps(data)
    finally:
        assert consumer.close(5000)
    assert len(buffer.drain()["events"]) == 1


def test_blocked_exporter_does_not_block_native_calls_or_queue_growth():
    buffer = LocalTelemetryBuffer(2)
    record(buffer)
    consumer = IsolatedTelemetryExporter(
        buffer, meter_module=FIXTURES / "telemetry_hang.py", timeout_ms=2000, batch_size=1
    )
    try:
        wait(consumer, lambda value: value["in_flight"] == 1)
        with LocalContextBroker("isolated-telemetry", worker_path=os.environ.get("CIGAR_TEST_WORKER")) as broker:
            client = LocalContextClient(
                broker.grant({"id": "agent", "allowed_sources": [], "policy_revision": "one"}), telemetry=buffer
            )
            assert client.capabilities(timeout=3)
            for _ in range(1000):
                record(buffer)
            assert buffer.diagnostics()["queued"] == 2
            assert buffer.diagnostics()["dropped"] == 999
        data = wait(consumer, lambda value: value["state"] == "failed")
        assert data["reason"] == "timeout"
        assert data["submitted"] == data["unknown"] == 1
        assert data["recorded"] == data["discarded"] == 0
    finally:
        assert consumer.close(5000)
    assert not any(thread.name == "cigar-telemetry-writer" and thread.is_alive() for thread in threading.enumerate())


def test_meter_fault_disposition_and_no_retry():
    buffer = LocalTelemetryBuffer()
    for _ in range(3):
        record(buffer)
    consumer = IsolatedTelemetryExporter(buffer, meter_module=FIXTURES / "telemetry_fail.py")
    try:
        data = wait(consumer, lambda value: value["state"] == "failed")
        assert data["reason"] == "meter"
        assert data["submitted"] == 3 and data["partial"] == 1 and data["discarded"] == 2
        assert data["unknown"] == data["recorded"] == 0
        assert "PRIVATE" not in json.dumps(data)
    finally:
        assert consumer.close(5000)


def test_close_during_inflight_is_unknown_and_releases_resources():
    buffer = LocalTelemetryBuffer()
    record(buffer)
    consumer = IsolatedTelemetryExporter(buffer, meter_module=FIXTURES / "telemetry_hang.py", timeout_ms=5000)
    wait(consumer, lambda value: value["in_flight"] == 1)
    assert consumer.close(5000)
    assert consumer.diagnostics()["unknown"] == 1
    assert consumer.diagnostics()["state"] == "closed"
    assert buffer._consumer is None


def test_cleanup_failure_is_reported_and_remains_retryable():
    buffer = LocalTelemetryBuffer()
    record(buffer)
    consumer = IsolatedTelemetryExporter(buffer, meter_module=FIXTURES / "telemetry_hang.py", timeout_ms=5000)
    wait(consumer, lambda value: value["in_flight"] == 1)
    try:
        with (
            patch.object(consumer._process, "terminate", side_effect=OSError),
            patch.object(consumer._process, "kill", side_effect=OSError),
        ):
            assert not consumer.close(2000)
            assert not consumer.diagnostics()["cleanup_complete"]
            assert not consumer._thread.is_alive()
            assert buffer._consumer is not None
        assert consumer.close(5000)
        assert consumer.diagnostics()["cleanup_complete"]
        assert buffer._consumer is None
    finally:
        assert consumer.close(5000)


@pytest.mark.parametrize("options", [{"batch_size": 0}, {"batch_size": 1025}, {"timeout_ms": 99}, {"interval_ms": 0}])
def test_invalid_options_precede_process_creation(options):
    with pytest.raises(ValueError, match="InvalidTelemetryConsumerOptions"):
        IsolatedTelemetryExporter(LocalTelemetryBuffer(), meter_module=FIXTURES / "telemetry_good.py", **options)


def test_closed_schema_bytes_and_ack_validation():
    for frame in [b"x" * (512 * 1024 + 1), b'{"kind":1,"kind":2}', b'"\xff"']:
        with pytest.raises(ValueError, match="InvalidTelemetryFrame"):
            _decode(frame)
    for result in [
        {"schema": "cigar.telemetry-export.v1", "recorded": 1, "partial": 0, "discarded": 0, "circuit_open": False},
        {"schema": "cigar.telemetry-export.v1", "recorded": 0, "partial": 1, "discarded": 1, "circuit_open": False},
    ]:
        with pytest.raises(ValueError):
            _result(result, 2)


def test_fork_guard_precedes_any_inherited_lock():
    consumer = object.__new__(IsolatedTelemetryExporter)
    consumer._pid = os.getpid()
    consumer._lock = threading.Lock()
    with consumer._lock, patch("cigar_sdk.telemetry_isolation.os.getpid", return_value=-1):
        for action in (consumer.diagnostics, consumer.flush, consumer.close, consumer.__enter__):
            with pytest.raises(ValueError, match="ForkedTelemetryConsumer"):
                action()
