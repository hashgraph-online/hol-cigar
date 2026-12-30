"""Qualification probe run with -I in a fresh wheel-only virtual environment."""

import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
import sys
from pathlib import Path

from cigar_sdk.context import LocalContextGraph
from cigar_sdk.local_runtime import bundled_worker, get_local_context_capabilities
from cigar_sdk.telemetry import LocalTelemetryBuffer
from cigar_sdk.telemetry_isolation import IsolatedTelemetryExporter


def main() -> None:
    importlib.import_module("cigar_sdk.prov")
    importlib.import_module("cigar_sdk.ingestion")
    importlib.import_module("cigar_sdk.telemetry")
    importlib.import_module("cigar_sdk.telemetry_isolation")
    importlib.import_module("cigar_sdk.examples.reference_apps")
    package = importlib.import_module("cigar_sdk")
    filename = package.__file__
    if filename is None:
        raise ValueError("SDK package file missing")
    root = Path(filename).resolve().parent
    binary = bundled_worker()
    manifest = json.loads((binary.parent / "manifest.json").read_bytes())
    with binary.open("rb") as handle:
        before = hashlib.file_digest(handle, "sha256").hexdigest()
    with LocalContextGraph("installed-artifact-probe") as graph:
        handshake = graph.capabilities()
    failure = None
    with binary.open("r+b") as handle:
        original = handle.read(1)
        if not original:
            raise ValueError("empty bundled worker")
        try:
            handle.seek(0)
            handle.write(bytes([original[0] ^ 1]))
            handle.flush()
            try:
                with LocalContextGraph("tampered-artifact-probe"):
                    raise AssertionError("tampered worker was accepted")
            except Exception as error:
                failure = getattr(error, "code", None)
        finally:
            handle.seek(0)
            handle.write(original)
            handle.flush()
    with binary.open("rb") as handle:
        after = hashlib.file_digest(handle, "sha256").hexdigest()
    if failure != "WorkerIntegrity" or before != after:
        raise AssertionError("integrity refusal or byte restoration failed")
    factory = Path(__file__).with_name("installed_meter.py")
    with factory.open("x", encoding="utf8") as handle:
        handle.write(
            "class Instrument:\n"
            "    def add(self, value, attributes=None): pass\n"
            "    def record(self, value, attributes=None): pass\n"
            "class Meter:\n"
            "    def create_counter(self, name, **options): return Instrument()\n"
            "    def create_histogram(self, name, **options): return Instrument()\n"
            "def create_telemetry_meter(resource): return Meter()\n"
        )
    buffer = LocalTelemetryBuffer(2)
    buffer.record(operation="compile", outcome="ok", dispatch="completed", total_ms=1,
                  queue_us=1, service_us=1, pending=0)
    consumer = IsolatedTelemetryExporter(buffer, meter_module=factory, interval_ms=10)
    try:
        if not consumer.flush(5000):
            raise AssertionError("installed spawned telemetry consumer did not flush")
    finally:
        if not consumer.close(5000):
            raise AssertionError("installed spawned telemetry consumer did not close")
    isolated = consumer.diagnostics()
    if isolated["recorded"] != 1 or not isolated["cleanup_complete"]:
        raise AssertionError("installed telemetry disposition mismatch")
    print(json.dumps({
        "schema": "cigar.installed-sdk-probe.v1", "runtime": "python",
        "runtime_version": ".".join(map(str, sys.version_info[:3])),
        "package_version": importlib.metadata.version("hol-cigar"),
        "package_root": str(root), "worker_path": str(binary), "worker_sha256": before,
        "manifest": manifest, "capabilities": get_local_context_capabilities(),
        "handshake": handshake, "tamper_refusal": failure, "restored_sha256": after,
        "isolated_telemetry": isolated,
        "optional_dependencies_absent": all(
            importlib.util.find_spec(name) is None for name in ("opentelemetry", "prov", "rdflib")
        ),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
