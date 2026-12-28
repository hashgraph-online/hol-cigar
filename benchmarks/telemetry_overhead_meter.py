"""Trusted application factory: real OTEL aggregation and one bounded gate.

Loaded only in the SDK's isolated exporter child. No network exporter or default
Resource.create, no batch history. Generated application module supplies CONFIG.
"""

from __future__ import annotations

import importlib.metadata
import sys
import threading
import time
from pathlib import Path

from telemetry_overhead_support import own_identity, publish, require

RESOURCE_KEYS = {"sdk_language", "sdk_version", "runtime_version"}
ATTRIBUTE_VALUES = {
    "cigar.operation": {
        "compile",
        "compile_selection",
        "capabilities",
        "revalidate",
        "explain",
        "citations",
        "source_revision",
        "propose_source",
        "proposal_status",
        "forget_proposal",
        "forget_ticket",
        "submit_answer",
        "other",
    },
    "cigar.outcome": {
        "success",
        "overloaded",
        "cancelled",
        "deadline",
        "stale",
        "expired",
        "denied",
        "conflict",
        "invalid",
        "quota",
        "unavailable",
        "integrity",
        "closed",
        "transport",
        "incompatible",
        "selection",
        "other",
    },
    "cigar.dispatch": {"not_sent", "unknown", "completed"},
}


def bounded_attributes(attributes):
    require(type(attributes) is dict and set(attributes) <= set(ATTRIBUTE_VALUES))
    require(all(type(v) is str and v in ATTRIBUTE_VALUES[k] for k, v in attributes.items()))
    return attributes


def create_meter(config, descriptor):
    require(set(descriptor) == RESOURCE_KEYS and all(type(v) is str and len(v) <= 64 for v in descriptor.values()))
    root = Path(config["provider_root"]).resolve(strict=True)
    sys.path.insert(0, str(root))
    # Existing verification kit is separately fully pinned by coordinator.
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import MetricExporter, MetricExportResult, PeriodicExportingMetricReader
    from opentelemetry.sdk.resources import Resource

    require(importlib.metadata.version("opentelemetry-sdk") == "1.44.0")
    origins = {
        name: str(Path(module.__file__).resolve())
        for name, module in tuple(sys.modules.items())
        if name.startswith("opentelemetry") and getattr(module, "__file__", None)
    }
    require(all(Path(path).is_relative_to(root) for path in origins.values()))
    directory = Path(config["directory"])
    require(config["mode"] in ("healthy", "outage"))
    lock = threading.Lock()
    blocked = False
    failed = False

    class Latest(MetricExporter):
        _ack = None

        def _export(self, metrics_data, timeout_millis=10000, **kwargs):
            resources, metrics = [], []
            for resource in metrics_data.resource_metrics:
                attrs = dict(resource.resource.attributes)
                require(attrs == descriptor, "OverheadProviderResourcePrivacy")
                resources.append(attrs)
                for scope in resource.scope_metrics:
                    for metric in scope.metrics:
                        require(metric.name.startswith("cigar.client."))
                        for point in metric.data.data_points:
                            attributes = bounded_attributes(dict(point.attributes))
                            row = {"name": metric.name, "unit": metric.unit, "attributes": attributes}
                            for key in ("value", "sum", "count", "min", "max"):
                                value = getattr(point, key, None)
                                if value is not None:
                                    row[key] = value
                            metrics.append(row)
                            require(len(metrics) <= 1024)
            acknowledged = self._ack
            self._ack = (
                "final"
                if (directory / "snapshot-final.request").exists()
                else "warmup"
                if (directory / "snapshot-warmup.request").exists()
                else None
            )
            # Ack only a request seen in the PREVIOUS completed export: current
            # reader collection therefore began after that causal observation.
            with lock:
                publish(
                    directory / "aggregate.json",
                    {
                        "schema": "cigar.telemetry-overhead.aggregate.v1",
                        "observed_ns": time.monotonic_ns(),
                        "clock": "python-time.monotonic_ns",
                        "resources": resources,
                        "metrics": metrics,
                        "request_ack": acknowledged,
                    },
                    replace=True,
                    limit=256 * 1024,
                )
            return MetricExportResult.SUCCESS

        def export(self, metrics_data, timeout_millis=10000, **kwargs):
            nonlocal failed
            if failed:
                return MetricExportResult.FAILURE
            try:
                return self._export(metrics_data, timeout_millis, **kwargs)
            except Exception:
                failed = True
                try:
                    publish(
                        directory / "provider-failed.json",
                        {
                            "schema": "cigar.telemetry-overhead.provider-failure.v1",
                            "observed_ns": time.monotonic_ns(),
                            "reason": "provider-export-privacy-or-publication",
                        },
                    )
                except Exception:
                    pass  # No later good export; missing evidence stays unqualified.
                return MetricExportResult.FAILURE

        def force_flush(self, timeout_millis=10000):
            return True

        def shutdown(self, timeout_millis=30000, **kwargs):
            return None

    exporter = Latest()
    reader = PeriodicExportingMetricReader(exporter, export_interval_millis=250, export_timeout_millis=250)
    provider = MeterProvider(metric_readers=[reader], resource=Resource(dict(descriptor)), shutdown_on_exit=False)
    meter = provider.get_meter("cigar-overhead-fixture", "1")
    publish(
        directory / "provider-ready.json",
        {
            "schema": "cigar.telemetry-overhead.provider.v1",
            "actor": own_identity(end_ns=int(config["work_end_ns"])),
            "resource": dict(descriptor),
            "provider_version": "1.44.0",
            "origins": origins,
            "network_exporter": False,
            "aggregate_history": "latest-only",
        },
    )

    def gate():
        nonlocal blocked
        require(not failed, "OverheadProviderFailureLatched")
        armed = (directory / "armed.json").exists()  # Same control observation in healthy/outage.
        if armed and config["mode"] == "outage" and not blocked:
            blocked = True
            publish(
                directory / "blocked.json",
                {
                    "schema": "cigar.telemetry-overhead.blocked.v1",
                    "callback_entered_ns": time.monotonic_ns(),
                    "clock": "python-time.monotonic_ns",
                    "actor": own_identity(end_ns=int(config["work_end_ns"])),
                    "semantics": "before real instrument delegate; SDK watchdog owns termination",
                },
            )
            # The immutable receipt name becomes visible at exclusive open,
            # before its bytes are stable. Signal only after publish has closed it.
            (directory / "blocked.ready").touch(exist_ok=False)
            while True:
                time.sleep(0.1)  # Do not restart/replace SDK's original 5000-ms watchdog.

    class Instrument:
        def __init__(self, delegate, method):
            self.delegate, self.method = delegate, method

        def add(self, value, attributes=None):
            gate()
            self.delegate.add(value, attributes)

        def record(self, value, attributes=None):
            gate()
            self.delegate.record(value, attributes)

    class Meter:
        # Keep provider/reader reachable; their bounded aggregation owns instrument state.
        _provider = provider
        _reader = reader

        def create_counter(self, name, unit="", description=""):
            return Instrument(meter.create_counter(name, unit=unit, description=description), "add")

        def create_histogram(self, name, unit="", description=""):
            return Instrument(meter.create_histogram(name, unit=unit, description=description), "record")

    return Meter()
