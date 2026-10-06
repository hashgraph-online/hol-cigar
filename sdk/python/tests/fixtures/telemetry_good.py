"""Actual SDK factory: in-memory only, no automatic resource detectors."""

from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.resources import Resource


def create_telemetry_meter(resource):
    assert set(resource) == {"sdk_language", "sdk_version", "runtime_version"}
    provider = MeterProvider(metric_readers=[InMemoryMetricReader()], resource=Resource(resource))
    return provider.get_meter("cigar.client", resource["sdk_version"])
