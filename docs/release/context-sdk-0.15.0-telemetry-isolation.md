# Isolated CIGAR telemetry consumers

The optional consumer transfers bounded CIGAR operation batches to an application
Meter factory in a Node Worker or spawned Python process. Capture continues in
the bounded buffer while an exporter blocks. A watchdog terminates the consumer
after a startup or batch timeout; native calls preserve their results and never
wait for the exporter. This completes the local transport implementation in
package 07; overhead, native pressure diagnostics and platform/distribution
qualification remain required for release.

## Application setup

Install/configure the application's OpenTelemetry SDK and exporter separately.
The factory is a trusted local application module, explicitly named when creating
the consumer. CIGAR installs no exporter, discovers no credentials and selects
no network endpoint. The following Python factory is a runnable in-memory test
profile with the OpenTelemetry SDK installed:

```python
# /absolute/application/telemetry_factory.py
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.resources import Resource

def create_telemetry_meter(resource):
    provider = MeterProvider(
        resource=Resource(resource), metric_readers=[InMemoryMetricReader()]
    )
    return provider.get_meter("cigar.client", resource["sdk_version"])
```

For actual delivery, the application replaces the in-memory reader with its
configured bounded reader/exporter. The consumer only confirms synchronous
Meter API recording; it does not collect in-memory values back into the parent
or promise delivery to an external collector.

```python
from cigar_sdk.telemetry import LocalTelemetryBuffer
from cigar_sdk.telemetry_isolation import IsolatedTelemetryExporter
from cigar_sdk.broker import LocalContextClient

def main(host_issued_connection):
    buffer = LocalTelemetryBuffer(256)
    client = LocalContextClient(host_issued_connection, telemetry=buffer)
    with IsolatedTelemetryExporter(
        buffer, meter_module="/absolute/application/telemetry_factory.py",
        batch_size=64, interval_ms=250, timeout_ms=5000,
    ) as consumer:
        run_application(client)
        if not consumer.flush(5000):
            report_content_free_diagnostic(consumer.diagnostics())
```

An executable Python application must call its entrypoint under an
`if __name__ == "__main__"` guard and construct its broker/grants there. The
consumer explicitly uses spawn, so it transfers its factory path, the fixed
resource descriptor and a private byte connection; it does not pickle the
broker, grant, buffer or application callback. Python's spawn main-module rules
still apply. See the [Python multiprocessing documentation](https://docs.python.org/3.14/library/multiprocessing.html).

The Node factory exports `createTelemetryMeter(resource)`, returning a Meter
or a promise for one. Set the MeterProvider resource explicitly from the three
descriptor fields and configure the application's bounded reader/exporter.
Avoid automatic identity/host detectors for this CIGAR profile.

```typescript
import {LocalContextClient} from "@hol-org/cigar/context";
import {LocalTelemetryBuffer} from "@hol-org/cigar/telemetry";
import {IsolatedTelemetryExporter} from "@hol-org/cigar/telemetry/isolation";

const buffer = new LocalTelemetryBuffer(256);
const client = new LocalContextClient(hostIssuedConnection, {telemetry: buffer});
await using consumer = new IsolatedTelemetryExporter(buffer, {
  meterModule: new URL("./telemetry-factory.js", import.meta.url),
  batchSize: 64, intervalMs: 250, timeoutMs: 5000,
});
await runApplication(client);
if (!await consumer.flush(5000)) reportContentFreeDiagnostic(consumer.diagnostics());
```

Node uses an absolute file URL for the factory and the packaged Worker entrypoint.
It configures 64 MiB old-generation heap, 16 MiB young-generation heap and 4 MiB
stack limits. These are JavaScript engine limits, not a hard process RSS ceiling;
external buffers/native allocations remain outside them. Worker behavior and
resource-limit scope are defined in the [Node Worker documentation](https://nodejs.org/docs/latest-v24.x/api/worker_threads.html).

## Bounds and ownership

Only one isolated consumer can attach to a buffer. Manual drains and a second
consumer are refused while the lease is held. The lease is released after the
child/Worker and transport resources are cleaned up. Capture and ordinary buffer
diagnostics continue during the lease.

| Bound | Value |
| --- | --- |
| Capture buffer | 1–1024 events, default 256 |
| Batch | 1–1024 events, default 64 |
| Batch frame | 512 KiB maximum, checked before transfer |
| Reply | 4 KiB maximum, closed schema and count identity |
| In-flight batches | One |
| Startup and per-batch watchdog | 100–30,000 ms, default 5,000 |
| Idle scheduling interval | 10–60,000 ms, default 250; acknowledgments can trigger the next batch |
| Explicit flush/close wait | 1–30,000 ms, default 5,000 |

Python owns one spawned process, one controller and at most one IPC writer. The
writer can block on the bounded pipe while the controller continues monitoring
its deadline. It never creates another writer before the previous one exits.
Node owns one Worker, one interval and one watchdog. Neither SDK appends waiting
batches to an unbounded message queue. Default broker imports do not load the
optional consumer module or create these resources.

The resource descriptor contains only `sdk_language`, `sdk_version` and
`runtime_version`. It excludes host names, PID, company identity, paths, source
names, request IDs and raw exceptions. Factories receive this descriptor once
at startup; subsequent messages contain only the validated operation batch.
Raw factory/exporter stdout and stderr are discarded because application output
may contain private text. Consumer diagnostics retain fixed failure classes.
The factory is trusted application code running with application privileges;
isolation protects scheduling/queues and is not a security sandbox. Its own
exporter queue, credentials and extra resource detectors remain the application's
responsibility.

## Results and shutdown

`cigar.telemetry-consumer.v1` diagnostics expose state, a fixed failure reason,
buffer counters, fixed resources, cleanup state and event dispositions:

- `submitted`: events transferred out of the buffer, including preparation.
- `recorded`: all synchronous Meter calls returned successfully.
- `partial`: one event may have some metrics recorded before a Meter error.
- `discarded`: known events not fully attempted after a Meter fault or local
  frame preparation failure.
- `unknown`: a submitted batch lost its reply, timed out or was interrupted by
  shutdown; any subset may already have been recorded.
- `in_flight`: events in the outstanding batch. An empty drop-counter batch
  still occupies the single transport slot.

Known batch replies must account for exactly the submitted event count. Duplicate
keys, invalid UTF-8, unknown fields, wrong batch identity and impossible count
combinations fail the consumer. Events in an ambiguous batch are never requeued
or retried. Unsent events remain in the bounded buffer after failure/closure;
they are not silently declared delivered or lost. A failed consumer stays failed.
Constructing a new consumer is an explicit application decision, and reusing a
stream's cumulative drop count in a new Meter can double-count drops.

`flush` explicitly waits for the buffer and outstanding batch to empty, including
acknowledgment of a changed drop count. It returns false on timeout, consumer
failure or a concurrent flush. It confirms Meter API completion, not external
collector delivery. Continuing producers can prevent a flush from completing.

`close` stops scheduling, terminates the owned consumer and returns whether
cleanup is complete. It does not implicitly flush or promise MeterProvider
shutdown/delivery. Close can interrupt an in-flight batch and counts it unknown.
Python preserves failed cleanup ownership and permits a later close to retry;
IPC descriptors are not closed or reused while their writer remains active.
Python rejects inherited consumer use before touching its locks or process.

## Local evidence and remaining qualification

The source-bound `telemetry-isolation-tests-02` evidence records 46 passing Python
tests and 41 passing Node tests, compilation, lint and type checks. It includes
the earlier buffer/bridge cases and new real spawn/Worker tests for actual SDK
factories, exclusive leases, startup hangs/errors, blocked exporters with usable
native clients, queue overflow, partial metrics, unknown interrupted batches,
strict byte/reply validation and cleanup. The first TypeScript transfer-buffer
and declaration errors remain retained in attempt 01. Cleanup-retry coverage and
final source checks are recorded in `telemetry-isolation-tests-04/result.json`:
47 Python tests, 41 Node tests, compilation, Ruff and mypy all pass with stable
source hashes. Attempt 03 retains the source-stable passing tests and a
concurrent SDK-development import-order lint failure, corrected before attempt 04.

These are local synthetic source checks on macOS ARM64 against a preserved
candidate native worker. Required enabled-versus-disabled overhead below 5%,
native ticket/staging/store/recovery metrics, capture-fault drop accounting,
read-only doctor, seven-target installed-artifact tests and endurance/platform
qualification remain pending. The whole ten-package 0.15.0 goal stays active.
