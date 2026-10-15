# CIGAR 0.15.0 client telemetry

## Current installed-package verification

The complete telemetry, capture-fault and exporter-isolation suites pass against
the current unsigned Darwin ARM64 development packages: **58 Python and 50 Node
tests, with no failures or skips**. A third command independently checks the Node
provider origins and the absence of the optional provider from the base install.
The installed worker SHA256 is
`78dfab1197e245f1cc4b5f049abd51968800ccbddf9249aee183de3117117fd2`;
the wheel/npm identities are recorded in the execution tracker.

The run uses the actual OpenTelemetry Python SDK 1.44.0 and JavaScript metrics
SDK 2.11.0 in separately pinned verification environments. All original test
bodies and fixtures remain; only installed import paths change. Coverage includes
bounded capture/drop accounting, closed metric attributes, redaction, actual
in-memory provider interoperability, exporter startup/failure/hang cases, native
progress during exporter failure, and consumer cleanup. No external exporter or
company data is used.

Actual result on BlackThread_4:
`mac-current-installed-telemetry-root01/result.json`, SHA256
`308f3a86fc42b4cbbaf4b8e5482edd840aeba782c957992199ba4f0427c6d3c6`.
The retained Root review is `mac-current-installed-telemetry-root-review01.json`,
SHA256 `966e7866d6fa8e99d9bab4fa934b90331d1a764f1086c51b541ae2cd80ff2abf`.
It rechecks 9,716 input/output/result pins, including 4,672 original/staged file
joins, and all three command terminals. Provider-origin observations cover the
Python parent imports and separate Node provider loader; they are not a universal
child-process image census. Recorded process groups do not establish an arbitrary
separate-session descendant census.

This functional result leaves `overhead_acceptance: false`. The proposed
[overhead protocol](../proposals/context-sdk-0.15.0-telemetry-overhead-protocol.md)
defines the separate enabled/disabled/outage comparison. Its
[independent numerical reducer](../../benchmarks/telemetry-overhead-reduction.md)
now passes 17 synthetic tests. Versioned actors/provider factories/coordinator,
executable freeze, dedicated-host measurement and independent qualification
replay remain required, alongside final-artifact and supported-platform checks.

## Maintained host metrics and startup tests

The public SDK suites now include `test_host_operational_telemetry.py`,
`test_host_startup_lifecycle.py`, `host-operational-telemetry.test.ts` and
`host-startup-lifecycle.test.ts`, backed by two shared JSON fixtures in
`sdk/fixtures`. All original 89 cases are preserved: 45 Python and 44 Node.
They check closed schemas, integer bounds, hostile values, missing versus zero,
stale cumulative-reader points, callback failure/reentry, expiry, weak ownership,
startup epoch adjacency and redaction. Their structural Meter fixtures do not
replace the real-provider checks or the overhead measurement above.

All 89 pass against current installed Python modules and freshly compiled Node
modules whose bodies match the installed package exactly. The full strict
TypeScript build and Ruff check/format pass too. Result:
`maintained-host-tests-root01/result.json`, SHA256
`66ef7ce48c368b5c66b166e840b6c605048646922cb5ab760681c7cb36dbcdd9`.
Independent Root review: `maintained-host-tests-root-review01.json`, SHA256
`3b7b6ee8fe355b5b3a42e10aa6611d3277ea043e43dc9a830f765171cf79cd4d`.
No production SDK/native source or installed distribution changed.

## Implementation and earlier evidence

The development candidate exposes a bounded operation buffer and an optional
OpenTelemetry Meter bridge in both SDKs. Applications can observe overload,
deadline, cancellation and native outcome classes without collecting evidence
text or agent identity. This is partial package 07 implementation; release
qualification still requires supported-platform checks, final installed artifacts
and the registered overhead measurement. Source-level native pressure counters
and read-only doctor checks are documented in the
[pressure guide](context-sdk-0.15.0-pressure-diagnostics.md). The optional
[isolated consumer](context-sdk-0.15.0-telemetry-isolation.md) supplies the bounded
single-flight transport and watchdog.

## Capture and consume separately

```python
from cigar_sdk.broker import LocalContextClient
from cigar_sdk.telemetry import LocalTelemetryBuffer, OpenTelemetryBridge

buffer = LocalTelemetryBuffer(capacity=256)
client = LocalContextClient(host_issued_connection, telemetry=buffer)

# In an application-owned isolated telemetry consumer:
bridge = OpenTelemetryBridge(application_meter)
result = bridge.record_batch(buffer.drain(max_events=64))
```

```typescript
import { LocalContextClient } from "@hol-org/cigar/context";
import { LocalTelemetryBuffer, OpenTelemetryBridge } from "@hol-org/cigar/telemetry";

const buffer = new LocalTelemetryBuffer(256);
const client = new LocalContextClient(hostIssuedConnection, {telemetry: buffer});

// Transfer one drained batch to an application-owned Worker.
// In that Worker, after constructing its own Meter:
const bridge = new OpenTelemetryBridge(applicationMeter);
const result = bridge.recordBatch(receivedBatch);
```

The Meter bridge records synchronous API instruments. Its calls can block the
consumer, so run it in a separate Node Worker or Python telemetry thread/process
while clients are active. A Python process must use spawn and receive only the
drained batch; never fork a broker, grant or locked buffer into it. A thread
isolates an exporter waiting on I/O, but CPU-heavy Python callbacks can still
compete for the GIL. Process isolation is needed for that case.

Each process owns its buffer. Several clients can share one buffer within that
process. Python checks the owning PID before acquiring its lock. Buffers have
1–1024 slots, default 256; draining consumes up to 1024 events, default 64. A full
buffer discards new observations and increments a cumulative, saturating drop
count. Draining releases stored references. No callbacks, timers, background
jobs, Meter calls or network exports run inside a broker operation. Disabled
telemetry creates no buffer. Existing lifecycle diagnostics keep their original
schema and remain a last-call snapshot.

### Capture faults and uncertainty

An unexpected ordinary record failure opens a permanent buffer capture circuit.
The failed observation consumes its sequence and increments the cumulative drop
count. Older queued events remain drainable. Python rolls back a failed append
while holding its short buffer lock; Node finishes preparing an event before
publishing its ring slot. Subsequent observations increment the drop count without
attempting event construction again. Invalid numeric input, full buffers and
sequence exhaustion remain ordinary drops and do not open this fault circuit.

`buffer.capture_diagnostics()` / `buffer.captureDiagnostics()` expose the fixed
`cigar.telemetry-capture.v1` state: `circuit_open` and `capture_failures`. Known
fault drops use the existing batch drop field and reach the drop metric through
the existing Meter bridge. No failure strings or event payloads are retained.
Create a new buffer and stream/bridge to resume capture; the circuit does not reset
automatically or replay an observation.

A failure escaping the SDK hook can occur after the event was already retained.
The client preserves that uncertainty instead of inventing a buffer drop or
counting a possibly retained event twice. The separate
`client.telemetry_diagnostics()` / `client.telemetryDiagnostics()` getter returns
`cigar.client-telemetry.v1`, with `enabled`, `hook_circuit_open`, saturating
`unconfirmed_captures` and `suppressed` counters. The hook stops making further
record attempts once its circuit opens; subsequent terminal-call observations are
counted as suppressed. Already started captures in concurrent Python calls may
still finish or fail. The counters describe observation attempts, not unique
native operations or delivered metrics.

Read both capture and hook state: the buffer circuit and the client hook circuit
are distinct. Hook counters remain local diagnostics and do not become speculative
drop measurements in the batch. Native success, native failures, cancellations,
queue slots and dispatch uncertainty retain their original behavior. Existing
buffer, batch and lifecycle diagnostic schemas are unchanged. Telemetry faults
do not authorize a native operation retry or external effect.

For custom consumer IPC, keep at most one batch in flight. Send the next only after the
consumer acknowledges or fails the previous batch; keep capturing in the bounded
buffer meanwhile. Apply a frame-size limit before deserializing and use
`validate_batch` / `validateTelemetryBatch` to validate the whole batch before
recording it. These validators bound events and fields; they do not limit a
transport's raw bytes or prevent an application from enqueueing unlimited IPC
messages. Use the built-in isolated consumer for the bounded transport/watchdog.
Do not put an unbounded message queue between the buffer and the Meter.

## Event and metric contract

`cigar.operation-telemetry.v1` batches contain an ordered event list and a
cumulative drop count. Each event contains only:

| Field | Meaning |
| --- | --- |
| `sequence` | Buffer-local observation order; gaps include dropped observations |
| `operation` | One of 12 client operations or `other` |
| `outcome` | Fixed success/error class; unknown codes become `other` |
| `dispatch` | `not_sent`, `unknown` after possible send, or `completed` after a validated outcome |
| `total_ms` | Local elapsed time; admission failures have zero |
| `queue_us`, `service_us` | Validated native timing, or null when unavailable |
| `pending` | Other calls for this client still pending when this call terminates |

`completed` describes a known outcome, including a failed native operation. It
does not mean success or authorize an external effect. A `not_sent` event also
includes explicit native rejection before dispatch. Cancellation or transport
failure after a possible send keeps `unknown`; telemetry cannot settle an
uncertain mutation. No automatic retry occurs.

The only metric attributes are `cigar.operation`, `cigar.outcome` and
`cigar.dispatch`, all from finite vocabularies. Sequence, duration and counts are
measurements, never labels. Queries, documents, URLs, source names, ticket/grant
values, credentials, employee identifiers, raw exceptions and arbitrary caller
attributes are excluded. Unknown operation/error text becomes `other` before
entering the queue. Imported batches reject unknown text, extra fields,
out-of-order sequences and invalid numeric values before any Meter call.

| Instrument | Unit |
| --- | --- |
| `cigar.client.operations` | `{operation}` |
| `cigar.client.duration` | `ms` |
| `cigar.client.queue.duration` | `us` |
| `cigar.client.service.duration` | `us` |
| `cigar.client.pending` | `{operation}` |
| `cigar.client.telemetry.dropped` | `{event}` |

Unknown queue/service timing is omitted, never converted to a zero sample.
The bridge computes drop-count deltas for one buffer stream. Use a separate
bridge for each stream; don't merge sequence spaces or recycle a bridge for a
new buffer. Repeated or out-of-order nonempty batches are rejected.

A Meter failure opens a permanent circuit; later events are discarded without
another instrument call. Results distinguish fully recorded events, a possibly
partial event, discarded events and circuit state. Instrument calls are not
atomic and partial metrics are never replayed. Failed dropped-counter recording
does not label an unstarted operation as partial. Async instruments are rejected
and the circuit opens, preventing repeated pending callback creation. Python
rejects concurrent or reentrant consumer calls without waiting on a blocked
exporter; Node rejects reentrant calls.

## Optional OpenTelemetry integration

The bridge accepts a structurally compatible Meter and imports no OpenTelemetry
runtime package. The application installs/configures its SDK, resources, reader
and exporter. This follows the separation between library instrumentation and
application SDK configuration in the [OpenTelemetry Python guidance](https://opentelemetry.io/docs/languages/python/instrumentation/)
and the [OpenTelemetry Metrics API](https://opentelemetry.io/docs/specs/otel/metrics/api/).
The JavaScript bridge uses the documented [Meter API](https://open-telemetry.github.io/opentelemetry-js/interfaces/_opentelemetry_api._opentelemetry_api.Meter.html).

CIGAR does not inspect or sanitize attributes emitted by the application's other
instrumentation or its resource detectors. For this profile, use an explicit
resource with a bounded SDK/runtime description and disable identity/host/source
detectors. The isolated consumer supplies a fixed SDK language/version and runtime
version descriptor to the application Meter factory. The bridge also
cannot determine whether the SDK accepted, dropped or delivered a measurement;
`recorded` means all Meter API calls for that event returned successfully.

Interop tests use development-only pinned OpenTelemetry Python SDK 1.44.0 and
JavaScript metrics SDK 2.11.0. Production dependencies remain unchanged.
Tests use in-memory readers/exporters and synthetic context only; no external
exporter or network collector is contacted.

## Verification and remaining gates

`telemetry-tests-03/result.json` in the release-development evidence contains
source/native bindings and raw check logs. It records 33 passing Python tests,
28 passing Node tests, TypeScript compilation, Ruff and mypy. Checks cover paired
goldens, queue overflow/wraparound, thread/fork ownership, strict validation,
redaction, real SDK metric aggregation, native success/error/admission capture,
failing/async Meter circuits and an isolated blocking consumer. Initial compile,
fixture and style failures remain in attempts 01 and 02 with dispositions.

`telemetry-capture-tests-03/result.json` binds the subsequent fault-accounting
implementation and imported telemetry/isolation source to 58 passing Python
tests, 50 passing Node tests, TypeScript compilation, Ruff and mypy. Faults before
and after a Python append, Node event preparation failure, shared-buffer capture
concurrency, fixed counters, fork guards and before/after-retention hook failures
are exercised. Native success, cancelled admission and an acknowledged source
proposal retain their results despite capture faults; no native retry occurs.
Known capture drops reach the Meter drop counter once. The existing exporter
isolation, actual in-memory OpenTelemetry SDK interop and redaction tests also
pass. The first attempt's test-wrapper compile failure and all raw logs remain
retained; it skipped Node execution after compilation failed.

These are local source checks on macOS ARM64 against a preserved candidate
worker; they do not qualify final distributions or supported-platform behavior.
The same evidence directory retains 69 passing Python and 37 passing Node
broker, ingestion, persistence and ranked-selection regressions. Package 07
now includes locally verified isolated transport/watchdog and fixed resource
metadata, documented separately. Native active-ticket/staging/store/recovery
observations and read-only doctor improvements now have separate source-level
checks in the pressure guide. Capture faults now have bounded, paired handling
and separate unknown-hook accounting; their focused verification is retained
in the release-development evidence. Enabled-versus-disabled overhead below 5% under registered
workloads and exact-distribution/platform qualification remain required. None of these gates is
waived by the local checks.
