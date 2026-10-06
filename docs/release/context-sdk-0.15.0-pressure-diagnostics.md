# Host pressure diagnostics

The negotiated `pressure_diagnostics.v1` capability exposes
`broker.pressure_diagnostics()` in Python and `broker.pressureDiagnostics()` in
Node. The private host port reports a fixed `cigar.pressure-diagnostics.v1`
object; agent command decoding rejects this operation. No source names, agent
names, scope labels, credentials, request keys, ticket identifiers, text or
provider labels are included.

`transport` contains exactly `connections`, `inbound_bytes` and
`outbound_bytes`. Each has `limit`, current `used`, process-lifetime `peak` and
process-lifetime quota `denied`. Denials saturate at the largest exact shared
SDK integer; they never wrap. Reservations account until the connection/frame/
reply is released, including queued output and slow readers. A snapshot reads
independent atomics, so it is observational rather than a simultaneous global
transaction. It never reserves capacity for a hypothetical future operation.

`queue` reports aggregate registered lanes and queued host/agent jobs/encoded
bytes with their independent job/byte limits. The executing diagnostics job is
already dequeued. The queue mutex protects this snapshot; reading it does not
prune grants or dequeue/cancel jobs. Expired objects still physically retained
are counted until their ordinary lifecycle removes them.

`retained` reports grants, sources, tickets, proposals, staged sources and edge
endpoints, plus logical ticket/proposal/staging/source/edge bytes and the
configured retained-object limit. These are existing engine quota-accounting
bytes, not a measurement or additive estimate of heap memory/RSS. Source and
edge storage can have separate quota domains; do not sum every field and
compare it to `retained_limit`. Process RSS/V8/native allocator evidence remains
separate. Reading diagnostics neither compiles evidence nor restores authority.

Older workers fail the SDK capability guard before dispatch. Clients do not
fall back to inferring pressure from private snapshots. Diagnostics remain
optional; no exporter or telemetry dependency is needed. The fixed atomic
accounting overhead still requires matched release qualification, including
the proposed less-than-five-percent gate; local correctness checks do not
establish that performance result.

## Read-only doctor

`python -m cigar_sdk.local_cli doctor --read-only --json` and
`cigar-context doctor --read-only --json` inspect platform and worker-file
availability without starting a worker, opening broker storage, connecting to
a broker or compiling a graph. An explicit trusted `--worker` path is accepted
for inspection. An explicit file can be present without being a usable worker;
the v2 report separately sets `worker_handshake_verified`, `compile_verified`
and `storage_opened` to false. `status: inspected` is not a claim of runtime or
release readiness. Missing/integrity-invalid bundled files report unavailable
and a nonzero exit. Bundled metadata/hash validation remains read-only.

The existing doctor without `--read-only` keeps its private scratch-graph
compile/verify probe. Neither mode connects to an existing authority or
activates/migrates/restores its evidence directory. Offline storage verification
is a separate explicitly supplied maintenance request. `--read-only` is rejected
for the demo command rather than silently running that workflow.
