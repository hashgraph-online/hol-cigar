# Bounded-store failure and recovery controls

`benchmarks/store_capacity_fixture.py` checks caller uncertainty and conservation
of acknowledged evidence when a synthetic store reaches a configured limit.
It uses explicit signed/candidate worker and Python/Node SDK bindings, the
[graph actor](context-sdk-0.15.0-store-graph-fixture.md), and the SDK-free
[closed-store decoder](context-sdk-0.15.0-store-state-evidence.md).

```text
python benchmarks/store_capacity_fixture.py --bindings /absolute/bindings.json --output /absolute/new-capacity-study
```

The registration declares every intent and the expected evidence hash for every
possible acknowledged prefix before any worker starts. Successful ACK indices,
source-version strings and authority epochs must match that prefix. The first
failed mutation ends the sequence; it is never retried. A failed startup, known
quota refusal, timeout, incomplete metadata or retained process family cannot
substitute for the expected transport failure with `dispatched: null`.

There are two controls for each of four runtime/store combinations:

- A 4 KiB canonical evidence bound. A small source is acknowledged, then an
  8 KiB document attempts to exceed the storage encoding bound while staying
  within the graph and transport limits.
- A 96 KiB SQLite database bound, with 16 KiB canonical evidence capacity and a
  64-record journal bound. Up to 64 distinct small replacements use a 2 KiB
  synthetic source locator so the receipt journal approaches the database bound.
  At least two replacements must be acknowledged and the closed database must
  occupy at least 75% of the registered capacity. The retained evidence itself
  must stay below its canonical bound.

The persistence layer stops authority after a failed post-mutation commit and
drops the reply. The public caller therefore observes an unknown outcome rather
than a safe-to-retry error. After the actor and its descendants exit, the closed
decoder must find the exact separately registered last-ACK evidence, source
version, provenance and journal sequence. Database size and SQLite page counts
are capacity witnesses; they are never logical or physical write measurements.
The specific underlying SQLite error is not independently authenticated by a
transport error or a near-capacity file.

Recovery opens a fresh authority epoch and must conserve the same evidence. For
the page-bound control, the operator explicitly doubles the database allowance
before reopening so the new epoch/resume receipt has room to commit. The evidence
bound stays fixed. The registered capacity change is part of this correctness
experiment and cannot enter a matched performance comparison. The encoding-bound
control recovers with the original limits.

This exercises configured per-store capacity without exhausting the host disk,
mounting a new filesystem, changing native code, or accessing company data.
Raw attempts, fixed uncertainty metadata, configuration, complete closed-store
audits, failures and source closures are retained. Historical studies and original
stores stay separate. Private evidence includes synthetic text and hashed/explicit
local identities; it is not an anonymized public telemetry export.

These graceful-close controls do not qualify physical filesystem pressure,
mixed-load p99 latency, actual power loss, fsync behavior, final installed archives,
other platforms or uninterrupted endurance. All release, performance, physical
disk-pressure and power-loss flags remain false.
