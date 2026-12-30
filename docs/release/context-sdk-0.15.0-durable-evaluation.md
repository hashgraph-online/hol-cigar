# CIGAR 0.15.0 matched durable-update evaluation

`benchmarks/durable_update_evidence.py` is a standalone, SDK-free reducer for
the storage-benefit gates in the release plan. It reads a frozen registration
and primary JSONL cohort observations. It never runs a worker, modifies a store,
downloads a dependency, or grants release qualification. Its comparisons are
conditional on the submitted measurements; independent verification of raw
traces, artifact builds, clock witnesses, and host conditions remains required.

The current implementation verifies and reduces an observation contract. The
producer that executes the complete final-artifact matrix and records verified
logical writes for the exact published baseline still needs implementation and
qualification. Existing source-level storage diagnostics are useful inputs,
but they do not establish a benefit against the signed published 0.14.0 worker.

## Registration and observations

The closed plan schema is `cigar.durable-update-plan.v1`. Acceptance plans require
all four corpus sizes (100, 1,000, 5,000, 10,000), both Python and Node consumers,
fixed small-source and 1% update workloads, and at least eight fresh process
pairs per cell. Development plans may use fewer cohorts and smaller corpora;
their overall numeric acceptance flag remains false even when individual
diagnostic comparisons pass.

The plan binds separate native-worker and installed SDK archive SHA-256 values
for reference and candidate, corpus fixtures, and an environment record. The
reference store is `sqlite-checkpoint.v1`; the candidate is `sqlite-rows.v1`.
Both use local filesystems, DELETE journaling, EXTRA synchronization (3),
`fullfsync=ON`, and EXCLUSIVE ownership. These labels must be confirmed against the worker's
configuration and OS evidence. They cannot substitute for power-loss testing.
Preserve the signed baseline archives and native-build receipt, candidate build
receipts, installed inventories, machine image, filesystem/mount information,
clock observations, and host-isolation evidence separately.

Earlier development registrations incorrectly declared FULL synchronization.
The signed baseline build source (`a616c860013effe0a1eda6aa7105d0f37bec9946`)
and current native source configure and check EXTRA/3 and fullfsync/1.
The old native producer observations remain preserved with their original
metadata and incomplete, unqualified cohorts. Historical synthetic reducer
controls retain their deliberate passing/failing outcomes as contract tests.
The current reducer refuses that old profile label
and missing/disabled fullfsync. No old registration is edited or promoted by
this correction. A PRAGMA read through a newly opened offline connection cannot
prove the original owner's connection-local synchronization setting.

`schedule(plan)` defines one seed-shuffled sequence of cells. Balanced alternating
treatment order applies within that sequence, starting from the seed parity.
Freeze the explicit schedule and reducer source hash with an independently
reviewed preregistration before collecting primary outcomes. The reducer rejects
conflicting declared treatment order and out-of-order journals, duplicate primary
attempts, reused process identities, and changed artifact/durability bindings.
It verifies identity uniqueness, not the authenticity of OS birth records.
Retries get separate retained evidence and cannot replace a primary failure.

Each `cigar.durable-update-cohort.v1` row represents one fresh installed consumer
and native-owner cohort. It includes the registered cell/variant, declared
process-birth identity, raw-proof SHA-256, peak sampled RSS, updates, concurrent
reads, and restore observations. Keep all raw SDK/native/OS journals and process
birth witnesses; the reducer does not open or authenticate the proof by its hash.

Two warmup mutations precede measured steady, maintenance, and pressure phases.
Each phase contains 12–256 registered mutations and at least 32 read samples.
Warmup outcomes are retained and errors still fail the cohort. The producer must
document what maintenance/pressure actions actually occurred and record their
intervals and filesystem conditions. A phase name alone does not prove checkpoint,
receipt pruning, compaction, or disk-pressure coverage.

Each mutation records intent digest, canonical evidence digest, acknowledgement
status/duration, logical application bytes, separately nullable physical write
bytes, and bounded native phase timings. Cohort-local monotonic start/finish
nanoseconds must agree with reported durations. Mutations are ordered and
non-overlapping. Read intervals must overlap measured write intervals in the
same phase; sequential reads do not qualify as reads during writes. Retain
unknown outcomes, transport failures, partial runs, and missing measurements.
No mutation is automatically retried or inferred successful by this reducer.

Across each pair, every corresponding mutation intent and canonical resulting
evidence digest must match. The canonicalizer must compare actual documents,
edges, source versions, and provenance while separating transient authority
epochs. Its independent correctness is a separate gate. Restore must report
matching final evidence, fresh authority, and actual refusal of old grants and
tickets, with corresponding raw API witnesses.

## Logical and physical write accounting

Use `native-logical` for directly reported application payload bytes, or
`independent-logical-trace` for an independently verified logical-write trace.
Use `unavailable` and null bytes when the exact artifact cannot expose them.
The published 0.14.0 SDK does not expose the new `storage_diagnostics` method.
Do not substitute a later instrumented worker under the same version string.
Its baseline logical writes need measurement from the exact artifact through
independent instrumentation, with overhead and attribution reviewed separately.

Database file size, checkpoint size at the end of a run, filesystem allocated
blocks, and physical I/O counters do not measure the sum of logical application
payloads written across mutations. The reducer leaves missing logical-byte
measurements inconclusive. It does not estimate them from these proxies.
Physical writes remain nullable raw observations and never become a claim
derived from logical bytes.

## Reduction and quantitative gates

The resampling unit is a whole fresh reference/candidate process pair. The
reducer reports both ratios of treatment medians and medians of paired ratios,
with descriptive 95% intervals for paired ratios using
10,000 seeded bootstrap draws when at least eight pairs exist. Individual calls
do not count as independent repetitions. It reports acknowledgement, logical
bytes, sampled RSS, per-phase acknowledgement/read p99, and restore comparisons.

For the 5,000- and 10,000-document fixed small-source cells, measured acknowledgement
medians must be at most half the reference, both overall and in steady state.
Average application bytes per update must be at most 20% of the reference.
Average bytes include every measured maintenance/pressure update; occasional
large writes cannot disappear behind a median byte statistic. Each phase's
read p99 and restore-time paired ratios must be no greater than 1.20. The other
corpus sizes and 1% workloads remain part of the full matrix and tail/restore
checks; their costs and intervals must be reported. Both ratio summaries must
satisfy each applicable numerical bound; a paired-ratio statistic cannot replace
the literal comparison of treatment medians. RSS has no invented storage
gate here; it remains subject to the separate memory and endurance criteria.

Incomplete cohorts or unavailable measurements produce null comparisons rather
than a successful subset. Submitted numeric results do not verify independent
trace correctness, final artifact provenance, host isolation, power-loss safety,
the separate 34 MiB batching case, or the required fault and platform matrix.
`release_qualified` is always false.

```bash
python3.14 -I benchmarks/durable_update_evidence.py \
  --plan /absolute/evidence/registered-storage-plan.json \
  --observations /absolute/evidence/primary-cohorts.jsonl \
  --output /absolute/evidence/storage-evaluation-01.json
```

Output creation is exclusive. Malformed inputs produce a failing receipt and a
nonzero exit; failed/missing primary cohorts remain in the reduction. Input bytes
are hashed before and after analysis and drift prevents numeric acceptance.
The zero exit code means only that the submitted acceptance matrix passed its
conditional numeric checks. It never authorizes a release.
