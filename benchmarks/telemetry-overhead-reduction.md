# Independent telemetry overhead numerical replay

Status: implemented numerical component, with 17 passing synthetic contract
tests and Ruff check/format verification. No actual study observations, native
execution, provider, privacy, lifecycle, overhead or release admission follows.

Maintained files are `benchmarks/telemetry_overhead_reduce.py`,
`benchmarks/test_telemetry_overhead_reduce.py` and this document as
`benchmarks/telemetry-overhead-reduction.md`. The reducer uses only the Python
standard library and does not import the SDK, OpenTelemetry, actors, coordinator
or existing broker reducer. Ordinary benchmark unittest discovery includes it.

## Frozen raw contract

The original `broker_load.v1.json` is identified by the reducer's exact
`FIXTURE_SHA256`. All its configuration remains the actor/coordinator contract:
128 shared/64 private/64 pair documents, 256-byte bodies, three required
documents, 1024 tokens, mixed twelve slots, SQLite, one lane, two warmups,
3000-ms measurement, 10000-cycle ceiling and 5000-ms call timeout. The reducer
independently fixes the original numerical gates: 100-ms start skew, compile
nearest-rank p95 <=250 ms and p99 <=900 ms, >=5 complete cycles/s per actor,
per-runtime completion min/max >=0.8 and Jain >=0.95, zero unexpected failures.
Corpus/warmup/store/call-timeout implementation cannot be established from the
original raw timing response; provenance and independent semantic replay remain
required. `original_gates_satisfied` means these recomputable numerical gates.

A study contains exactly `schema`, `registration`, `cells`. The in-memory API
schema is `cigar.telemetry-overhead.raw.v1`. The CLI uses the equivalent
`cigar.telemetry-overhead.manifest.v1` where raw actor objects are replaced by
bounded file references. Registration has exactly:

- `seed`: an integer 0..2^63-1, frozen before any candidate observations.
- `order`: eight complete three-mode lists returned by `treatment_order(seed)`.
  Order is SHA256 byte ranking of `order-v1:{seed}:{block}:{mode}`. No retries or
  reordered/missing/duplicate treatments are admitted.
- `slots`: twelve literal runtime names, even Python and odd Node.
- `expected_rendered_sha256`: twelve lowercase 64-hex expected rendered digests,
  independently preregistered from the exact same fixture. Never learn these
  solely from the candidate treatment. Registration authenticity is external.
- `fixture_sha256`: exact original fixture bytes' SHA256, not a selectable gate.

Cells appear in block 0..7 order and within each block in the frozen treatment
order; each has exactly `block`, `mode`, `start_at_ms`, `actors`. Mode is
`disabled`, `healthy` or `outage`. `actors` has all twelve ordered slots. Every
actor is the original measure response with explicit `slot` and `runtime`:
`status`, `kind`, `samples`, `actual_start_ms`, `finish_ms`,
`monotonic_window_ms`, `capped`, `duration_ms`, `native_timing`, `attempted`.
Status/kind are `ok`/`measure`; duration is exactly3000. Sequence is contiguous
from zero, lane exactly0, attempted equals sample count, with 1..10000 samples.
Empty/missing actor data is malformed and refuses replay. An unexpected
operation error, cap, insufficient window/progress, mismatched expected digest,
or skew is a retained failed numerical decision, never a favorable omission.
A failed coordinator/actor without a complete measure record is an incomplete
study, not a numerical pass; preserve its separate raw failure evidence.

Each unchanged sample has exactly `sequence`, `lane`, `compile`, `forget`,
`rendered_sha256`. Operations have `status`, `elapsed_ms`, `timing`; errors add
`code`, `dispatched`, harness errors add `kind`. Codes/kinds are validated but
not echoed. Successful Python calls require validated queue/service integer
microseconds; Node requires timing null. A failed compile cannot produce a
forget or digest. A successful compile with missing/failed forget fails. A
complete cycle requires both successes. Successful compile latencies include
original context validation and hashing in both original actors; do not label
these as SDK-internal-only timings. Forget latencies retain original boundaries.

All supplied numbers exclude bool, negative, NaN and infinity. Latency/clock
numbers are <=2^53-1, decimal significands <=32 digits and exponents -400..16,
checked before rational allocation. This includes original finite double values
without allowing short unbounded-exponent allocation attacks. Integer parsing
is limited to19 digits. Summed sequential operation elapsed exceeding the
actor's observed monotonic window is an explicit numerical failure, with excess
reported; no unexplained rounding slack or invented operation intervals. Raw
wall/monotonic clocks cannot establish actual blocked-export/native overlap.

## Bounded CLI and complete raw retention

Invoke `python -I -B benchmarks/telemetry_overhead_reduce.py MANIFEST NEW_REPORT`.
The JSON manifest is <=1MiB, nesting <=16, with duplicate keys and nonfinite
constants rejected. Each actor reference has exactly `file`, `bytes`, `sha256`.
The filename must be exactly `block-{block}-{mode}-slot-{slot:02d}.json` beside
the manifest; absolute/foreign/parent-traversal paths cannot be supplied. There
are 288 distinct named files, each <=16MiB (the original actor response cap),
so the input contract supports up to 4.5GiB raw without loading that aggregate.
Actors/coordinator must preserve this original response cap when adding the two
identity fields. One actor body is processed at a time. The reducer retains
per-cell summaries/medians, not all actor bodies. Arrays remain bounded by the
original10000 rows. JSON parser allocation is bounded by one16MiB body, not
claimed to have an independently measured heap peak.

Input directory and final leaves use no-follow opens; each regular-file body
joins lexical-before, opened FD, FD-after and lexical-after dev/inode/size/
mtime/ctime/UID/mode/nlink, plus manifest size/SHA. This is a bounded local input
reader, not independent provenance admission or a general filesystem sandbox.
Every raw actor file and the exact manifest must be retained externally. The
report joins manifest SHA/bytes, whose288 pins identify complete original error
rows. Every unexpected error is counted; output contains at most16 sequence/
operation/status representatives per actor, with total count and explicit raw
retention reference rather than arbitrary exception strings. There is no error
resampling or denominator repair. Reports are <=4MiB, exclusive O_EXCL/no-follow
0600 new files and fsynced. Oversize/changed input or output, incomplete write,
or any malformed field refuses; an acquired partial output is preserved, never
replaced. CLI0 means numerical criteria only;1 means complete failed numerical
criteria;2 is malformed/IO/resource refusal. No raw exception, path, code or
caller value is echoed. Parent/coordinator owns finite process and cleanup
bounds, directory publication durability and complete original-attempt custody.
This CLI's directory-FD implementation is POSIX; no Windows qualification claim.

## Independent statistics

For every cell and slot, report successful-call median, nearest-rank p95/p99,
maximum, both operation sample populations through complete raw references,
complete/attempted cycles, errors, cycles/s, context parity and fairness. No
pooling across runtimes, slots, operations or modes.

For each healthy/outage x12slots x2operations, compute median(eight enabled
cell medians)/median(eight disabled cell medians)-1. Zero disabled medians refuse;
empty successful populations are unavailable and fail. Exact rational comparison
`enabled*20 < disabled*21` rejects exactly5%, including decimal0.105/0.1. Negative
overhead is allowed; negative raw latency is not. Exact rational overhead and
interval endpoints accompany display floats; unrepresentable display values
are null, never nonfinite JSON or an altered decision.

Use exactly10000 whole-block paired resamples, shared by all48 comparisons. Draw
`d` is the low3bits of the first8 bytes of
SHA256(`bootstrap-v1:{seed}:{d}`). Resample all treatments/actors together using
these complete block indices. Output retains seed, index-stream SHA and95%
nearest-rank percentile intervals. These intervals are descriptive, not an
additional acceptance threshold. At most48 exact input-vector calculation keys
may reuse identical mathematical estimates; this does not pool samples or
change any slot's result or number of prescribed draws.

`numerical_criteria_satisfied` requires all original numerical gates AND all48
strict overhead comparisons. Even true leaves `provider_qualified`,
`lifecycle_qualified`, `overhead_qualified`, `release_qualified` false. Future
versioned actor/coordinator receipts must independently establish actual provider
use, readiness, genuine timed outage overlap, resource privacy, drops, queue/RSS
bounds, context-source/scope/token semantics, source and installed identities,
original attempts, host reservation, actual owned-process disposal and original
finite deadlines. Claimed booleans cannot substitute for any of these.

## Validation and use

All 17 synthetic methods passed in 1.762 seconds on Python 3.14.7 / Darwin
ARM64, alongside Ruff check/format. The original bounded run and independent
review are recorded in the release execution tracker. No performance study or
SDK/native workload ran. Ordinary validation is
`python -I -B -m unittest discover -s benchmarks -p test_telemetry_overhead_reduce.py -v`
under canonical original180-second aggregate/30-second command/fixed5 cleanup.
All numerical fixtures in the unittest file are explicit synthetic contracts.
Tests include complete primary10000-draw API and manifest/CLI replays, exact5%,
slower isolated outage/forget, error accounting, original gates, strict order,
slot/mode/sequence refusals, bounded exponent/depth/duplicate-key parsing,
no-follow/contained pinned input and exclusive output. No actual enabled-mode
observations or overhead acceptance result is present.
