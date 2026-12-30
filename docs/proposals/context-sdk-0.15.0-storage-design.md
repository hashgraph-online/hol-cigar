# Incremental storage design decision

Status: development document-row implementation; no durable-update release
gate has passed. The compatibility checkpoint store remains supported.

The first phase diagnostic (`storage-phases-debug-01`) used the newly instrumented
debug worker, two warmup updates and five measured updates of one small source,
with 100 and 1,000 other retained documents. This host has unrelated workloads;
these values identify work to eliminate and are not matched performance evidence.

| Retained documents plus small source | Median mutation/indexing | Median capture | Median encoding | Median hashing | Median SQLite statements | Median durable commit | Logical checkpoint bytes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 101 | 231 µs | 3,337 µs | 790 µs | 276 µs | 258 µs | 16,950 µs | 23,025 |
| 1,001 | 247 µs | 31,069 µs | 7,866 µs | 2,687 µs | 233 µs | 17,602 µs | 222,825 |

Mutation cost stayed similar in this fixture. Capture, encoding and hashing
increased with the retained corpus while the small update and 330-byte receipt
remained fixed. Capture includes bounded state measurement and an internal full
state digest; it is not just object copying. Changing SQLite journal mode cannot
remove that repeated work. Durable commit includes SQLite's synchronization
boundary and has a material fixed cost on this host.

Use versioned document/source/edge rows as the first incremental implementation.
Persist affected evidence, source revisions, provenance/freshness, graph revision
and the corresponding receipt in one transaction. Track changed rows and their
canonical hashes; an update must not reconstruct/encode/hash the entire evidence
checkpoint. Recovery may rebuild indexes and verify every retained row before
creating fresh authority. Database/journal/transient bounds remain explicit.

A delta log is a viable comparison design, but its records must contain admitted
evidence and edge changes, rather than reusing metadata-only receipts. It adds a
bounded replay/compaction policy and periodic full checkpoint costs. Those costs
would move work into maintenance and require compaction crash/pressure coverage.
The current diagnostic identifies full-image work as an avoidable cost and gives
no reason to prefer that additional maintenance path. This is a design rationale,
not a release claim that a row store beats a fully qualified delta-log alternative.

The bounded `storage-layout-spike-01` now compares keyed source rows against an
eight-update replay log that checkpoints every four updates. The stand-in codec
uses synthetic source/document payloads, not native recovery authority. At
101/1,001 documents, both layouts independently reconstruct identical terminal
state after every transaction. Rows bind 808 bytes across the eight small-source
updates; the log binds 40,324/394,924 bytes including its two full checkpoints.
This diagnostic supports avoiding periodic corpus rewrites for this fixture; it
does not settle different compaction schedules, large within-source changes,
physical writes or native latency. The native 5,000/10,000-document and 1% update
qualification measurements remain due.

The opt-in native `sqlite-rows.v1` mode now stores source metadata, canonical
document rows and a
relation/ownership envelope and bounded receipt chain in one SQLite transaction.
It retains only source/document hashes and lengths, not a complete encoded corpus, in its
store object. The legacy public storage options and `Init` remain unchanged;
`InitRows` explicitly requests schema 3 and never opens schema 1 or falls back to
memory. Python uses `storage_mode="sqlite-rows.v1"`; Node uses
`storageMode: "sqlite-rows.v1"` alongside the required private storage directory.
The worker confirms `storage.sqlite-rows.v1` and the exact requested mode.

Native diagnostics in `storage-rows-debug-01` observe 1,048 logical source,
relation and receipt bytes per small update at both 101 and 1,001 documents,
with median row encoding/hash times 141/142 microseconds. Durable synchronization
still dominates this debug shared-host fixture. These are diagnostic observations,
not a matched release comparison or a passed speed/write gate.

The earlier schema-2 source-image prototype and its diagnostic receipts remain
historical. Schema 3 rejects those development databases explicitly; there is no
automatic in-place upgrade. Original schema-1 checkpoints remain supported and
can be copied through the verified migration tool.

Host-only `source_delta.v1` supports exact revision-checked named upserts and
withdrawals without reindexing unchanged documents. Document deltas serialize only
touched document bytes; complete replacements compare document hashes and skip
unchanged row writes. Source provenance/freshness and the relation envelope still
commit atomically with document rows and receipts. The global relationship
envelope and bounded hash inventory are processed at each commit; their scaling
costs remain part of qualification. A 100-document single-source correctness test
changes one document, preserves untouched bytes and verifies fresh recovery and
corruption rejection. Its logical-byte assertion is not a physical-write or
latency gate. Paired SDK delta helpers and matched 5,000/10,000-document workloads
remain pending.

Offline read-only verify/backup/restore and checkpoint migration are implemented;
see [maintenance](../release/context-sdk-0.15.0-storage-maintenance.md). Native
unwind-boundary tests pass locally. Process-kill/pressure/platform and exact
artifact qualification remain pending. Do not activate this development format
as a qualified replacement for the original store.

Expiry must not be extended when untouched rows span several commits: retain a
per-row capture time/monotonic remaining cap and check wall-clock rollback on
recovery. Provenance lineage is evidence, so its internal epoch references may be
rebound after verification; grants, tickets, reviews and execution bindings must
never be stored/restored. Dangling edge ownership and withdrawn-source tombstones
must survive. Set-edge mutations can affect both endpoint sources. These cases
must pass native/SDK crash tests before migration tooling can rely on the format.

Migration is an explicit verified copy into a new private directory, preserving
the original backup. A store mode cannot silently fall back or overwrite the only
checkpoint copy. Backup/restore must reject active ownership, wrong domains,
unknown schemas and corrupt or truncated archives.

`storage_diagnostics.v1` is a host-only negotiated capability. It exposes a single
fixed-size successful-commit sample: capture, encoding, hashing, SQLite statements,
durable commit, total persistence path and unattributed time. Mutation/indexing is
reported separately. Residual time covers receipt work, path verification and
other uninstrumented overhead; it must not be discarded. Checkpoint/receipt bytes
are logical serialized payload sizes, not physical write counts or proof of an
80% reduction. Physical filesystem/SQLite write measurements remain separate.

## Row commit phase accounting

Row diagnostics now add `unattributed_us`: total commit-path time minus the
non-overlapping row encoding/hash, SQLite statements and durable commit times,
using saturating integer arithmetic for rounded microseconds. It includes work
outside those phases such as protected-path verification and in-memory metadata
updates; it is not evidence of a particular I/O bottleneck. The additive SDK field
is optional for older development workers. `application_bytes` and `receipt_bytes`
remain logical application payload, not physical disk traffic. Physical-write
qualification needs a separately identified operating-system measurement witness.

`ranked-streaming-native-01/followup-result.json` binds full source-bound native
checks; paired storage/rank regression checks are in
`ranked-streaming-sdk-01/result.json`. These are local correctness checks and do
not qualify latency, write amplification, platform or endurance gates.
