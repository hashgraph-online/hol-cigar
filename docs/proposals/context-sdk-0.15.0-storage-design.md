# Incremental storage design decision

Status: development decision for a row-store prototype; no durable-update release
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
not a measured claim that a row store beats an implemented delta-log alternative.
The short comparative spike and 5,000/10,000-document measurements are still due.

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
