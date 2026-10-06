# Source document deltas (development candidate)

Python `broker.patch_source(source, expected, documents, removed, provenance)`
and Node `broker.patchSource(source, expected, documents, removed, provenance)`
require the host `source_delta.v1` capability. An older worker is rejected before
dispatch. Full source replacement remains available with its existing defaults.

`expected` is the exact current source epoch/version. `documents` contains named
upserts owned by that source; `removed` names existing documents of that source.
The sets must be disjoint and have distinct IDs. Unknown deletions, wrong source
ownership, stale revisions, invalid provenance and exceeded limits reject the
entire delta. All validation and changed-document indexing complete before live
mutation. Unchanged documents retain their index identity. A content or metadata
change advances source authority; an identical no-op preserves it.

The delta uses the ordinary complete source provenance record. Derived sources
become stale when their recorded input revision changes. Deleting referenced
evidence retains incoming hard edges and their ownership so consumers fail
closed; repair edges explicitly using `set_edge`/`setEdge` and its source CAS.
Deletion never silently repairs relations or reassigns a withdrawn ID to another
source. A withdrawn source retains its revision tombstone.

In durable mode, the worker commits changed document rows, source metadata,
relations, root identity and receipt in one transaction before acknowledgement.
A post-dispatch transport or storage failure remains an unknown outcome. There
is no automatic retry. The ordinary source receipt reports revision and counts.
For explicit reconciliation, first call Python `prepare_source_delta` or Node
`prepareSourceDelta` with the exact source precondition and intent. Retain its
identity before calling `patch_source_checked` / `patchSourceChecked`. After an
uncertain response, call `source_delta_receipt` / `sourceDeltaReceipt` with that
identity. These APIs require `source_delta_receipts.v1`. A source revision alone
cannot prove an ambiguous outcome.

Preparation grants no authority and changes no evidence. The native worker
normalizes upserts by document ID, deletions as a distinct sorted set, and derived
provenance inputs by source. The payload digest covers operation, domain, source,
exact epoch/version precondition, complete document bytes and provenance. It is
a digest of admitted delta intent, not the entire post-update source or graph.
Text, line ranges and parser metadata remain exact. SDKs use the native
normalizer rather than guessing canonical bytes. A fresh 256-bit nonce separates
independently submitted intents. The request key binds domain, operation, nonce
and payload digest through a separate digest domain. Reusing an identity with
different normalized content fails before mutation, even after proof is gone.
Another writer can make the prepared precondition stale before application.

Status is `admitted` with exact identity, historical admitted revision and
retention timestamps, or `unknown` without an inferred outcome. Proof remains
historical after a later source change; its old epoch grants no new CAS
authority. Invalid or cross-domain identities fail. Repeated checked dispatch
with retained proof is rejected rather than executed again. Lookup never mutates.

Durable checked deltas place proof in the same hash-chained SQLite event
transaction as evidence and source revisions before acknowledgement. Recovery
can return retained historical proof while broker authority has a fresh epoch.
Same-codec backup/restore preserves this journal. Codec migration does not promise
receipt preservation: missing proof is unknown. Preserve the original backup.

Lifetime is explicit, 1..=300000 ms, default 300000 ms, beginning at admission
before durable commit. Lookup never renews it. Live owners enforce monotonic
caps. Wall time before receipt capture yields unknown; recovered proof also
remains subject to storage clock checks. The configured 1..=4096 journal events
can prune proof sooner, including on resume. Memory mode retains at most 256
content-free proofs and rejects a new checked operation at capacity before
mutation; process replacement loses all memory proofs. The persistent monotonic
index holds at most 4096 metadata entries; an evicted current-owner cap yields
unknown. Expiry, pressure and absent proof never imply success or safe retry.
Applications reconcile their authoritative upstream intent when status is unknown.

Local tests cover atomic ownership/CAS rejection, replacement equivalence,
unchanged index and byte identity, 1% document-row updates, fresh recovery and
both SDKs' unsupported-worker behavior. See `document-rows-tests-01` and
`source-delta-sdk-tests-01` development receipts. Physical writes, matched latency,
process-kill/pressure/platform and final distribution qualification remain open.
