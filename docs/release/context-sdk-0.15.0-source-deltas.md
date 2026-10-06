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
is no automatic retry. The returned ordinary source receipt reports admitted
revision and document counts; it is not yet a request-key reconciliation receipt.
The required bounded request identity/content-digest lookup and retention/expiry
contract are still being implemented. A current source revision alone cannot
prove which operation succeeded after an ambiguous outcome.

Local tests cover atomic ownership/CAS rejection, replacement equivalence,
unchanged index and byte identity, 1% document-row updates, fresh recovery and
both SDKs' unsupported-worker behavior. See `document-rows-tests-01` and
`source-delta-sdk-tests-01` development receipts. Physical writes, matched latency,
process-kill/pressure/platform and final distribution qualification remain open.
