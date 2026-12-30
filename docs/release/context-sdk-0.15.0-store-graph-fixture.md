# Native graph store correctness fixture

`benchmarks/store_graph_fixture.py` preregisters one synthetic relationship and
provenance fixture before starting any worker. It uses explicit Python/Node SDK
and worker bindings and the SDK-free
[closed-store verifier](context-sdk-0.15.0-store-state-evidence.md). The fixture
declares expected final contents separately from actor results and database
readback. It is a correctness study with no latency or memory measurement.

Four conditions run separately: published checkpoint control and development
document rows, each through Python and Node. Fourteen registered operations
cover all four relationship kinds, symmetric contradictions, a withdrawn
dependency with retained ownership, stale historical derivation, changed
multiline Unicode/CRLF text with non-default line offsets, and edge/source
no-ops that must preserve versions. Expected source versions are checked at
every mutation boundary; final source provenance is checked separately. The final graph has four live documents,
five sources, five directed edges and five owners; the derived source records
primary version 4 while primary is now version 5.

After the first owner closes, the independent decoder verifies every stored
document, version, provenance field, relationship and owner against the frozen
expectation. A second actor reopens the same store and checks restored host
metadata under a fresh epoch. The closed store is decoded again. This exercises
document rows whose source images retain their original epoch while the relation
envelope has the recovery epoch; lineage is validated against each original row
before normalization. All four conditions must yield the same semantic state
hash. No live store is copied.

A final startup requests a three-document limit for the four-document graph.
The native checkpoint control must refuse with `Integrity` and the document-row
decoder with `Quota`. Neither response is replaced with a generic transport
failure. Full database and empty-journal file identities must remain equal
across this refused recovery. The coordinator independently probes each actor's
fresh POSIX process group after exit; any retained descendant fails the condition
and triggers cleanup of that owned group. The raw SDK result and process-family
disposition remain in each actor receipt.

Bindings use the same closed shape as the
[durable development producer](context-sdk-0.15.0-durable-producer.md): `python`,
`node`, and `variants` with `reference`/`candidate`, each containing `worker`,
`python_sdk` and `node_sdk`. Python SDK paths are import roots containing
`cigar_sdk`; Node paths contain compiled `context-api.js`. Executables must
already have required runtime dependencies. Use a fresh absolute output:

```text
python benchmarks/store_graph_fixture.py --bindings /absolute/bindings.json --output /absolute/new-graph-study
```

For a rolling journal-pruning correctness control, add `--journal-records 3`.
The selected bound (1..8) is registered before execution and passed through both
SDKs to the native store. After the fourteen operations, the closed decoder must
observe a nonzero anchor and exactly the bounded number of journal records.
Reopening must add exactly one resume record and advance the anchor, while full
evidence stays equal. Journal-chain validation still checks the retained anchor,
each receipt and the final state root. This witnesses actual receipt pruning,
not physical space reclamation, a timed mixed-load maintenance phase, VACUUM,
checkpoint cost, or storage pressure. Historical fixtures retain their defaults.

The coordinator records full selected SDK closures, runtime/worker identities,
four harness hashes, explicit treatment order and the fixture/expectation before
execution. Actors receive only synthetic configuration and selected local paths.
No grant or context ticket is created. Their environment omits model credentials,
SDK worker overrides and Node startup options. Standard output and error have a
size watchdog, each actor has a deadline, and failures never retry a mutation.
Existing output directories and evidence files are never overwritten. Source
closures are checked again at the end. This POSIX harness does not qualify
Windows descendant cleanup or prove an archive installation.

The fixture covers permanent evidence. Finite freshness and its current-clock
recovery caps remain a separate gate. Graceful reopen/refusal establishes no
power-loss, storage-pressure, physical-write or latency result. Signed archives,
final candidate artifact verification, independent OS/environment authenticity,
matched acceptance cohorts and all supported platforms remain required.
`release_qualified`, `performance_qualified`, `power_loss_qualified`,
`finite_freshness_qualified` and `archive_install_verified` stay false.
