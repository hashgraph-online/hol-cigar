# Full-state backup, restore and migration controls

`benchmarks/store_maintenance_fixture.py` applies the development worker's
offline maintenance CLI to previously verified synthetic graph stores. It
preserves the original stores and uses a fresh directory for each output.

```text
python benchmarks/store_maintenance_fixture.py --bindings /absolute/bindings.json --source-study /absolute/verified-graph-study --output /absolute/new-maintenance-study
```

The source study must contain the four Python/Node checkpoint/row combinations,
their separate full-state expectation and their successful recovery receipts.
The fixture registers exact runtime, SDK, worker, harness, source-store and
expectation identities before execution. Each source is independently decoded
before maintenance. Every source and frozen backup must remain byte-identical.

For each combination the candidate maintenance worker verifies the source,
creates an exact database backup with a matching manifest, and restores the
backup into another fresh directory. Checkpoint backups additionally migrate
into schema-3 row stores. The SDK-free closed-store decoder compares every
document byte, non-default line location, source version, provenance dependency,
directed edge and withdrawn-source edge owner with the separately registered
expectation. A new SDK owner then opens each restored or migrated store under a
fresh authority epoch. Another closed-state decode requires identical complete
evidence and exactly one additional resume receipt.

Activation uses the candidate native worker for both codecs. Restored checkpoint
stores retain their signed SDK client binding; migrated stores use the candidate
SDK. This checks the new worker's compatibility with an older SDK and checkpoint
format. It is not an execution claim for the unchanged signed native worker.
Pruned source journals are reopened with the larger default allowance, requiring
the existing anchor to remain intact while the retained suffix grows.

Wrong-domain verification, an existing backup destination, a missing manifest
and a corrupt manifest each require a specific failure code and the documented
reconciliation instruction. Manifest refusals must create no destination and
leave their source bytes unchanged. Missing, generic, timed-out or retained
process outcomes cannot count as an expected refusal. Each owned process group
has a deadline, output bound and closure check. Maintenance itself starts no
agent listener; explicit activation uses owned local broker sockets.

The database copy and manifest hashes establish local consistency. The manifest
is unsigned and does not authenticate a publisher or external audit authority.
The native normalized evidence identity is different from the decoder's full
semantic state hash; the two are compared within their own respective domains.
Once a restored output is activated its frozen manifest no longer describes the
updated database. Frozen backups stay separate from those active outputs.

These controls cover permanent synthetic evidence and graceful offline
maintenance. They do not establish finite-cap preservation, old-grant/ticket
revocation, process-kill or power-loss durability, restore latency, physical
write savings, supported-platform execution or final installed distributions.
Those remain separate release gates. Raw requests, replies, closed-state audits
and failed attempts are retained; all release and performance flags stay false.
