# Matched durable-update development producer

`benchmarks/durable_update_producer.py` launches separate fresh Python and Node
host actors for every registered cohort. It compares an explicit published
checkpoint worker/SDK with the development document-row worker/SDK. It consumes
the closed development matrix from the independent
[durability reducer](context-sdk-0.15.0-durable-evaluation.md), with seeded
treatment order, both host runtimes, both update workloads, two warmups and
three named phases. It currently accepts at most 1,000 documents, 12 updates per
phase and one cohort per cell. It cannot request an acceptance study.

The small-source workload retains the corpus and replaces one separate document.
The one-percent workload updates the first `max(1, floor(count/100))` corpus
documents. The published treatment replaces the complete affected source;
the candidate treatment sends named document deltas. Both retain the same exact
normalized intent, including the source-version precondition and host provenance.
The coordinator validates each returned intent against the registered schedule.
An uncertain response ends that primary mutation sequence; no mutation is retried.

Supply a local JSON bindings file with exactly `python`, `node`, and `variants`.
Each of `reference` and `candidate` contains `worker`, `python_sdk`, and
`node_sdk`. All executable and SDK paths are absolute. `python_sdk` is the import
root containing `cigar_sdk`; `node_sdk` is the compiled directory containing
`context-api.js`. The Python executable must already have any SDK runtime
dependencies. The local-only Node entry does not require the remote client.
Use a new absolute output directory:

```text
python benchmarks/durable_update_producer.py --bindings /absolute/bindings.json --output /absolute/new-study --counts 100 --seed 1500
```

The producer freezes its six harness files (including the raw-copy helper and
independent closed-store decoder), records full selected SDK file
closures, executable/worker identities, fixtures, environment and the seeded plan
before execution. Actors use those explicit SDK paths and workers. This driver
does **not** prove a fresh archive installation or authenticate a source build;
those remain separate exact-distribution checks. A selected SDK closure hash is
not a registry signature or an archive hash. Historical signed archives remain
unchanged. Source and executable stability must be reviewed in the retained
inventory alongside the raw proof.

ACK durations cover only the actual SDK mutation call, from a cohort-relative
monotonic clock. Four separate restricted clients attempt concurrent compile
reads during every measured update. Every read attempt is retained, including
failed and non-overlapping intervals. ACK durations are not padded to manufacture
overlap. Forget operations follow those reads and are outside their compile
intervals. The reducer rejects reads that did not overlap a registered write.

After each successful ACK, the actor compiles all admitted fixture documents in
batches and retains the actual native text and complete citations, plus the
host's actual source revisions and provenance. These proof reads occur outside
the measured ACK interval and contribute overhead and resource pressure to the
cohort. They must not be mistaken for a neutral acceptance measurement method.
The coordinator hashes a strict projection that excludes only transient source
epochs and graph-routing identities; document digests, citation line bounds,
source-version strings, text and provenance stay bound. Unexpected lineage in
this deliberately edge-free fixture is rejected instead of silently removed.
These per-update SDK reads do not independently decode storage. The additional
phase snapshots described below use the separate closed-store decoder.

The final successful cohort closes the original owner, reopens the same store,
compiles the recovered evidence under a fresh grant, retargets the **old** grant
to the recovered endpoint and checks refusal, then checks that the old ticket is
refused under the fresh grant. A closed original port is insufficient as a grant
revocation witness. Only broker startup is timed as restore latency; subsequent
evidence and refusal checks are retained separately in the raw proof.

The new phase observer is implemented but awaits a separately registered native
correctness run. Both variants explicitly use `max_journal_records=3`. After
updates 13, 25 and 37, the actor has received the successful mutation ACK, waited
for all concurrent reads and their ticket cleanup, and completed the per-update
proof reads. It starts no next mutation until its separate Python copy process
returns. Unknown mutations, failed reads or failed proof cleanup prevent copies.
The final copy follows fresh recovery and the actual native child terminal wait
performed by broker close. The native PID is not observed or invented.

The copy process never opens a SQLite connection to the live original. It bounds
the database to 1 GiB, rejects symlinks, WAL/SHM and any nonempty rollback journal,
and checks source identity and SHA-256 before and after the copy. A stable empty
DELETE journal is permitted. Copy work has a 30-second loop limit; the parent
enforces a 120-second total helper deadline including both hashes and decoding.
Failure keeps partial copies, configuration, stdout/stderr and a failure record.
These harness quiescence declarations and stable hashes are not proof that an
arbitrary live store can safely be copied. SQLite's [corruption guidance](https://sqlite.org/howtocorrupt.html)
requires no transaction throughout raw copying and warns that raw open/read/close
in the SQLite-owning process can release POSIX locks. The helper is a distinct
process from that native owner; this is not a public online-backup API.

Only the copy is opened by `store_state_evidence.py`. Expected full permanent
state comes from the frozen corpus seed and admitted-intent schedule, with exact
document bytes, default start line 1, source versions and provenance. The fixture
has no edges or edge owners, and their empty maps are checked. Phase sequence
numbers must be 16, 28 and 40; the final recovered sequence must be 41. The three
retained journal records imply anchors 13, 25, 37 and 38. The registered native
run must verify those counts to establish actual rolling pruning. These ordinary CAS updates do not use
checked request keys, so this is not a reconciliation-receipt test. Supplemental
proofs retain exact state/retention results and cleanup or missing-snapshot
diagnostics independently of the deliberately incomplete performance rows.
Observer hashing, copying and decoding are outside ACK timing but add host work
and contention; no acceptance performance claim follows.

Current limitations deliberately make all cohort rows incomplete:

- Rolling journal retention and complete edge-free phase-state witnesses are now
  implemented, with native qualification pending. Near-storage-quota pressure
  remains unexercised; the `storage-pressure` phase name never proves pressure.
- The published 0.14 SDK lacks the new storage-phase and logical-byte RPC.
  Its `application_bytes` and native phases are null, with byte method
  `unavailable`. Database sizes, filesystem writes and current-worker values
  never substitute for published logical application bytes.
- Candidate native phase values and application bytes are logical payload
  observations, not physical disk writes. Physical write bytes remain null.
- Simultaneous process RSS and independent OS birth replay are pending. An actor
  retains its PID plus hashed OS start-time observation; failed startup proof
  uses a clearly unverified surrogate identity and never qualifies memory.
- Nonempty-edge replay, physical filesystem/durability witnesses, isolated
  hosts, matched acceptance cohorts and final candidate archives remain pending.

Raw stdout/stderr, timeouts, projection failures and every primary row remain in
distinct study directories. The actor has a five-minute deadline and bounded
output watchdog. Its failure code contains only a fixed SDK or exception class;
grant secrets and context tickets are never written to observations. Synthetic
fixture text is deliberately retained as evidence. No external corpus, model,
cloud resource, forced GC or unrelated process is used. `release_qualified` is
always false; the numeric reducer cannot promote this development run into a
release result.

Before any new native producer run, coordinator descendant cleanup still needs
qualification: its current timeout kills and waits for the actor PID only.
That does not prove terminal native/helper descendants. Four individually
120-second helper limits can also exceed the 300-second actor registration.
Closed synthetic database tests do not waive this execution gate.

Local source qualification is recorded separately from native evidence:
`durable-snapshot-source-checks-02` ran 57 closed-database methods (7 new snapshot,
12 producer and 38 independent decoder methods), all passing. That receipt
remains overall false because the additionally requested import-order rules
reported six I001 diagnostics. Source03 passed the repository's established
E4/E7/E9/F benchmark lint policy, then failed two producer typing diagnostics.
Only an explicit list annotation and schema-validated return cast were corrected;
the 57 methods were not repeated. Source04 (SHA256
`ad47655a3333c43fdd65886f1fe9f8535af113e4202e6fb245ff68d102161b6d`)
passes established-policy lint, strict mypy on helper/producer and Node syntax.
Expanded import-order rules remain unqualified, and the failed/unexecuted
predecessor plans and logs remain preserved. Independent audit04 (SHA256
`904f79f60c72ad3d21d5fdc75ef7f39f782862da0e55bfe4067a18c1259c658e`)
verifies all 1,165 final bindings, three terminal commands and the separate
57-method receipt/type-only delta. No native producer, live-copy, performance,
physical pressure, reconciliation-receipt or release qualification follows.

New registrations inherit the corrected EXTRA/3 and fullfsync/1 profile from the
reducer. Earlier producer studies declared FULL in error; their original files
remain unchanged and incomplete. See the [profile erratum](context-sdk-0.15.0-durable-evaluation.md).
This corrects a declaration, not a native durability mode or a power-loss claim.
