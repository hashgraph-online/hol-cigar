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

The producer freezes its four harness files, records full selected SDK file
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
This is not an independent decoder of the complete stored graph or its edges.

The final successful cohort closes the original owner, reopens the same store,
compiles the recovered evidence under a fresh grant, retargets the **old** grant
to the recovered endpoint and checks refusal, then checks that the old ticket is
refused under the fresh grant. A closed original port is insufficient as a grant
revocation witness. Only broker startup is timed as restore latency; subsequent
evidence and refusal checks are retained separately in the raw proof.

Current limitations deliberately make all cohort rows incomplete:

- Phase names are labels only. Actual checkpoint/journal-maintenance and
  near-storage-quota pressure witnesses are pending. The actor records this
  limitation rather than reporting those conditions as exercised.
- The published 0.14 SDK lacks the new storage-phase and logical-byte RPC.
  Its `application_bytes` and native phases are null, with byte method
  `unavailable`. Database sizes, filesystem writes and current-worker values
  never substitute for published logical application bytes.
- Candidate native phase values and application bytes are logical payload
  observations, not physical disk writes. Physical write bytes remain null.
- Simultaneous process RSS and independent OS birth replay are pending. An actor
  retains its PID plus hashed OS start-time observation; failed startup proof
  uses a clearly unverified surrogate identity and never qualifies memory.
- Independent full-state/edge replay, filesystem/durability witnesses, isolated
  hosts, matched acceptance cohorts and final candidate archives remain pending.

Raw stdout/stderr, timeouts, projection failures and every primary row remain in
distinct study directories. The actor has a five-minute deadline and bounded
output watchdog. Its failure code contains only a fixed SDK or exception class;
grant secrets and context tickets are never written to observations. Synthetic
fixture text is deliberately retained as evidence. No external corpus, model,
cloud resource, forced GC or unrelated process is used. `release_qualified` is
always false; the numeric reducer cannot promote this development run into a
release result.

New registrations inherit the corrected EXTRA/3 and fullfsync/1 profile from the
reducer. Earlier producer studies declared FULL in error; their original files
remain unchanged and incomplete. See the [profile erratum](context-sdk-0.15.0-durable-evaluation.md).
This corrects a declaration, not a native durability mode or a power-loss claim.
