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

The producer freezes its seven runtime harness files (including the raw-copy
helper, ownership guardian and independent closed-store decoder), records full selected SDK file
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

The phase observer is verified by the separately registered count1, edge-free
native correctness matrix recorded below. Both variants explicitly use `max_journal_records=3`. After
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
retained journal records imply anchors 13, 25, 37 and 38. The registered count1, edge-free native matrix verifies these exact counts
and actual rolling journal pruning. These ordinary CAS updates do not use
checked request keys, so this is not a reconciliation-receipt test. Supplemental
proofs retain exact state/retention results and cleanup or missing-snapshot
diagnostics independently of the deliberately incomplete performance rows.
Observer hashing, copying and decoding are outside ACK timing but add host work
and contention; no acceptance performance claim follows.

Current limitations deliberately make all cohort rows incomplete:

- Rolling journal retention and complete edge-free phase-state witnesses are now
  verified in the bounded count1 native matrix. Near-storage-quota pressure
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
- The separate fixed nonempty graph profile is qualified below. Physical
  filesystem/durability witnesses, isolated hosts, matched acceptance cohorts
  and final candidate archives remain pending.

Raw stdout/stderr, timeouts, projection failures and every primary row remain in
distinct study directories. The actor has a five-minute deadline and bounded
output watchdog. Its failure code contains only a fixed SDK or exception class;
grant secrets and context tickets are never written to observations. Synthetic
fixture text is deliberately retained as evidence. No external corpus, model,
cloud resource, forced GC or unrelated process is used. `release_qualified` is
always false; the numeric reducer cannot promote this development run into a
release result.

The coordinator now launches a living private-session guardian from the frozen
ownership helper. The guardian launches the actual actor without creating another
session, closes its own copies of the actor data pipes, reaps that actor and
publishes bounded birth/terminal controls atomically without overwriting files.
It stays alive until group cleanup. Its independent alarm and every early-error
path terminate its own group after checking live group ownership. This is scoped
to the trusted frozen actors and SDK/helper spawn paths that inherit the group;
escaped sessions, adversarial same-UID path races and supervisor crashes are not
qualified. No arbitrary process-tree or physical power-loss guarantee follows.

The parent is the exclusive child reaper and requires default SIGCHLD handling.
Before every group signal it checks the original guardian with
[waitid(WNOWAIT)](https://docs.python.org/3.14/library/os.html#os.waitid) and checks
the private launch group. No reader/writer thread reaps or signals. Group cleanup
precedes the first successful guardian wait, even when the actor exited normally
and descendants closed their output. Actor PID/return code and intentional
guardian SIGKILL are separate observations. Timeouts and partial output remain
unknown mutation outcomes; no mutation is retried. Existing raw, receipt and
control destinations are refused before launch and remain unchanged.

The ownership receipt separately records actor success and `cleanup_complete`:
verified group disposition, terminal guardian wait and completed I/O cleanup.
Any unverified cleanup stops further cohort launches after retaining the failed
row; a known actor failure with verified cleanup can continue only the already
registered fresh cases. Command/control bodies, the guardian interpreter and
helper bytes are bound. The coordinator runs directly under its internal actor
deadlines; a shorter outer hard-kill wrapper would not own the new actor session.
Four 120-second snapshot helper limits can exceed the 300-second actor deadline,
so such a cohort must fail and clean up rather than receive extra execution time.

Ownership checks03 ran 19 targeted synthetic-process/coordinator methods, all
passing; they include inherited and closed-output descendants, blocked input,
overflow, delayed exit, reservation loss, preserved primary errors, strict control
admission, guardian self-timeout and publication failure. That receipt remains
overall false because strict typing found two annotation issues after lint passed
(SHA256 `674e5c627f020bba7788165c3c12f09a2efe7669a4b8428fabe36e108aca4d3d`).
Only an equivalent Optional guard and redundant producer cast/import were changed.
The 19 methods were not repeated. Checks04 passes repository-policy E4/E7/E9/F
lint, strict mypy on helper/producer and Node syntax (SHA256
`94846f0f446dbe12081990c3349632f93039bbe3cd3a52cc247679d59c62e43c`).
Independent unit audit03 SHA256
`f8f055e6d10be8b93f657bb5a4a637d56e380d09c5549d7d1f3825f2d4f21c9b`
verifies the 1,188 bindings and actual 19 named methods; static audit04 SHA256
`0fc36de56686cb06df1099600f3ec0014ba5f2f78a3461e90d72ec5a88b020ed`
verifies 1,204 bindings, three terminal commands and the type-equivalent delta.

Failed ownership checks01 remain preserved (10/14 passing, two failures/two
fixture-admission errors): Darwin EPERM on an exited group is not classified as
group gone; cleanup had overwritten a thread-start exception; synthetic worker
identities were accidentally identical. Exact failed source bodies are retained
by their original plan hashes. Checks02 was prepared but never executed; the
guardian successor resolves the live-group problem without loosening success
assertions or accepting EPERM. This local Darwin/arm64 source qualification uses
synthetic Python processes, not native SDKs or a new installed-artifact check.
The separately preregistered count1 native phase-copy matrix is now verified below.
All performance, pressure, platform, endurance and final-release gates remain pending.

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


### Native phase-copy correctness successor

`durable-phase-copy-native-02` uses the exact signed 0.14 SDK/6b58 worker and
installed SDK 315617/fbaa worker with explicitly registered worker overrides.
Eight Python/Node × small-source/one-percent cases on Darwin/arm64 each retain
38 acknowledged updates and 144 concurrent reads: 304 updates and 1,152 reads.
Count1 is a synthetic edge-free corpus (the small-source workload also adds its
separate document), not a performance sample or nonempty-edge qualification.
Each case retains three phase-end copies and one closed post-recovery copy.
All 32 complete persisted projections match frozen expectations; journal limit 3
produces sequence 16/28/40/41 and anchor 13/25/37/38, including the recovery commit.
Fresh recovery authority and old grant/ticket refusals pass. All eight actor
returncodes are 0, distinct guardians terminate intentionally with -9, and actual
cleanup receipts are complete. Coordinator session 24005 terminated0.

The first native run remains failed: all304 updates/1,152 reads were retained,
but a `pressure` versus `storage-pressure` snapshot-label mismatch stopped each
actor before recovery, leaving only 16 copies. Python reported ActorKeyError;
Node reported ActorError. Independent historical partial audit02 SHA256
`c0077faf499dc0efa7ea1d1f582279bfbf2cb3f6df2d6ee5662b70ceb5fcb5b2`
verifies those 16 complete states and ownership; it does not qualify the missing
recovery or 32-copy matrix. Node's historical embedded identity timestamps lost
integer precision; exact standalone helper stdout/persisted records were retained
and used by that audit, while rounded Node previews remain unqualified metadata.

The paired actor boundary now maps only raw phase `pressure` to snapshot label
`storage-pressure`; raw updates and reads preserve `pressure`. The helper converts
only device/inode/mtime_ns/ctime_ns identity integers to canonical decimal strings
at output, declaring `decimal-string.v1`. Internal comparisons and decoder values
remain integers. Saved JSON and stdout have identical typed logical values;
formatting differs. Source-checks02 SHA256
`72e4a0dae67a8e3e70f1d22bc41194db7048c1411194f9d079923af0255061e2`
passes seven focused executable methods, established E4/E7/E9/F lint, snapshot-only
strict typing and Node syntax, with 1,136 stable bindings; prior 57/19 methods were
not repeated. Phase-label source-checks01 remains unexecuted.

Native02 execution SHA256
`1852dcd528eb019903b0d1048dc7d08c18c87119c3a0ae64102f735a814c37c4`
and independent full audit02 SHA256
`e5bd3bc701bf18f437ea2366565f72599708519fcd3a8510cf5dcfe338c83c23`
verify 2,266 bindings, all 32 independent complete states, paired state hashes,
exact saved/stdout/raw identity fidelity and stable studies. Failed native01,
unexecuted preparation plans, root checker order/manifest errors and reader
precision diagnosis remain preserved. Seven runtime harness files are frozen;
production SDK/native sources, metadata and original archives remain unchanged.
All eight performance rows intentionally remain status:error/incomplete because
performance fields are unavailable. Actual physical pressure, baseline logical
writes, numerical benefit, larger graph/performance cohorts, all-platform/full 72h/24h,
held-out/human and final 0.15 artifact gates remain mandatory; release and
performance qualification remain false. Harness-controlled quiescence and stable
hashes do not establish an arbitrary live-store backup guarantee.


### Separately selected nonempty graph correctness

The default `edge-free` producer path is preserved. `--profile nonempty-graph`
selects a fixed four-case correctness coordinator; nondefault `--counts` or
`--seed` is refused before launch because those controls apply only to the
edge-free path. This profile reuses the qualified guardian, snapshot transport
and SDK-free decoder; it does not create a performance cohort. The graph profile
halts on any actor failure. The default driver may continue only predetermined
fresh cases after a known failure with verified cleanup; unverified cleanup
stops both profiles.

Run this profile from the source checkout with a fresh output directory:

```sh
PYTHONDONTWRITEBYTECODE=1 python benchmarks/durable_update_producer.py --profile nonempty-graph --bindings /absolute/bindings.json --output /absolute/new-graph-study
```

The qualified native plan set `PYTHONDONTWRITEBYTECODE=1`. Python actors inherit
that environment; it disables import cache writes so strict SDK membership
checks remain stable. It does not authenticate existing cache files, which are
included in the frozen input inventory.

`durable-graph-native-01` runs Python and Node with the unchanged signed 0.14
SDK/6b58 worker and installed SDK 315617/fbaa worker, using disclosed worker
paths on Darwin/arm64 with development 0.14 metadata. Each case admits twelve
mutations and records ten exact refusals: 48 acknowledgements, 40 refusals and
16 phase/recovery copies overall. The initial graph has requires and supports
edges to `b` plus symmetric contradiction `a↔d`. Withdrawing `b` retains its
right-source tombstone and dangling edge ownership. Cross-source insertion is
refused both before unlinking and after only the requires edge is removed;
all source revisions remain unchanged on these refusals. Removing the final
supports reference permits reassignment of `b` to the replacement source.
The contradiction pair remains nonempty throughout. A new supports edge and
left-source update preserve exact Unicode/CRLF bytes and citation line bounds.
Candidate uses one ordinary CAS patch; signed control uses one full source
replacement retaining `c`, because its SDK lacks the patch capability.

Fresh scoped grants refuse an unavailable required root before and after
recovery. Full closure includes contradiction evidence. Recovery keeps left
version 8 with a fresh epoch; old-epoch CAS, retargeted old grant and old ticket
are refused with their registered public dispositions. No refusal authorizes a
mutation retry. All four original actors return 0 with verified guardian
cleanup; supervisor -9 is intentional and distinct. Session 64798 terminated 0.

Independent handwritten expectations and closed SQLite decoding verify all
16 complete document/source/provenance/edge/owner states, both schema 1 and 3,
paired state hashes, citation document digests and exact metadata transport.
Journal limit 3 yields sequences 8/11/13/14 and anchors 5/8/10/11; the final
increment is fresh recovery. Canonical output admission, dynamic SDK membership,
runtime selector resolution, first/last-reference rollback maps, context bytes
and finalizer failure preservation are covered by focused source tests.

Source-checks04 SHA256
`0cbb2e5f60c09368df85da59b2a151343f0d7e72b66ed47c1033bb8f0907192a`
passes 14 methods, established E4/E7/E9/F lint, strict typing of coordinator,
fixture and producer, and Node syntax. The untyped actors are not claimed strict
qualified. Root source audit SHA256
`4b30b3e0573f3c93a8fe740603e87d85255fde4b9cbe893afb222cae34daba5d`
binds all 1,148 inputs and actual terminal logs. Source03 remains failed with
13/14 passing and one error from a noncanonical Darwin temporary-path fixture;
source04 fixes the fixture and adds precise refusal assertions.
Unexecuted source01/02 and root schema/mixed-inventory checker failures remain
preserved. The prior 57/19 methods were not repeated.

Native execution SHA256
`95723e3a25c6adda5d57b4fefdeba357ae5b192a5ed2cecd0a4f23a8345ebeb1`,
independent audit SHA256
`696636564ec7a974b494f342b1e7151d0053e8c9fc20f7883f1142786e8174f5`,
and postcheck SHA256
`e42775c79e52277e8ba2e3bb56e8ed77752d83b54a3a3e3fc68379d395bb4cf3`
verify 2,240 registration pairs, 1,686 coordinator-observed files, runtime aliases
and four exact planned configurations. Full SDK inventories 68/125/1,112/364
include pre-existing bytecode; source-only closures 61/125/610/364 remain a
separate comparison. No SDK, native worker or archive was changed.

This closes the bounded nonempty permanent graph phase-state/restore gap.
Larger matched numerical cohorts, actual physical pressure/write accounting,
power loss, finite freshness and authenticated clocks, all-platform endurance
72h/24h, held-out benefit, human trials and final 0.15 artifacts remain mandatory.
All ten packages stay active; release and performance qualification remain false.


## Committed application-BLOB trace

The separate opt-in trace uses the exact signed 0.14 worker and installed SDK
315617/current worker without changing their bytes. Run with fresh private output:

```sh
PYTHONDONTWRITEBYTECODE=1 python benchmarks/durable_logical_trace.py --bindings /absolute/bindings.json --output /absolute/new-trace
```

Bindings select Python/Node SDK roots, interpreters and the exact worker binaries.
The no-bytecode environment prevents new cache writes; it does not authenticate
existing caches. The original edge-free and selectable graph producers remain
unchanged. This trace stops on any actor failure or unverified cleanup.

The metric is a **committed application-BLOB ledger**, not a syscall trace or all
SQL parameters. Pinned signed `a616` SQLite code writes the actual checkpoint
BLOB plus the newest event BLOB. Pinned current `40df` row code writes the actual
relation and event BLOBs, every affected source metadata BLOB (even unchanged),
and inserted/changed document bodies selected by the native digest/length rule.
Deletes contribute zero payload bytes. Copies retain BLOB lengths/hashes and
source interpretation pins; schema and source pins do not authenticate workers.
Public accounting reloads registered copies against retained expectation bytes
and complete identities; fabricated, mutated, stale or substituted records are
refused. Any failed/unknown outcome or continuity error makes the ledger terminal.

Four fresh signed/current Python/Node cases now verify 16 primary ACKs, 20 explicit
setup mutations, four constructor initializations and four Resume events. The
28 separately processed copies have sequences 1/6/7/8/9/10/11, anchors
0/3/4/5/6/7/8 and journal limit 3. Twenty ledger entries cover consecutive
6→7→8→9→10→11; setup gap 1→6 is excluded, and Resume is nonprimary.
Metadata-only provenance changes, edit/insert, deletion with retained dangling
requires/supports/contradicts ownership, and true no-op are observed. Both workers
retain source version 7 on no-op; their event operations differ (`replace_source`
versus `patch_source`). All ten candidate entries, including Resume, match actual
native `last_commit.application_bytes`. Primary totals are 5,784 versus 4,550
bytes in each runtime for this tiny fixture; this establishes no 80% acceptance
benefit, latency, RSS, physical pressure or endurance result.

Fresh recovery verifies exact Unicode/CRLF context and full-document citation
digests, equal source version with fresh epoch, withdrawn dependency refusal,
and retired CAS/grant/ticket refusals. The native broker worker closes before the final copy; host actor termination
and guardian cleanup are verified afterward. Quiescence is harness-controlled after ACK/read/proof drains; stable hashes
do not prove arbitrary live-copy safety. The decoder opens only copied databases.
Helper wall time is observed separately; total cache/load contention overhead is
unqualified. Trusted helper output size is checked after completion, not capped
during every write. Physical writes, failed transactions, maintenance and setup
bytes are excluded rather than inferred.

Thirty distinct targeted methods passed: ledger 19, trace 10 and Node grant wiring
1. Four affected Python methods were rerun after correcting no-op expectations;
they are not four additional distinct methods. Trace source-checks01 retains its typing failure
with ten passing methods; source02 passes scoped static checks after a type-only
cast. Native01 remains failed from the wrong signed no-op version assumption;
its separate closed observation proves seq10 without reconstructing an ACK.
Native02 remains failed from the Node fixture's incorrectly nested grant limits,
with 20 retained copies and ten Python ledger entries. Source03 qualifies the four
corrected methods; source04 exercises the actual Node grant function against a
strict synthetic contract and checks syntax. No predecessor successes are pooled
into native03. Root's text-only citation-digest checker failure is retained; its
successor uses the native prefixed full-document digest.

Native03 execution SHA256
`9f53f4a8f344384f8f8f2c3618fd15cd1e1b6dc336ee9ec5add56b2d0fb4a7eb`
and independent replay
`6a4248aa97b4243e12bd3f23121aae75fe9f47305c13ed0820028703d6baf631`
verify all 28 full states and 20 actual ledgers. Post-audit
`b158dfbdb8838c14f8e460d0496f2edf8d0f8c316f9e21204a60f01dafdb7bb3`
checks all 2,226 inputs plus 483 installed files and original terminal session.
Unexecuted predecessor plans, evidence-binding omissions and corrected root
oracles/checkers remain retained. Darwin ARM64 development 0.14 metadata is the
scope; final 0.15 artifacts and all ten release packages remain unqualified.

Next required implementation is scalable matched acceptance production with
5k/10k workloads, eight fresh paired cohorts per cell and compact per-ACK state
and byte evidence. Actual pressure, numerical read/restore/RSS benefits, physical
and platform qualification, 72h/24h endurance, held-out and human trials remain
mandatory. No further toy trace qualifies those gates.


## Scalable acceptance preparation (execution unavailable)

The new separate profile prepares the required matrix without launching actors:

```sh
PYTHONDONTWRITEBYTECODE=1 python benchmarks/durable_update_producer.py --profile durable-acceptance --prepare-only --bindings /absolute/bindings.json --output /absolute/new-registration
```

Preparation fixes counts at 100/1k/5k/10k, Python/Node, small-source/one-percent,
eight paired cohorts per cell and both variants: 128 seeded, randomized pairs and
256 **planned case registrations**, not executed actors. Existing default run
behavior and the separately qualified graph/trace profiles remain unchanged.
Calling this profile without `--prepare-only` explicitly refuses execution.

Eight corpus JSONL files, canonical recipes and normalized intent files are shared
by bound references. Each case carries compact paths/hashes and an expected-state
recipe, not duplicated full fixtures or repeated full context. Thirty-eight
intents include two warmups and twelve updates per steady/maintenance/pressure
phase. These phase names are planned labels, not pressure witnesses. Derived
permanent states retain nonempty requires/supports/symmetric contradiction edges,
source versions, provenance, Unicode/CRLF documents and edge ownership. They come
from original recipes/intents, never observed SDK outputs. The environment hash
is explicitly a planned input-inventory binding, not isolated hardware evidence.

Admission rejects noncanonical/symlink paths, reused output, output inside source
or selected SDK roots, duplicate/extra binding fields, loose numeric aliases,
changed SDK membership and forged file/case references. Verification reconstructs
all 256 ordered unique cases and canonical config/expected-recipe bodies from the
seeded reducer schedule. SDK roots are bounded to 10,000 files, 20,000 traversal
entries and 1 GiB expanded bytes each. Ordinary SDK/generated files retain the
128 MiB cap; only executable-runtime identities use the separately validated
512 MiB cap. Case configs are limited to 16 KiB. An editable registration is a
self-consistency record, not worker authentication or publisher attestation.

Fifteen distinct targeted methods passed. Source02 has fourteen passing methods
and lint but remains overall false from one missing list annotation. Source03
passes static checks after that type-only annotation without repeating fourteen
methods. Source04 passes one new scaled runtime-bound regression plus three
justified affected inventory/preparation reruns, lint and strict typing of the
two new modules. Untyped tests and imported modules are not claimed strict typed.
Unexecuted source01 and its duplicate-case admission hold remain preserved.

Root validation01 independently matched 312 conditional full recipe states
(eight recipes × 39 indices), then failed before registration output when the
actual 244,989,616-byte Node executable exceeded the ordinary cap. That failed
receipt stays false; unchanged fixture/oracle proof is carried without replay.
Fresh root validation02 produces and verifies the actual offline 256-case
registration against real selected SDK bytes: 540 generated files, largest case
config 2,160 bytes, full SDK memberships 68/125/1,112/364 including existing caches.
No SDK/native actors, sockets, builds or performance cohorts were executed.

Source04 result SHA256
`d683d35b33608b7d3906cb52ab9da33f1495686fd68088f11f6b27e998c616d9`,
root raw audit
`5bf28136355e69db440435db964b16e0a5d7d9a559c73cd35797a6c48592fca5`,
and offline validation02
`f728406d5eb60f38b46e43fc6ad29450847a2c10a9401135bc4c29d634739a74`
bind the preparation. Registration SHA256
`750949388ee39b5c2efcaf0017bc232008d6beb98bf893599dd4d54ca894d0af`
is a frozen preparation artifact. SDK/runtime bytes are unchanged.

Callable paired actors and per-ACK copy/ledger functions are source-qualified
below. The later v2 development controller, resource observer and pressure adapter
are now implemented and source-qualified, as recorded below. Acceptance execution
still requires child authentication, independent reduction, qualified isolated-host
and final-artifact evidence, and actual native matrix qualification. Preparation
sets neither release nor performance qualification. All ten packages' numerical,
physical, platform, 72h/24h endurance, held-out, human and final 0.15 artifact gates
remain mandatory.

The registration writer now shares the verifier's 4 MiB manifest cap. The earlier
768,654-byte preparation artifact remains preserved.


## Paired actor and per-ACK observer functions (original source checkpoint)

`durable_acceptance_actor.py` and `.mjs` now implement the SDK calls behind
`run_case`/`runCase`: two source seeds and three directed/symmetric edge operations,
38 registered replacements or deltas, four separate restricted readers per
measured mutation, and fresh recovery with equal-version old-CAS, retargeted grant
and old-ticket refusals. At this original checkpoint these were callable functions for a supervised
controller, and the standalone entrypoints refused execution without its hooks.
The v2 development constructor below supplies those hooks. No acceptance actors
ran in either source checkpoint.

A decoded mutation ACK is recorded immediately, before revision observation,
native counters, read drain or copies. Later observer failure keeps that ACK
known but accounting-ineligible and halts the sequence. Every started reader is
settled and retained even when mutation observation fails; the mutation error
remains primary. Decoded refusals and pretransfer failures are errors, while
uncertain Transport/Timeout dispositions are unknown. Neither is retried or
entered into accounting. Compile timing ends when the SDK returns; validation and
ticket cleanup have a separate end. Successful reopen timing is recorded before
supplemental authority checks. Actual overlap is required without padded delays.

`durable_acceptance_protocol.py` reloads registered file-bound recipes and derives
full expectations from their original intents. Compact envelopes/configurations
stay below 16 KiB, including the 10k fixture. Captures run this protocol in a
separate Python process, never opening SQLite on the live native owner in the
host actor. Before each public Ledger pair, both previous and current copies are
reopened and checked against saved successful helper records, expected-file bytes
and identities, complete DB identities, hashes, lengths and retention counters.
A case-level failure latch forbids subsequent observations. Per-pair Ledger
instances do not by themselves claim a persistent whole-case ledger.

The original.v1 schedule expects seeded sequence 6, consecutive updates 7–44 and
nonprimary Resume 45, with journal limit 3. Setup is excluded from primary byte
accounting; warmups are accounted but not performance samples. These counters are
schedule expectations for the future acceptance execution, not measurements from
this checkpoint. Full copied state retains nonempty relations and ownership;
stdout uses compact document digests/citation witnesses rather than repeated full
contexts. Trusted helper outputs are bounded after completion with a 120-second
child deadline, not a hard during-write file cap. Helper wall time is retained;
total observer/cache effects still require measurement and isolation.

Integration source02 ran 21 new focused methods plus one affected preparation
method: all 22 passed with zero skips, and scoped lint passed. Its overall false
receipt is retained because strict typing found one optional-owner lambda issue.
Only an equivalent recovered-owner alias/reference changed. Source03 passes
E4/E7/E9/F lint, strict actor/protocol typing with imported legacy modules skipped,
and Node syntax; the 22 methods were not replayed. Tests execute actual paired
actor functions against strict fake SDK contracts and owned closed SQLite
fixtures. They do not launch installed SDK/native workers or establish performance.
Source01 remains unexecuted after a transitive harness omission was found.

Source02 result `e015348dc3df36a0676d711428218c1dcf78f609099ce6dbef7d8991cde7477d`
and source03 result `e955b9c4623f4f1429cf169fe8f8deac4c7c73fe9d0bd629322ff35ab44036e1`
retain the raw checks. Root static audit03
`c1a2a05ad36302297b96abf6bc31b37765dc0b245ced40fb368ad9a4201feaa1`
rechecks all 1,760 input bindings and three terminal command/log records.
Independent saved-copy integration
`b209f720c91c175a43bbd081cb4b397dd8ae409ec99685bd38264e9de1a1a19e`
validates eight immutable historical native03 seeded/metadata snapshots across
schema 1/3, sequences 6/7 and anchors 3/4. These are zero new native samples.

The later v2 source checkpoint below implements the pressure adapter, native
OS birth/RSS integration and supervised development controller. Their actual
native qualification, child acceptance authentication, independent reduction and
qualified isolated-host/final-artifact admission remain pending.
All ten packages' numerical, physical, platform, full 72h/24h endurance, held-out,
human and final 0.15 gates stay mandatory. No 2× latency, 80% write reduction,
acceptance performance or release qualification follows from this source work.


## Development controller and resource phases (source-qualified)

`durable_acceptance_controller.py`, `durable_acceptance_resources.py` and
`durable_acceptance_phases.py` wire the paired actors to bounded owned process
observation and real phase actions. The unchanged guardian, snapshot helper,
SDK-free decoder and public Ledger remain the ownership and copied-state
primitives. Default, graph and tiny-trace producers, signed 0.14 SDKs and installed
SDK 315617/native bytes remain unchanged. This is functional source qualification,
not a run of the 256-case native acceptance matrix.

The new schedule is `checkpoint-maintenance-resume.v2`: seeded sequence 6,
updates 7–20, nonprimary maintenance Resume 21, remaining updates 22–45 and final
Resume 46. It retains 42 copies per case: the seed, 38 acknowledged updates,
before/after maintenance and the final closed worker state. Original.v1 recipes
and historical evidence retain their original sequence schedule. Maintenance
actually drains and closes the owner, loads its checkpoint through public SDK
reopen, records durable Resume and restores fresh grants/readers. Both bridge
copies are validated through full state and public Ledger accounting. This is
checkpoint maintenance, not backup or compaction; compaction remains unsupported.
Private owner handles and grants never enter JSON. Known close/reopen outcomes
survive later authority, observer or cleanup failures without mutation retries.

Resource observation reuses the existing precise Linux /proc and Darwin libproc
birth/RSS primitive, joined to the exact original spawn handle and bound native
executable. Initial, maintenance and final owners are distinct identities; host
actor, monitor and protocol helpers have separate scopes. Birth reuse, sample
gaps and errors latch failure. Actual RSS samples, simultaneous totals and
monotonic chronology are retained. The final join checks guardian actor identity,
actual actor/monitor terminal outcomes and the bound sample journal; PID equality
alone does not establish birth or complete cleanup.

The pressure adapter requires an operator-owned dedicated mounted volume with
bound marker/device, capacity thresholds, safety reserve and registered remaining
DB/journal growth. It writes nonsparse chunks, fsyncs and checks allocated blocks
and statvfs throughout the 12 pressure-phase writes. A separately admitted artifact
volume reserves space for all retained copies across 256 fresh cases. It never
fills the general host filesystem or mounts/deletes operator filesystems. Allocation
work preserves independent observer cadence; a long fsync invalidates an excessive
sample gap. Allocated bytes are not physical write-byte measurements.

Each measured mutation checks CAS before releasing four real restricted reads.
Primary compile timing ends at the SDK return. All started results, including
nonoverlapping observations, remain retained; no padding manufactures overlap.
The development summary requires at least 32 successful overlapping reads per
phase and fails any started read error. Independent cohort reduction is still
required, so a completed development summary is not an acceptance pass.

The separate constructor now prepares an execution registration v3 with the
prospective analysis record described below. The schedule and actor envelope
remain v2; those labels describe separate contracts.

```sh
python -I -B benchmarks/durable_acceptance_controller.py --prepare-execution /absolute/specification.json /absolute/new-registration
```

`--execute-development` accepts only the complete registered source/runtime,
private environment, dedicated volume and finite lease contract. It is not ready
for this loaded host. External host boot/expiry/isolation and artifact provenance
must be independently reviewable; booleans, hashes or version strings do not
provide authentication. Acceptance execution explicitly refuses pending a trusted
child authentication interface, even when a parent callback exists. Development
execution is descriptive only and its result still requires independent reduction.
The later reducer checkpoint below fixes CLI status propagation: caught actor,
resource or finalizer failures exit nonzero while preserving the saved result.
A completed descriptive run exits zero only with stable inputs; this is not an
acceptance verdict.

Source01 remains unexecuted after a Node synthetic fixture lacked its declared
store directory. Source02 ran 25 methods: 23 passed, one failed and one errored,
with zero skips. Its overall false receipt is preserved. Two fixture corrections
then passed their two affected methods in source03, carrying the other 23 passes
without replay. Source03 lint passed but six typing diagnostics kept it overall
false. Only type-equivalent annotations/casts changed before source04 passed
scoped E4/E7/E9/F lint, strict typing of six files and Node syntax, with zero units.
Thus 25 distinct methods are qualified: 24 focused resource/phase contracts plus
one affected preparation method. No repeated preparation, allocation or child run
was used to inflate that count.

The checks include strict fake paired maintenance success/failure paths, sequence
handoff 20→21→22/final 46, failure latching and bounded control publication. Actual
unit activity was one self-owned benign Python child and two 16 KiB synthetic
allocations, not installed SDK workers or acceptance pressure. The child witness
records PID 65203, OS birth
`ac2c8a8d86e6a010308ec0e9071084cb02b6a364a803aa5f63a6b1ff5e8cef31`,
RSS 278,528 bytes and terminal −15 from the original handle. Three Node contract
invocations exercise actual functions against synthetic backends.

Source04 result `4161ca3da26328c0186d04dc42277bd06cfafa505554afca29c461b1004f9c18`
and independent root raw audit
`1cbe28feb2516766331bc341770330689d55a3609deea6f4ce1a5166940184f8`
bind 1,970 stable inputs and three actual terminal command/log records. Source02
result `2a73c62a07698810fe84563a623e7ab986de15d00bb5517338140516b3906782`
and source03 result `03b7defd770adfc9ef0008f40b7cdc30148472d274671af5d06323ace75d1958`
remain false. Root's two read-only source02 audit corrections are also retained.

Child authentication, independent cohort reduction, qualified isolated/final
artifacts and the real native matrix remain pending. No 2× ACK benefit, 80% BLOB
reduction, accepted RSS/physical pressure, platform or endurance result follows
from these fixtures. All ten full release gates remain mandatory.


## Independent raw-cohort reducer and child trust request (source-qualified)

`durable_acceptance_reduce.py` exposes `adapt_case` and `reduce_controller` for
SDK-free replay of individual raw cases and the entire registered 256-case matrix.
The consumer checks unique seeded case order, paired recipes/intents and full copied
state, actual source revisions, original guardian/monitor terminal controls,
OS birth/executable/RSS journals, pressure observations and matching monotonic
ACK/read/restore intervals. Its SQL queries target retained closed copies. Replay requires the
original canonical evidence paths and exact saved file identities; transferred
archive portability is not qualified. No live host admission, current boot,
current lease expiry, environment or mount check substitutes for original-run
observations. Host and artifact origin still require external authentication.

Each v2 case has 42 copied states and a continuous 40-entry Ledger: 38 primary
updates and two nonprimary Resume events. The distinct maintenance-before copy
at sequence 20 must match the last ACK copy's complete state, epoch, journal head
and BLOB descriptors. Its raw 20→21 pair is independently accounted and compared
in full, while the continuous Ledger retains the original ACK copy as its before
record. Path or file-identity differences never loosen Ledger continuity. Every
saved snapshot, expected-state file and DB binding is reloaded before accounting.
Setup remains excluded; warmup writes remain recorded but are excluded from the
36 measured writes. Checkpoint close/reopen/Resume is not backup or compaction.

Four separate restricted clients now retain public `reader_index` values 0–3 on
successful and failed started reads. Their registered document selection is
`[doc19, last, doc19, last]`: two unchanged tail documents, each read twice.
The adapter demands one observation per index/update, exact associated text,
full-document citation digest and plain integer line bounds, ticket-cleanup
chronology, and copied source revision/epoch joins. All started read errors fail
the case; nonoverlapping successes remain supplemental rather than disappearing.
Each phase must have at least 32 actual successful overlapping reads.
Historical unindexed read records are unsupported by this new reducer contract.

Conditional scoring uses eight fresh paired process cohorts per cell, not pooled
RPC samples. The BLOB gate uses the arithmetic mean across all 36 measured writes;
ACK uses within-process medians and paired process ratios. Read p99 is evaluated
separately in steady, maintenance and pressure phases. The restore ratio measures
the separate final restore; it is not a restore-under-pressure result. The seeded
10,000-resample paired-process bootstrap is descriptive uncertainty. Synthetic
fixtures establish none of the 2× ACK, 80% BLOB or ≤20% read/restore gates.
At this reducer checkpoint, analysis rules were source-pinned and result-bound;
the later v3 source checkpoint below adds original-run rule-file binding. A result
marker alone is not preregistration. No native cohort or numerical score was
evaluated here.

`durable_acceptance_trust.py` supplies a closed child-verification request and an
explicit `ReviewedCrossProcessTrustProviderUnavailable` refusal. It loads no
provider executable, opens no executable from the request, and invents no issuer.
The shared executable descriptor admits only plain closed fields and a 512 MiB
runtime bound, including the actual 244,989,616-byte Node binary. Ordinary
registration/host/artifact bindings retain their 128 MiB cap. Actual file replay
still requires canonical paths and exact bytes. Hashes, booleans and version labels
never authenticate publisher artifacts, isolated hardware or a child verdict.

Source01 remains held and unexecuted after preexecution review corrected only a
Python bool-line fixture's expected refusal. Source02 ran 26 methods: 24 passed,
two errored, zero skipped; later statics were unattempted. The errors exposed the
ordinary-cap rejection of a runtime executable and the monitor ready-key mismatch.
Source03's two affected methods and two new negatives passed, bringing the distinct
successful set to 28; five import-order diagnostics kept its result false.
Source04 passed lint but retained 12 typing diagnostics, with no unit replay.
Approved type-equivalent fixes and a shared pure runtime validator preceded
source05: six affected/new methods passed, alongside E4/E7/E9/F lint, strict typing
of four files and Node syntax. The union is 30 distinct successful methods, not
an invocation total. Source02 includes one pure Node reader contract and small
closed synthetic SQLite/resource/pressure records; none launched an SDK worker
or allocated pressure storage. Root's read-only source03 terminal-key correction
is retained with the earlier failures.

Source05 result
`23b284952e9bf73a3b9ffd4559514aa99b7dc9f88c5868ba8a9ea91134882f20`
and independent root raw audit
`aa8f44428076fc8b3abe86cb8292411244a88926d2de19490e52b662e95ebd77`
bind 2,216 stable inputs, original session 35498 terminal zero and all four actual
command/log records. This qualifies source contracts, not a newly executed
256-case matrix. Child authentication, authenticated original-run rule registration,
compaction coverage, isolated final artifacts and the actual numerical matrix
remain pending. All ten packages, physical/platform qualification, full
72-hour/24-hour endurance, held-out evaluation, human usability and exact final
0.15 artifact gates stay mandatory; release qualification remains false.

## Prospective original-run analysis binding (source-qualified)

Execution registration and controller result schemas are now v3. The unchanged
schedule is `checkpoint-maintenance-resume.v2`, and the actor envelope remains
v2. Preparation exclusively emits `analysis-rules.json` before the registration
and before case effects. It binds the complete canonical policy, original prepared
plan, seed, ordered 256 cases and configuration bindings, and executing source
closure. The unchanged policy SHA is
`af8a3d700fab11f77ec278ba2b4308c8c181763639a785c6b101ab75514c376b`;
the complete emitted record has its own file hash and exact identity.

Parent admission, each case, controlled protocol requests, resource startup and
Node bootstrap check the original record before SDK or resource effects. They
reread the prepared/source bindings and reject changed policy, order, content,
noncanonical JSON or a same-byte file replacement with a new identity. Returned
rule bodies cannot mutate the shared policy or caller inputs. The offline whole
consumer checks the original v3 record and matching result marker without live
host admission. Historical unbound execution v2 records remain descriptive and
cannot gain live v3 eligibility or prospectively registered numeric acceptance.

Rules source01 ran 14 focused methods: 12 passed, one failed and one errored,
with zero skips. The retained failures exposed a synthetic constructor output
inside protected inputs and Node's integer-key enumeration differing from Python
lexical canonical order. Source02 corrected the fixture and actual serializer;
both affected methods and lint passed without replaying the other 12 methods.
Three typing diagnostics kept that window false. Source03 applied two
type-equivalent repairs and included the unchanged Python actor base in strict
typing: lint, strict six-module typing and Node syntax all passed, with zero
unit replay. The union is 14 distinct successful methods. The checks used
synthetic file-bound records and one pure Node invocation per unit window; no SDK
worker, SQL copy, native build, pressure allocation or performance sample ran.

Source03 result
`092dbdccf9203c5fdb34b8deef9e2cca231c4aa2654c22ee5bede96f6e7695d1`
and root raw audit
`a721a773d4502ec6461dece2ea8e78e45f4fb02de993b93c9e87d371e0754288`
bind 2,410 stable inputs and original session 76007 terminal zero. Both earlier
false windows, their raw logs and original terminals remain preserved.

This establishes prospective file-integrity enforcement, not authenticated origin
or proof that an operator registered the rules before a real run. Independent
host/artifact/child trust and original-run review remain pending. Compaction,
the actual isolated numerical matrix, physical/platform qualification, full
72-hour/24-hour endurance, held-out evaluation, human usability and exact final
0.15 artifacts remain mandatory across all ten packages. No release or benefit
claim follows from these source checks.


## Offline compact-copy (source-qualified; native qualification pending)

The native source and paired `cigar-store` CLI sources now implement opt-in
`storage.compact-copy.v1` for both `sqlite-checkpoint.v1` and `sqlite-rows.v1`.
This operation is separate from the unchanged verify/backup/restore/migrate
request, result and backup-manifest schemas. A capability preflight and the copy
share one monotonic deadline. An explicit missing/unsupported capability refuses
before copy effects; malformed metadata and preflight transport/timeout failures
retain their distinct error and cleanup disposition with copy not started.

The new closed protocols are `cigar.storage-compact-capabilities.v1`,
`cigar.storage-compact-request.v1` and `cigar.storage-compact-result.v1`;
CLI reports use `cigar.store-compact-cli.v1`. The request binds the required
capability, storage layout, domain, source, NEW destination and finite timeout,
cell and proof limits. Both CLIs validate the submitted limits against the reply,
require positive page counts and zero output freelist, and permit zero bytes
saved. Help documents the compact-only `--max-cells` and `--max-proof-bytes`.
The operation never activates an output or retries an uncertain copy.

The implementation keeps the original read-only/query-only transaction and
owner lock while a separate read-only SQLite connection executes `VACUUM INTO`
a precreated protected empty database in an exclusively NEW private directory.
Original and target loaders validate their bounded schema, state and full journal
chain. A streaming typed-cell proof compares exact logical schema, metadata,
source/document BLOBs and journal cells, including unnormalized clocks, authority,
TTL and receipt bytes. Physical SQLite root-page addresses are excluded from this
logical-cell stream; normalized semantic evidence is an additional check.
The source and verified target remain guarded through manifest emission.

Retained raw descriptors are rewound for hashing and copying. Their enclosing
fields release the SQLite Owner before the raw descriptor, including the legacy
maintenance paths. This addresses the [Linux process-associated lock rule](https://man7.org/linux/man-pages/man2/fcntl_locking.2.html)
that closing any descriptor for the inode releases that process's record locks;
[Rust field drop order](https://doc.rust-lang.org/reference/destructors.html)
supports the guard ordering. These references explain source reasoning, not
executed Darwin, Linux or Windows exclusion proof. Windows reuses a clone of the
original pinned private-path handle; its behavior remains unqualified.

Final checks rehash the source and target after the last boundary, verify the
retained marker bytes and identity, and enforce bounded manifest serialization,
page/file-length arithmetic, output pages no greater than source pages and an
empty output freelist. Unix files and the containing directory are synced.
Windows flushes the retained file; directory and hardware durability semantics
remain unqualified. The output uses the existing backup manifest for explicit restore and fresh authority;
interrupted or uncertain outputs remain retained and rejected until verified.
These are implemented checks, not evidence of an executed compaction or power-loss
scenario. No universal reduction or physical-write claim follows.

Source02 passed all 29 Python cases: eight new mocked contracts and 21 directly
affected legacy reply/admission cases. It then retained four E501 and four B023
fixture diagnostics. Source03 fixes only byte-identical literal splits and
loop-local bindings, reruns three affected methods and carries the other 26;
full SDK Ruff policy and strict CLI typing pass. Its private TypeScript emission
failed on missing frozen protobuf/telemetry dependency aliases. Source01 remains
unexecuted because its proposed narrow benchmark lint policy was inappropriate
for SDK changes. Original failures, terminals and partial emitted files remain.

Harness-only source04 binds the existing pinned dependencies, passes private
strict TypeScript emission, all nine Node contracts with zero skips, and seven
isolated stdin Rust formatting checks. The distinct Python union remains 29.
Source04 result `fecee0dc4d8c11fbac48d34430ee5153ac60e4285040257d9a43fa90cbf55631`
and independent root audit
`b74d1a70ab9c6514caf90dd3b42794d58b857ae5d13be57b544651d934317050`
bind 9,877 stable inputs and original session 86686 terminal zero. Root design
review `1e649fc8da7ca84a07d0b893e33eb2009daa5f75bb35d53e335b735039a84edb`
and source02/03 audits retain the design and failure history.

Source05 adds final Unix marker checks for the current owner UID, exact mode
0600 and one link, with chmod/hardlink refusal variants in the existing native
tamper draft. Its single isolated compact.rs formatting check passes; SDK checks
and the other six Rust targets carry forward without replay. Source05 result
`36536aa31f0ab10cf13b1dc6b579e926e082f1adbcbf19d4edcb3e8f9a113b43`
and root raw audit
`fe078bddda5e9ab1940c6944db0f547c3b455c3e3e0629d7b0780c86ae3cb786`
bind 10,948 stable inputs and original session 88530 terminal zero. This checks
Rust syntax/formatting only; the new permission/link refusal variants are unexecuted.

All eight main native regression drafts and their ignored independent-child
helper remain UNEXECUTED. They cover both layouts, growth/deletion, zero savings,
exact receipts/freshness, independent owner exclusion and final source/target/
marker tampering. Rust formatting establishes syntax only: Rust name/type checks,
a native build, real SQL compaction and independent full-state/receipt replay are
pending. Existing installed SDK 315617/fbaa and signed 0.14 controls are unchanged;
the new source is neither packaged nor qualified as final 0.15 artifacts.
Actual matched compaction phases, moved-work cost, physical/pressure/performance,
Windows and all supported-platform evidence, full 72h/24h endurance, evaluation,
human usability and exact final artifacts remain mandatory across all ten packages.

## Independent closed compact-copy comparison

`benchmarks/compact_copy_evidence.py` provides an SDK-free `verify(request)` API
and a separate offline CLI for retained closed files:

```sh
python -I -B benchmarks/compact_copy_evidence.py /absolute/compact-request.json /absolute/new-comparison.json
```

The closed request schema is `cigar.compact-copy-evidence-request.v1`, with
`input_profile: owned-closed-copies.v1`, mode, domain, five input descriptors and
four limits. Source and output databases each use the basename `broker.sqlite3`
in different directories; the other roles are `expected.json`, `manifest.json`
in the output directory, and the retained original `compact-cli.json` report.
Each descriptor binds its canonical absolute path and full observed file identity.
Files must be owned regular files with mode 0600 and one link. All descriptors
are admitted before content reads; aliases, symlinks, unsafe roles, FIFOs and
WAL/SHM/rollback sidecars are refused. Device, inode and nanosecond timestamps
use canonical decimal strings under `decimal-string.v1`; size and mode remain
plain bounded integers. File identities describe the verifier's inputs and are
checked again after decoding, rather than authenticating the historical operation.
The result destination must be a fresh JSON file and is created exclusively;
refusals retain fixed error codes without exposing arbitrary exception messages.

The verifier consumes the original six-field `cigar.store-compact-cli.v1`
wrapper, its closed inner result, the backup manifest and independently supplied
permanent-state expectation. SQL queries target only retained closed copies.
The existing decoder checks exact schemas, canonical state bodies, journal hashes
and checked-receipt consistency. The new comparison independently encodes the
Rust protocol's ordered unnormalized typed cells, including exact TEXT/BLOB
bytes, clocks, authority epochs and receipt bodies. It checks schema metadata,
user/application versions, source/output cell equality, manifest bindings, page
counts, zero output freelist and file/page arithmetic. Its semantic digest
normalizes the pinned host-checkpoint fields and sorts sources by source and
documents globally by id before recursive JSON object-key ordering. This mapping
is grounded in Rust source; parity with an executed native compact operation
has not been established.

The sorted-key projection assumes the inspected serde JSON Value ordering.
Feature unification can change that ordering in a different Rust build profile.
Native parity therefore requires exact resolved serde features/build-profile
bindings and comparison with actual manifest/result digests, including global
document order. A mismatch is refused; the verifier does not silently accept
multiple serialization profiles.

Limits are at most 1 GiB per database, 512 MiB for decoder/expectation payloads,
four million cells, 4 GiB of typed-cell bodies and 300 seconds. Hash loops and
SQLite progress checks observe the deadline; Python validation is checked after
it returns, so an external bounded collector is still required for a hard total
process deadline. The profile is narrower than the native operation's file limits.
Successful results are `verified-closed-copy-evidence`, with compaction performed,
historical source preservation, native parity, OS worker termination, quiescence
authentication, publisher authentication, physical I/O, acceptance and release
qualification explicitly false. A plain copy of an already compact database can
pass: cell/page equality does not establish that VACUUM ran.

`compact-copy-independent-source-checks-01` passes 18 distinct new synthetic
closed-SQLite methods, scoped benchmark Ruff and strict typing of the new verifier.
No old decoder or SDK suites were replayed, and no CIGAR native worker ran.
Result `fc1976b626829c0216df78dcfcc6741712a6255ce37535b5f598cc9542e057e7`
and root raw audit
`87ccbee1a0d67f29f6da3242ec3b97eca157a9425ee5b019955203a97ca5cbbc`
bind 7,395 unchanged inputs, four source/frozen pairs and original session 75845
terminal zero. The tests include typed vectors, both layouts, canonical ordering,
receipt/body/schema corruption, identity drift, pre-open FIFO refusal, proof/page
tampering and post-SQL sidecars. The earlier v2 schedule and v3 rule registration
remain unchanged. Actual compact-copy producer/controller integration, native
full-cell/receipt parity, moved-work cost and RSS remain next requirements;
numerical, physical, supported-platform, endurance, evaluation, human and exact
final-artifact gates remain mandatory across all ten packages.

## Native-frame comparison profile

The independent verifier also accepts the distinct closed request schema
`cigar.compact-copy-native-evidence-request.v2`, with
`input_profile: owned-closed-native-copies.v2`. Its fifth role is
`native_report`, with basename `compact-native.json`, containing the native
operator's original `{ok: true, result: ...}` frame. The six-field SDK CLI
wrapper remains exclusive to the original v1 profile. An actor must retain the
actual stdout bytes; it must not construct an SDK wrapper around a native frame.
Mixed request versions, substituted role names and frames from the other profile
are refused. A native refusal, extra envelope fields or a truthy non-boolean
`ok` cannot become successful comparison evidence.

Both profiles share the strict inner proof and closed-file comparison. The v2
success schema is `cigar.compact-copy-native-evidence.v2`; its qualification
limits and false operation, authentication, native parity, physical-I/O and
release claims remain the same. This profile makes an observed native operator
usable by the prospective compaction workload without claiming an SDK invocation.
The workload must separately prove the original operation, process ownership,
pre-operation source preservation and full maintenance chronology.

`compact-copy-independent-source-checks-02` passes ten new native-frame methods
and three affected legacy methods, scoped Ruff and strict verifier typing.
Fifteen unaffected legacy methods carry from source01, for 28 distinct methods;
the new window executes 13 with zero skips. Both SQLite layouts are covered.
Cases reject profile confusion, malformed or refused native envelopes, changed
typed cells despite normalized state equality, false proof/page statistics and
same-byte inode replacement. The in-process CLI case verifies exclusive private
publication and preservation of an existing result; it is not a native CLI run.

Plan `24822fe6faa00b2947ad0611febcb3d2584d2cdaf96e8bd8f37a70225766921f`
and root preregistration
`a9da089361f099048c93967ae2ad3d1b9ae33a21378cfa35eb2a70f2fe997bb8`
precede original session 31883, whose authoritative terminal is zero. Result
`1b7e5ca17b343220e94674ceabe20261f46bb01a5bb6987d274af8a8c0d46e5a`
and root raw audit
`eb784d11d254673d7cad7c54f9b380515e75dc8e9dfd887835ad87da1a123e89`
bind 7,403 stable inputs, five source/frozen pairs and both interpreter selectors.
No native worker, real pressure or full actor/controller integration ran.
Actual native compaction integration and all ten numerical, physical, supported-platform,
72h/24h endurance, held-out, human and exact final-artifact gates remain pending.

## Actual compact-copy maintenance wiring

The active separately selected `compact-copy-maintenance-resume.v4` schedule uses
execution registration/result v5 and its own prospectively bound analysis record.
Historical `compact-copy-maintenance-resume.v3` / execution v4 records retain
their original FD-gate and policy meaning for read-only replay; live admission
rejects them rather than translating their commands into the new protocol.
The original checkpoint-maintenance-resume v2 schedule, execution v3, scoring
policy and historical evidence keep their meanings. The new source wiring is a
development path; it has not executed a full SDK actor/controller acceptance
cohort. The small actual native copies described below use synthetic SQL inputs.
It requires an explicitly bound capable candidate compactor, used for both the
reference checkpoint layout and candidate rows layout. That worker binding must
equal the candidate inventory binding covered by the artifact registration.
The installed 315617/fbaa worker and signed 0.14 archives remain unchanged;
neither establishes support for the new gated entrypoints.

After acknowledged update 14 at sequence 20, each actor drains work and closes
the original owner. It retains a private source-closed sequence-20 snapshot,
observes the original preflight and copy process handles, and invokes the bound
operator into a NEW directory. The genuine native stdout frame, stdin, command,
partial streams and terminal records are retained without manufacturing an SDK
CLI wrapper. Independent verification compares full unnormalized typed cells,
exact BLOBs, journal/receipt chain, permanent state, manifest and page statistics
of separately retained source/output copies. Original source, output and
manifest identities and hashes are rechecked after verification, with sidecar
absence checked for both databases. A distinct compacted-closed sequence-20
snapshot precedes another separately observed activation check of the originals.
Only then may the actor explicitly reopen the NEW output and commit Resume 21,
prove fresh equal-version authority, refuse retired CAS/grant/ticket authority
and rebuild restricted readers. Updates 15–38 occupy sequences 22–45; final
restore commits Resume 46. A failed preactivation proof or observation prevents
any reopen attempt. Once reopening has been attempted, failures stop without
retry, retain the recorded activation state or uncertainty, and attempt cleanup
of any returned fresh owner; they do not establish rollback.

The source-closed and compacted-closed sequence-20 records are comparison bridges,
not extra primary commits. Independent reduction preserves the original ACK14
Copy as the continuous Ledger predecessor for Resume21, and separately checks
the raw compacted-copy-to-Resume pair. There are 43 scheduled database snapshots
and two comparison database copies per case: 45 retained database copies, with
40 Ledger entries (38 primary ACKs and two excluded Resume entries). Original
and NEW live stores have separate growth reserves. With registered database
bound `B`, the full 256-case admission requires live growth of `256 × 5 × B` and
artifact growth of `256 × (45 × B + A)`, where
`A = 43 × (16 MiB + 128 KiB + 16 KiB) + 4 MiB + 32 MiB` covers bounded expectation,
request/result/stdout, diagnostics, controls and comparison/operator artifacts.
The new private snapshot roles enforce their 4 MiB body limits at creation;
files are mode 0600 and directories 0700 before identity capture. Old snapshot
defaults are preserved. No reserve admission is evidence of allocated pressure.

The active Linux/macOS gated commands are:

```text
WORKER --broker-compact-capabilities-stdio-v2 owned-stdio-release-byte.v2
WORKER --broker-compact-copy-stdio-v2 owned-stdio-release-byte.v2
```

They use one persistent bounded stdin reader, without adopting arbitrary FDs or
relaxing `unsafe_code = forbid`. Preflight requires exactly one empty newline.
Copy accepts one JSON body of at most 65,536 bytes followed by a newline
(65,537 framed bytes). The original handle is registered before sending that
frame, and the actor retains its stdin. After flushing one bounded result frame,
the original child waits for exactly one release byte followed by EOF; the actor
samples live RSS, records closing, releases the gate and joins the original
terminal. The release must be exactly byte `0x01` followed by EOF. The initial
input and post-result release waits each have a ten-second bound; the release
wait begins after result flush, not while compaction is running. Parent operations share an
absolute deadline with separately bounded cleanup. Protocol helpers in this new
profile likewise wait for a birth-bound monitor acknowledgement that closing
was recorded before exiting. Missing, truncated, extra or refused frames retain
failure evidence. Legacy FD flags and mixed protocol operands refuse before
storage effects. Ordinary ungated operator commands remain unchanged. A failed
post-operation gate leaves retained output uncertainty, without a rollback or
activation claim. Sampled RSS is not a high-water mark or physical-write measurement.

The independent reducer joins raw command/worker/stdin hashes, all original
native attempts, PID/birth/executable resource records, completion sample
requests/responses and journal samples, helper requests/outputs, pre/post source
identities and activation chronology. It retains total maintenance elapsed time
and close, preflight, copy and reopen/authority components separately from
primary ACK latency and application-BLOB costs. Full verification and copy costs
remain in the maintenance timeline; physical write bytes stay unavailable.
Compactor request discovery reads only its fixed control/verification roles,
without applying their 64 KiB cap to large snapshot expectation requests.

The historical integration qualification is source-only: source05 executes 28 distinct methods (15 new
integration contracts, seven activation-evidence cases and six affected legacy
contracts), with zero skips. These use mocked SDK/native handles, pure Node
contracts and synthetic closed SQLite files; they are not native samples or OS
birth qualification. Scoped benchmark Ruff, strict typing of eight modules,
Node syntax and two isolated Rust formatting checks pass. The independent audit
binds all 7,741 inputs, 45 source/frozen pairs and four runtime/tool selectors.
Source01 remains unexecuted after the large-snapshot discovery review refusal.
Source02 retains its import-loader and legacy profile/temp-fixture errors;
source03 passes all 28 methods but fails Ruff on one unused import; source04
passes Ruff and retains 12 strict typing diagnostics. Source05 corrects only
those reviewed typing diagnostics and reruns the affected source window.

Source05 plan `f9307de5583a6be16b1f756b1053c39797ef5ad378479af24208e392bee56b59`
precedes original session 55767, terminal zero. Result
`845e85b108f2b316d2800aa2784c85ff2e43bcec79f7d21a0db499909dba1b3b`
and independent terminal audit
`2690f1063b064c3b942d0b70e945b752e2b05c35cfa048e80ec4888c33a958b9`
retain exact commands, raw logs, cleanup and stable inputs. Isolated formatting
preparation is separately audited by
`ddb5c2fd6d066081c6eb7532a9cc02f9fe77e7f15e1de1903491816824ec7665`;
it is not compilation or native qualification.

The bounded local correctness follow-up retains failed native01–05 windows and
the unexecuted native06 runner review hold. Native04 passes eleven maintenance
methods (including all seven compact-copy methods); native05 reruns the one
corrected migration caller and passes, yielding twelve distinct maintenance
passes. Its normal-worker build fails on an unused Unix-test helper; native07
builds the normal worker after narrowly restricting that helper to Unix tests.
The private executable SHA is
`7b6ddde3dc556276d19fee25493de6b8049f03f694f5524697994e0f8611e738`
(25,743,144 bytes). Native07 result
`da6ff8ac0afb65fac056893198b096c37cea3da121e274b5ba45bfc6580dd2a5`
and root audit
`f290f43bef517d2f6a112832f6e95a2b01d6eaddcf4e7914527b7e6bce9895c8`
bind the strict offline single-job build and stable inputs. Installed and signed
artifacts were not replaced. This is local correctness, not final native parity.

The new stdio source02 window passes 36 selected methods, benchmark Ruff,
strict typing of eight modules, Node syntax and three isolated Rust formatting
checks, with zero skips and stable 7,504 inputs. It includes explicit historical
FD and new stdio full-replay fixtures across both codecs and runtimes; native
histories in these source fixtures remain synthetic. Source01 remains unexecuted.
Source02 result
`ff55950bfda0323d3b4c01476455750538a553cf09570561050931b4f622a826`
and root terminal audit
`c8a70f4037c5a1da672ee5180833924763e5586cd752c68d02a205ee9d947573`
retain all five actual command outcomes. Real paired stdio gate probes are
separately preregistered; their outcome is not inferred from these fixtures.

The separately preregistered native probe window passes eight methods with zero
skips, scoped two-file benchmark Ruff and Node probe syntax. It runs 21 original
private-worker children, four Node probe processes and eight separately recorded
Python observation helpers. Both actual Python and Node invokers retain original
PID, executable, OS birth and positive RSS observations before input and at live
completion, then closing, release and original terminal. Four successful copies
(two runtimes × two codecs) pass the independent full typed-cell/receipt/manifest
and page comparison. Three additional actual copies deliberately fail wrong,
extra or empty release after emitting a successful raw proof; their outputs remain
retained and unactivated, with source hashes unchanged. This is output uncertainty,
not rollback. Paired injected observation faults test owned-child cleanup without
release; those faults are explicitly synthetic while the processes are real.

The same window checks legacy/mixed flags, empty, oversized and unterminated
input, nonempty preflight, malformed JSON, the exact 65,536-byte body boundary,
and the actual initial/completion ten-second timeout. Raw initial bytes, stdout,
stderr, commands, helper observations and original terminals are retained. Probe
result `57c730fa4172e15fbd4f29589a3aa83cf9600c1b487c2faed01a0db29f29c336`
comes from original session 72998, terminal `c75f81`, exit zero, with all 6,363
registered inputs stable. The tests do not reopen/activate outputs or run a full
fresh-Resume/restore/controller cohort, and establish no measured task or ACK
benefit, high-water RSS, physical durability or general tokenizer/platform parity.
Root terminal audit
`c4cad0752fcc0e2bb7ab81719f0a5b3327fef697a3cb88fd24a096db18172d04`
independently verifies the raw original command/terminal/observation joins and
replays all four closed-copy proofs. Source02's additional exact-attempt audit is
`c3c19399e3a1d31b8de298a046a1c8ada682cb324504d24fbda6d7837999bbfc`.

Supported-platform behavior, complete moved-work/RSS and physical cost, dedicated pressure and the
isolated 256-case numerical matrix remain pending. External host/artifact/child
authentication, full 72h/24h endurance, held-out evaluation, human usability and
exact final 0.15.0 distributions remain mandatory. All ten packages remain required;
this checkpoint establishes no measured 2× ACK benefit, 80% BLOB reduction,
acceptance or release readiness.

The earlier independent replay checkpoint fixed three source-level gaps.
Conditional cell scores now bind the registered profile's analysis policy;
metric-only scores still report no compaction coverage. The whole consumer
passes that profile only after raw case adaptation. Historical default scoring
and noncompaction resource output remain unchanged. Compaction replay requires
the exact verified phase and closed-action profile/status/outcome, with plain
activation booleans. Each controlled helper's original PID/birth is joined to its
ending intent, monitor acknowledgement and recorded closing chronology before
terminal; missing or altered evidence refuses replay.

The retained baseline runs ten methods: four pass (including the positive loop
over both codecs and runtimes), with 15 failed assertions and one unsupported
profile-keyword TypeError, zero loader errors or skips. The candidate passes the
same ten methods, two-file benchmark Ruff and strict reducer-only typing. Its
SQLite comparisons and independent verifier calls are real closed-file checks;
native frames and process histories are explicitly synthetic, with no compactor
invocation or OS observation. The baseline failure remains unchanged. Candidate
result `1aa4baf35c970e9bedcf52f271254aa4e5d11306dec7a52cf2c6f5e5ee672413`
and root terminal audit
`5b151a991403ead838a62ad5781e49dc46ffc03772fa41d2c2a5b7a4714f1547`
bind all 7,514 stable inputs. Those historical checks establish no authenticated
origin, actual native compaction, evaluated matrix or numerical benefit. The
bounded native follow-up above now verifies local protocol correctness only.
Complete native controller integration, the 256-case matrix, duration,
supported-platform, held-out, human and exact-final artifact gates remain pending.


## Fresh host observations with stable macOS boot identity

For a newly prepared controller run, use the host-observation constructor rather
than assembling a host lease by hand. It emits
`cigar.isolated-host-observation.v2` on macOS, with
`boot_identity_kind: darwin-kern.bootsessionuuid.v1`. The identity is SHA-256
over the canonical JSON encoding of the kind and the freshly observed kernel
boot-session UUID. Each admission reads the UUID again. A missing, malformed,
all-zero or unavailable UUID fails admission; there is no boot-time fallback.

Linux continues to emit the v1 observation using its original kernel boot-ID
formula. Existing macOS v1 records keep their original boot-time hash check.
Do not edit a historical record's schema, identity, expiry or binding to migrate
it. Create a new observation, new source-bound registration and new independent
admission evidence for each fresh run.

Create a bounded JSON specification with exactly these fields:

```json
{
  "schema": "cigar.host-observation-specification.v1",
  "isolation_evidence": {
    "path": "/absolute/new-study/isolation-evidence.json",
    "bytes": 123,
    "sha256": "<actual SHA-256 of the independent evidence>"
  },
  "start_monotonic_ns": 1000000000,
  "expiry_monotonic_ns": 2000000000
}
```

Replace the illustrative values with the actual evidence binding and the
preregistered live monotonic interval. Preserve the study's original duration
and bounds. The constructor validates the evidence file and interval, requires
an absolute output path with a canonical, user-owned private (0700) parent, and refuses occupied outputs.

```text
python benchmarks/durable_acceptance_controller.py --prepare-host-observation /absolute/new-study/host-specification.json /absolute/new-study/host.json
```

Bind the resulting `host.json` as `host_evidence` in the new execution
specification. Python integrations can call
`fresh_host_observation(isolation_evidence, start_monotonic_ns, expiry_monotonic_ns)`;
the CLI additionally checks the actual evidence file and live publication
window. An observation identifies a boot session and an interval. It does not
authenticate isolation, publisher artifacts or execution authority. Acceptance
still requires the independent authentication callback and all existing
artifact, inventory, source, expiry and role checks.
