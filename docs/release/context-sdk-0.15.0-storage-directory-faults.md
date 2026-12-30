# CIGAR-owned directory-sync development controls

This unpublished harness tests the directory-sync calls CIGAR owns. It preserves
production source, manifests, lockfiles, SDK packages and bundled worker bytes.
The registered local matrix and independent closed-store replay pass. This is
development correctness evidence; release qualification remains false.

The local target is Darwin ARM64, Rust 1.92, Python 3.14 and Node 24 with the
previously qualified development SDK source `b6c57e082e8d42c5c7cbb8e861d599262e3d8352`
and default bundled worker SHA-256
`fbaa3e1768dd843e305c1c50b9a079c7af21f1a0a29ba08989a2fa2614b9744d`.
These packages retain **0.14.0 development metadata**, not final 0.15.0 identity.

## Source-supported seams

`PrivatePath::prepare_kind` syncs the parent after creating a protected store
directory. `PrivatePath::sync_creation` syncs its retained directory after the
Initialize/Resume transaction commits, before the runtime returns a Hello or
opens its authority listener. Maintenance syncs its final destination directory
after writing and syncing its manifest. The harness pins the original worker,
path and maintenance source bytes, checks source-leaf symlinks before reading,
then changes only copies in an explicit `publish=false` helper build.

Seven compile-time profiles cover control plus pre/post failures at
`parent-directory`, `store-directory`, and `maintenance-directory`. Pre failures
do not invoke the original `File::sync_all`. Post failures invoke the original
method on the same `File`, require success, and then return a modeled error.
An original sync error fails qualification instead of counting as a modeled
failure. The wrapper contains no FFI, runtime environment trigger or production
fault entry point. Production `EXCLUSIVE` SQLite locking remains intact; no
unused `xDelete` path is forced into the experiment.

The exact eight-field scalar witness is
`schema, profile, stage, call_index, original_called, original_ok, modeled_error,
physical_power_loss`. The child-global call index must be consecutive from one.
Control and preceding non-target stages delegate successfully. Exactly one
targeted modeled error is required for a fault operation. Boolean counters,
unknown stages/profiles, skipped stages and underlying errors
are refused. Public reply evidence is separate from these hook witnesses.

## Registered matrix

Each profile runs both installed SDKs and both checkpoint/schema-1 and
document-row/schema-3 stores: **28 actors and 56 target operations**.

| Profile family | Operations per actor | Actors | Target operations |
| --- | --- | ---: | ---: |
| Control | new-init, resume, backup, restore | 4 | 16 successful controls |
| Pre/post parent directory | new-init | 8 | 8 modeled failures |
| Pre/post store directory | new-init, resume | 8 | 16 modeled failures |
| Pre/post maintenance directory | backup, restore | 8 | 16 modeled failures |

The parent runs one installed-origin command, seven offline resolution commands,
seven single-job builds and 28 actor commands: **43 parent commands**. All seven
profile binaries are copied into distinct retained paths before later builds
reuse the new study target. This is a shared source-template/toolchain control,
not an identical-binary claim. Host-filtered metadata and the selected production
lock identities/checksums must match. Bundled SQLite source bytes, compiler
identities, generated sources, resolved locks, actors, configurations, proxies,
profile/recovery binaries and all 475 installed SDK files are checked before and
after. The entire cached dependency/system-library source closure remains
unqualified beyond the specifically bound inputs.

The exclusive executed output is
`releases/cigar-0.15.0-development/storage-directory-fault-native-01` outside the
release checkout. Preparation plans explicitly set `execution_allowed:false`;
the CLI execution request and parent execution plan register all retained
profiles/configurations/proxies before the first actor. No previous study target
or output directory may be reused or overwritten.

## Graph and authority controls

The immutable `tools/fixtures/storage-after-graph-v1.json` fixture seeds docs4 and
notes2, then makes an ordinary **unchecked** patch to docs5 with Unicode/CRLF
upsert, insertion and withdrawal. Four directed edges and all four edge owners
persist, including the obsolete-document ownership tombstone. There is no
finite checked-delta receipt in this fixture. Both full source provenances and
the untouched notes source must remain exact.

The baseline owner mints a synthetic grant/ticket, closes, and makes a default
public CLI verified backup. All later owners use fresh authority epochs. Full
recovery checks exact four-document rendered text and citations, source versions
5/2, stale-epoch CAS Conflict, old-ticket AccessDenied, retired-secret Transport
with `dispatched:false`, and obsolete-ID hijack AccessDenied. A notes-only grant
can require the independent `ref`; requiring `counter` fails
RequiredUnavailable with `dispatched:true` because its hard contradiction crosses
scope. This is intentional scope behavior, not a graph defect.

Each startup failure is reopened on its **actual retained target** using the
default packaged worker, before the independent new-destination baseline restore:

* Parent new-init failures retain a protected directory with no database. Stock
  reopening creates a fresh, empty store; this is not a decoder failure.
* Store new-init failures retain a valid empty database with persisted Initialize
  epoch but no successful Init/Hello. Stock reopening retains an empty graph,
  verifies both source versions zero and a fresh grant's empty compile.
* Store resume failures retain the full 5/2 graph and newly committed Resume
  epoch but no successful Init/Hello. Stock reopening retains the full graph and
  exercises the full fresh-authority controls.

Constructor error capture is confined to the constructor. Failures from later
reads/assertions cannot be reclassified as successful startup refusals. Actual
wire replies must prove Unavailable/`dispatched:false` before Hello for faults.
That classification does **not** mean there were no filesystem writes or that
the committed initialization/recovery epoch rolled back.

## Maintenance output uncertainty and closed snapshots

Target backup/restore calls use the installed public CLI with a disclosed
`--worker` observer proxy. A fault must return actual Unavailable,
`source_modified:false`, `output_state:unverified_possible`,
`retry:reconcile_output`, `activated:false`, and a stopped worker. The destination
is never automatically retried or overwritten. Read-only **default** public
Verify then checks the retained output without activating it. Verify checks
closed database/evidence and returns before manifest verification; Restore checks
the manifest. Since the modeled final-directory failure occurs after the
manifest's file sync, the destination manifest may already be complete and valid
despite the correctly uncertain earlier CLI response. No absent-marker or
rollback claim follows from that error.

Every operation also performs a separate explicit restore from the unchanged
canonical baseline backup into a **new destination**, verifies it, captures its
closed pre-activation bytes and activates a fresh default owner. Resume clones
are active-store copies without backup manifests: a new Resume epoch changes
database bytes, so a historical manifest must not be silently reused as valid.

Case labels are `<profile>-<python|node>-<checkpoint|rows>`. Observer directories
`observers/<operation>` are separate from actual target `<operation>` directories.
Bounded journals retain actual attempted/forwarded frames, correlated startup
replies and uncorrelated maintenance replies. Maintenance writes a single JSON
object without a final newline; the verifier follows that pinned wire contract.
Stock spawn observation starts before SDK construction and forwards unmodified
arguments/options. It records owned handles, birth identities, actual `ps` argv,
parent actor PID, executable hash and terminal state. Both proxy and helper must
be terminal before any closed copy. The observations are local evidence, not an
independently authenticated OS witness.

Closed snapshots per case are `baseline-closed` and `baseline-backup`; per target
they are `<label>-closed`, resume `<label>-pre-open`, startup
`<label>-target-after-recovery`, and separate restore
`<label>-restored-pre-activation` / `<label>-restored-after-activation`.
Terminal records contain `before_snapshot_monotonic_ns`. Closed copies admit only
the fixed database, rollback journal and optional manifest, and occur after
terminal proof. Assertions retain available closed evidence through `finally`.

The independent reader verified **260 closed-store reads**: 236 full
5/2 projections and 24 empty projections, with eight parent-init no-database
directories checked separately. It checks raw latest journal operations
and epochs, full documents/provenance/edges/owners, manifest/domain/hash fields,
source/backup conservation and public authority behavior. It also verifies all
172 terminal records: 56 original proxy/helper-family records and 116 default
stock baseline, target-recovery and restoration records.

## Retained local results

All evidence directories below are under
`CIGAR/releases/cigar-0.15.0-development/`, outside the release checkout.

* `storage-directory-fault-tests-02/result.json`, SHA-256
  `e59e19b36175b861a467c93af82a47487ef8f68a86120eb01791706bc0357148`,
  passes **19 methods** (eight owned and eleven independent), Ruff, strict mypy
  on two owned Python source paths and Node syntax: four commands, eight source
  bindings stable. Static01 passed its earlier tests but source review identified
  a wrong HostRequest protocol-field assumption; corrected02 matches the actual
  `{id,command}` request and nested protocol-bearing reply. Both receipts remain.
  Initial unquoted discovery-glob refusal and test-lambda lint failure remain in
  the tool transcript; no native case ran during those prechecks. Independent
  witness01/02 qualify their pure-ledger snapshots only, not the evolving driver.
* `storage-directory-fault-registration-01/plan.json`, SHA-256
  `7bdf9297e734aadcd6e0a133d2f6ab5dc268f7709b44789822fea09ca208ae4a`,
  registers the exact exclusive native01 argv before execution. Independent
  `storage-directory-root-audit-01/plan.json`, SHA-256
  `27179534ea50fcf3b575591a4faac05078ca7e3c0f8628a9e4f470fa31e18287`,
  binds the reader/oracles and immutable inputs before native execution.
* `storage-directory-fault-native-01/result.json`, SHA-256
  `7fe17a5bf5102ed5281effda2266c7582d1310dfd5beffae3d90b8df847831d9`,
  passes all **28 actors / 56 target operations / 43 parent commands**, with
  **40 modeled faults and 16 successful controls**. All seven binaries are
  retained. All twelve stability checks pass, all 56 original proxy/helper
  families are terminal, and finalization errors are empty. The authoritative
  original session72946 exited zero; no restart or native rerun occurred.
* `storage-directory-root-audit-01/result.json`, SHA-256
  `dbdf97460fea111d25ecc333c6f6f31573da59abfd9c72045c5744ebf3fb176f`,
  independently passes all wire/ledger/authority/process and closed-state
  checks. Details SHA-256
  `593629fa60b7a314cc77c50ca456a07bc955d05d5a0cc4f3436ef5f342c12687`
  records **260 reads = 236 full + 24 empty**, eight no-database parent-failure
  paths and **172 terminal records**. Startup faults persist the registered
  directory/Initialize/Resume effects while returning Unavailable before Hello.
  All maintenance fault outputs have full valid databases and manifests despite
  the correctly unverified earlier CLI result; default Verify remains read-only.
  Explicit new-destination restores and fresh authority pass; canonical source
  and backup bytes remain unchanged.

The independent reader's initial historical-helper admission failed its manifest
evidence comparison because insertion-order JSON differed from maintenance's
recursively sorted `serde_json::Value` normalization.
`reader-helper-failure-01.json` (SHA-256
`8eb224c7eb3204967f6675efe2b37f8406337ba65486bef17299aecf327fe4f6`)
and the failed source are retained. Corrected `reader-helper-admission-02.json`
(SHA-256 `b78782aafb8742524e22850d9c6497563a3ac9773cd3d5d2485f138530e3a627`)
accepts two historical closed backup controls before the preregistered matrix
reader. That reader correction is not a production defect or a native retry.

The root reader preserves the exact registered historical guide as
`storage-directory-root-audit-01/registered-guide.txt`, SHA-256
`f5f32163d3867fc83a945d7e9147d06eb8038deac1dd9ca6611f3c9943917bc7`.
This final guide has a separate post-study binding; qualified runtime, fixture
and test bodies remain unchanged.

## Limits

This models errors at application-owned directory-sync seams on one local
platform. It does not simulate abrupt physical power loss, establish device
write ordering, prove OS/storage authenticity, qualify timing/bytes/performance,
or replace final artifacts, platform CI, 72-hour uninterrupted endurance,
24-hour recovery endurance, held-out retrieval/task evaluation or unfamiliar
developer trials. All ten release packages and their mandatory gates remain
active; release qualification stays false.
