# Unpublished partial-write and post-sync controls

This separate development harness preserves the completed direct and protocol
fault tools, SDK b6 archives, packaged fbaa worker and production source/manifest
bytes. The preregistered native02 matrix and independent closed-store replay now pass
locally on Darwin ARM64. These are development correctness results using SDK b6
and packaged fbaa with development 0.14.0 metadata, not final 0.15 artifacts or
release qualification.

Five compiled profiles are registered: control, partial journal/database write,
and post-delegation journal/database sync. A partial write selects the first
eligible registered callback whose requested amount is at least two bytes. It
delegates exactly floor-half the original amount, using the original buffer and
offset. Only a successful original return qualifies the modeled IOERR_WRITE.
A post-sync profile forwards the original full callback and flags; only return
zero qualifies the following modeled IOERR_FSYNC. The callback witness records
bounded scalar amount/offset/flags/result/error fields, never evidence bytes.
These witnesses establish neither physical write volume nor power-loss behavior.

The graph fixture has docs fact/obsolete and notes ref/counter, with exact Unicode
and CRLF text and nondefault line numbers. Seed versions are one each. Requires
fact to ref advances docs to two; supports obsolete to ref advances docs to
three; symmetric contradiction fact to counter advances docs to four and notes
to two. Four directed edges and historical ownership are retained. One checked
delta upserts fact, inserts new and withdraws obsolete, advancing only docs four
to five. Existing relationships and dangling ownership remain; no edge deletion
is invented. A fresh notes-only request requiring `ref` stays healthy. Requiring `counter`
under that grant must return `RequiredUnavailable` with known server dispatch,
because its hard contradiction depends on `fact` outside the grant. Notes
revision two and provenance remain unchanged, and obsolete-ID
hijacking must be refused. This permanent fixture makes no finite-clock claim.

A baseline must be closed, verified and backed up before reopening the fault
owner and minting its actual revision, grant and ticket. Each fault submits one
actual checked frame with no automatic retry. Caller delivery remains unknown
without a correlated reply. Recovery is classified as exact prior, exact current
or actual refusal; mixed accepted document/graph/receipt state is never allowed.
Healthy recovery requires a fresh epoch, atomic receipt/source matching, old CAS
and credential/ticket refusal, full affected context and unchanged notes evidence.
For a recovery refusal, a registered operator workflow must restore the verified
baseline into a new directory, activate a fresh owner and issue fresh grants.
Restoring historical evidence does not authorize retrying an uncertain mutation.

The default recovery worker must be witnessed before SDK construction, including
constructor failure. Test-only spawn observation must forward the original args
and options unchanged, return the original process object and leave installed
SDK bytes and default worker resolution intact. Closed snapshots require exact
owned process terminal witnesses first. The observed native matrix and independent replay are recorded below. Final
artifact/platform, physical durability/pressure, performance, endurance, held-out
and developer qualification remain pending.

The fixture is the separately owned `tools/fixtures/storage-after-graph-v1.json`,
SHA-256 `df2c8a21292bd086d4b71c286081a20cd0b16db695dbbdcc404a139b8ad7f6e0`.
Its schema stays distinct from the actor configuration. The matrix registers
20 natural cases (five profiles, two SDKs, two codecs) plus four control-profile
corruption/refusal/restore cases. Those four copies change exactly one registered
integrity metadata field to a different 64-hex digest after closure; they model
neither I/O failure nor physical corruption from power loss.

Each case retains `baseline-closed` and the publicly verified `baseline-backup`,
then `before-recovery` after the original proxy/helper family is terminal. Raw
faulted snapshots may contain a hot journal; they are preserved without assuming
read-only full-state decoding will succeed. Successful default activation retains
`after-recovery`; refusal retains `refused-recovery`, followed by a new restored
directory, `restored-pre-activation` after public CLI verification and before any
activation, and `after-restore`. Corruption controls also retain
`corrupt-pre-open` before attempting the default constructor. Every seal follows
its matching observed owner terminal record; baseline and mutation families have
separate observer journals. Constructor refusals record their actual public code
and delivery metadata, rather than assuming a particular native code is exposed.

The Python operator uses the installed `python -I -B -m cigar_sdk.store_cli`.
Node discovers the actual installed package's `cigar-store` bin and executes it;
there is no assumed public `/store` import. Default activation uses unchanged
installed SDK bytes and the default packaged fbaa resolver, while the two initial
owners use explicitly disclosed unpublished observer/helper overrides. The five
compiled profiles share a frozen source template and toolchain, not identical
binary bytes. No production manifests, lockfiles, lint policy or fault controls
are changed.

The first native study is preserved as failed: all five profiles built, but the
first control actor incorrectly required both notes documents in a notes-only
context and received the intended `RequiredUnavailable`. Its closed recovery
snapshot and process terminal records survived the assertion failure. This is a
fixture assumption correction, not a production defect; successor native02
preregisters the two separate scoped outcomes without weakening the graph.

The final source-static study `storage-io-fault-after-tests-03/result.json`,
SHA-256 `2b721365275479492f0b3397a8fa2dbbc554cdab0aa0b2fdee0d75f8d993b581`,
passes seven owned and seven unchanged independent unittest methods, Ruff,
strict Mypy on two owned Python paths and Node syntax. Parameterized subtests are
not promoted to an invented exact count. The owned observer tests first accept
valid terminal/wire evidence, then reject forged counters, replies, callback
flags and process witnesses. A real synthetic child proves that an observation
failure reaps the owned handle while retaining the original failure and an
incomplete terminal witness. The earlier independent seven-method delegation
study qualifies its frozen function snapshot only; static03 binds the final
runtime sources. Static01/02 remain separately retained.

Registration02 SHA-256
`bec705511350d1898600367c30f748124fccade9d2517c81d5cdd22c0b7d06ba`
was frozen before native02. Its parent execution plan binds all 24 configurations,
actors, two observer bridges per case and each retained profile executable before
actor dispatch. Preparation-only profile plans retain `execution_allowed:false`;
they are not substituted for the parent registration/execution authorization.

`storage-io-fault-after-native-02/result.json`, SHA-256
`6fb5e845c6bd32d0d14c2fbf9536e5529b0f96c23d7a52e6236266357d5afd71`,
passes 24 cases and 35 parent commands. Eight control-profile initial calls have
actual correlated ACKs; sixteen delegated partial-write/post-sync calls have one
forwarded checked frame, no correlated reply and `Transport`/unknown delivery.
All sixteen recover exact prior docs version four with Unknown proof, fresh
epoch and equal-version old-epoch CAS refusal. Four natural controls recover
exact current docs version five with matching Admitted proof. Four separately
corrupted copies report actual public `Integrity`/dispatched:false at startup;
all four restore the verified baseline into new directories and activate exact
prior state with fresh authority. No automatic mutation retry occurs. All nine
source/tool/installed/generated/executable/profile/plan stability flags pass,
and all 48 original observer families are terminal. Default recovery and four
restore activation terminal witnesses precede their seals.

Independent `storage-after-root-audit-02/result.json`, SHA-256
`bbd04f137ca52e619612d0d72df2989265668baaa73514644cf318b73458c82d`
(details SHA-256 `4fa35bc6534753803a5ee8a3ef864ff645d592cd17157ee97c256713192ca0a9`),
checks all 24 full wire/delegation/proof/authority outcomes and 108 closed-store
reads: 100 complete expected-state matches and eight expected `JournalHead`
refusals from the four corrupted pre-open/post-refusal pairs. Every accepted
state has two sources, four documents, four directed edges and four retained
edge owners. It verifies exact Unicode/CRLF text, citations, provenance, source
versions, receipt/source atomicity, ownership tombstones and the two separate
notes-scope outcomes. Original stores/backups remain unchanged; SQL comparison
proves precisely the one registered metadata alteration in each corrupt copy.
Four restored-pre-activation copies and four post-activation copies independently
match the baseline, closing that snapshot coverage gap for this fixture. All
475 installed SDK files, profile/source/SQLite/lock/executable bindings and
process witnesses are checked.

Native01 remains failed with SHA-256
`fbcf736f13490e1500963d971be46660d4165163e7a20742078eaf39e989e393`.
Independent failure audit SHA-256
`2fb6920db1f98c4ce40c22d0c5ea2a852c08a8bac074ac76add221cda2edd0c0`
verifies its baseline/backup prior and pre/post recovery current full states;
the scope assertion error did not establish a production defect. The original
root audit01 plan remains unexecuted. Final guide bytes are recorded separately
from the historical static03/audit02 guide binding; runtime/fixture/test bytes
are unchanged after those studies.

Complete cached dependency/system/compiler byte closure and external process or
publisher authentication remain unqualified. This permanent synthetic fixture
does not establish finite freshness, directory-sync faults, arbitrary torn-write
behavior, actual power loss, filesystem pressure, write-volume/latency/RSS gates,
all platforms, full 72-hour/24-hour endurance, independent held-out benefits,
unfamiliar-developer trials or final 0.15 distribution qualification. All ten
release packages and their mandatory gates remain active.
