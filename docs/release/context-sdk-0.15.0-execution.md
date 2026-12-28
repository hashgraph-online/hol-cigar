# CIGAR 0.15.0 execution tracker

The release goal is **active and incomplete**. All ten work packages and all
thirteen qualification categories below remain required. Estimated readiness is
45%; **0/10 work packages are fully release-qualified**. The estimate is a planning
judgment, not a measured fraction of acceptance gates passed.

Scope: [release plan](../proposals/context-sdk-0.15.0-release-plan.md).
Branch: `release/0.15.0`, based on upstream
`fa2f4690cfb573d1a6cab6ec9544b18599e22baa`.
Only the five unfamiliar-developer usability trial is waived. No other gate is
waived. See [resumption instructions](context-sdk-0.15.0-bot-handoff.md).

Update this document in place. Keep immutable attempts, failures and raw evidence
in the release evidence directory; do not prepend historical turn logs here.
Complete earlier histories remain in Git commit
`b0ebd27c6d20c82d456c5aa559b161a503957515` and byte-identical local snapshots
`E/root118-documentation-before-0.md` and `E/root118-documentation-before-1.md`.

## Current execution

<!-- BEGIN CURRENT C9 EXECUTION -->
**C9 native Root02 is running with independently admitted Source03. Root01 failed.**
Frozen product candidate: `d775e8bcde9fae48873f3bbaca7d5c837f006d48`,
epoch1792191011, clean clone `V/mac-native-c9-clean-root01`. Later documentation
commits do not change this candidate. Estimated readiness stays45%;0/10 work
packages fully qualified;all13 acceptance categories remain open.

The committed qualifier fix authenticates and selects the installed npm test
worker before the unchanged full47-file Node test call. All57 release unit tests
passed, including53 unchanged prior methods. A separate real Node diagnostic
passed466/466 with zero skips/failures, including both native backup/restore
tests. Source/unit review:
`E/darwin-c9-node-worker-selector-source-unit-root01-independent-review.json`,
SHA256`bf0cbd193b3a733547bf5412da2f00b10a060b08c0aac008e4ad35b333514fe5`.
Diagnostic review:
`E/darwin-c9-node-worker-selector-regression-root01-independent-review.json`,
SHA256`77975aa4c415ac10e68b34ff36097351ef04db70aa271f30e2df771d2aba1514`.
This diagnostic used retained C8 installed bytes plus the new worker selector;
it does not establish a C9 installed-distribution pass.

**C9 Git-only capture: terminal pass,session63473/baabde.**
All seven supervised owners passed under original600/fixed5 bounds. Independent
review joins416 public bodies plus Rust configuration to Git blobs/modes and a
fresh clean HEAD;all55 protected benchmark bodies remain unchanged.
Actual capture: `V/mac-native-c9-source-capture-root01/source-capture.json`,
SHA256`cd08ddfc3cf1093fdf3d0570c39c90a52e012303e77a3ef7a7b9f52ec18d2404`.
Review: `E/darwin-native-c9-capture-root01-independent-review.json`, SHA256
`fe99003e67fbc7eaefca3fac99917b379b2f48fe928721f62532bcb7580f0918`.
Incremental capture checkpoint:
`E/continuation-after-c9-capture-root02.json`, SHA256
`29d650f991dc9aedc93f45f1d935940a12683be60532e74fc72e381f0c7afc39`.
Its runtime-scope companion explicitly links the four exceptional runtime/Git
roles to the actual capture review rather than claiming a new runtime census.

**Native Source02 records the failed attempt; preserve Source01 and Source02.**
Source01's actual raw controls passed37, while its receipt/vector incorrectly
declared36. Root inspection caught the mismatch before canonical admission or
build dispatch. Source02 restores strict catalog zip-length checking, preserves
exact authority/fixture source comparisons, and records37 truthfully. Source01
all bytes/raw logs and Source02 supersession record remain retained.
Source02 vector: `E/darwin-native-c9-source02/final-source-vector.json`, SHA256
`984f8cf8820f8147e7521ae99d2c664cb4c63e6caa7b6b9ba7792c7ea77bb830`.
Catalog SHA256`2804731dbc9df14220f60b6cd92f27bdd37a2b58c702a7e29f5b290c36cdde91`.
All37 separate canonical controls passed36998/9a9d42; result SHA256
`ea2e60f60b32cef0403718e1d52a06f54dafe217eed2705ac434841fe603e711`.
Root admission98131/807749 freshly authenticated31,045 regular input bodies,
1,633,650,090bytes, original tool/vendor authority and exact clean candidate:
`E/darwin-native-c9-source-review-root01.json`, SHA256
`543eae89f4a54c2921906923a5e1f18e63771f187dc92ade4f13f35cde786f35`.

**Actual native handle90507 is TERMINAL,exit1 (36b482). Do not poll/restart it.**
A3 is `/Volumes/BlackThread_3/CIGAR-test-storage/2026-10-16`.
Failed host: `A3/darwin-native-c9-root01-owner/failed-result.json`, SHA256
`922f5a2bc59295d58a3971a54402a4fce3fcf146015744cfce2add1df9179d7e`.
The live monitor encountered a compiler-created directory that disappeared:
`target/aarch64-apple-darwin/debug/deps/.tmpHSgwti.temp-archive`.
Six maintained commands completed successfully: cargo/rustc version probes,
adapter/package creation, release build, and adapter tests. Core tests have
partial streams and no receipt. There is no completed native-suite/build manifest
or C9 installed SDK result. Preserve all failed output/target/vendor/tmp bodies.

Original owner cleanup FAILED: disposal ValueError and kill PermissionError.
The exact failed second process-observation predicate/raw output was not retained
and remains UNKNOWN; do not attribute it to a deadline or claim clean disposal.
Later independent process inspection624c9d found group55068 empty. Later absence
does not prove original cleanup success. Root01 has no remaining process;
Root02 is a separate active attempt described below.
Independent failed-run audit:
`E/darwin-native-c9-failure-root01-independent-review.json`, SHA256
`49a39fa2889bc0c8d6b9c9beb9b9ef00d183164cf35da67c0e74b3aae2e678f5`.
It joins actual terminal/launch/owner/raw command evidence and all55 protected
bodies. It explicitly excludes a new full source-input census/mutable target hash.

Exact Rust1.92.0 public producer provenance is retained under
`E/rust-1.92.0-archive-producer-provenance-root01`: official tag resolves to
`ded5c06cf21d2b93bffd5d884aa6e96934ee4234`, matching the actual compiler version;
locked tempfile3.20.0 crate checksum is verified. Acquisition result SHA256
`07a3f23cacd357ae2371c6314ed60f33bbcf773d692c2e2c06ce477b518e9b17`.
The compiler creates a .temp-archive directory containing tmp.a, renames the
archive, then removes the directory. This is source/version evidence, not a
reproducible compiler-binary attestation. The directory mode follows the builder
and inherited umask077; do not invent a crate-intrinsic0700 guarantee.

**Source03 is frozen and independently admitted; native Root02 is LIVE.**
Vector: `E/darwin-native-c9-source03/final-source-vector.json`, SHA256
`c08c4f17ea2ae84ed302ca6d8ed035bf109ada9fc95b76a2461b7a62c7b9ee55`.
All53 canonical controls passed1411/29ed88: the original37 plus16 targeted
archive-role tests. Result SHA256
`83ea054533aa94cb1acc6e212eb29947a3787499e094d2a5d2f9a7c00a5949fa`.
Narrow-delta/producer review046538 passed, SHA256
`6f28d0ca3dd7714d1e9589175e37c581acdbea493396fee702ed5d08ff32ef04`.
Full Root admission87187/562935 freshly authenticated all31,045 input bodies,
1,633,650,090bytes, all55 protected bodies and exact candidate, SHA256
`5b4acf4f29a403a752388038288b41b07323e0f8a4b8da7e9f77218fd052f3d0`
at `E/darwin-native-c9-source-review-root02.json`.

The source-derived exception admits only exact .temp-archive/tmp.a retirement
under four declared target/deps paths during build/adapter-tests/core-tests,
with anchored nonfollowing rechecks, explicit missing-before-observed counts,
0700 directory/0600 file checks, bounded enrollment/events and no historical
inode claim. Authority, SQLite fixture handling and collector remain unchanged;
all original3600/600/1800/fixed5 limits and resource/alias controls remain.

Actual launch030287 started session4499; poll88e3c4 confirmed that same handle
live. Poll4499 without restarting on an observation timeout. Output/owner roots:
`A3/darwin-native-c9-root02` and `A3/darwin-native-c9-root02-owner`; tmp:
`V/darwin-native-c9-tmp-root02`. Running target/tmp/logs are not immutable
checkpoint authority. Actual native success and artifact/raw-command review
remain pending. Never apply the Root01 success auditor to either Root01 failure
or Root02. The separately bound Root02 reviewer is prepared at
`E/review-darwin-native-c9-build-root02.py`; preparation marker SHA256
`33c639770ba1f8561b9935e0c06f23d15a3b9fea67aacd4a79796916b1dd7bbb`.
It adds bounded archive-summary validation; six local policy controls passed.
The actual success reviewer remains unexecuted until verified terminal success.

Source-only downstream Source01 drafts are frozen and independently checked,
but their native authority is now stale: they bind failed Source02/Root01.
Preserve these packets; create fresh successors for Source03/Root02. Current/minimum
SDK finalizer boundary controls passed14/19 under separate canonical30s owners;
offline preparation controls passed13. Their source markers are
`E/darwin-c9-full-sdk-finalizer-source01/source-vector.json` (38a1acff...),
`E/darwin-c9-minimum-sdk-finalizer-source01/source-vector.json` (04c06c99...),
and `E/darwin-c9-offline-operational-source01/draft-source-vector.json` (cd884a5b...).
All actual candidate/host/SDK-success/installed-body authority remains pending.
Prepared C9 distribution and SDK46-control runners/reviewers preserve the original
protocols; none is a substitute for actual finalization or installed tests.

**Use the fresh downstream Source02 drafts for Source03/Root02.**
These remain source-only: actual native/distribution/SDK success authority is
pending. Preserve the earlier Source01 packets and their historical controls.
New distribution finalizer marker:
`E/darwin-c9-distribution-finalizer-source-vector-root02.json` (d1bec860...).
Current/minimum SDK finalizer markers:
`E/darwin-c9-full-sdk-finalizer-source02/source-vector.json` (89508468...) and
`E/darwin-c9-minimum-sdk-finalizer-source02/source-vector.json` (79c4f650...).
Offline marker:
`E/darwin-c9-offline-operational-source02/draft-source-vector.json` (76cdc423...).
Root independently passed14 distribution-finalizer,14 current,19 minimum and13
offline boundary controls. Results are respectively
`E/darwin-c9-distribution-finalizer-controls-root02/result.json` (4b8840ab...),
`E/darwin-c9-full-source-controls-root02/result.json` (13f49c37...),
`E/darwin-c9-minimum-source-controls-root02/result.json` (3108bc86...), and
`E/darwin-c9-offline-source-controls-root03/result.json` (1ab89753...).

The first Root offline precheck refused a missing explicit socket declaration
before creating any owner or running controls (cfb55a). Its exact tool response
is preserved; the frozen marker was not edited. A separate companion
`E/darwin-c9-offline-source02-socket-declaration-root01.json`, SHA256
`dfd3bd8a61bc67d3997ff6d613db7e11d9463495ca71e6a3676cae84fa5daaf5`,
binds that same76cdc marker and explicitly records no operational socket/SDK
execution and null actual SDK/body authority. Fresh Root03 runner binds this
companion and passed the original13 controls. An earlier alternate-name companion
is retained unselected. The first local distribution-finalizer14-control attempt
also failed a stale role projection; its source preimages/raw streams and later
corrected pass are retained. These are source-control outcomes, not runtime passes.

Source01 SDK source/success reviewers below remain historical, bound to the old
packet roles. Fresh Root02 SDK reviewer/policy/full46-control runner projections
are prepared for Source02. Marker:
`E/c9-sdk-root02-reviewer-preparation-root01.json` (0ad225d9...). Root independently
verified the exact namespace/policy-pin projection of all seven complete bodies,
with shared Node validator unchanged; review:
`E/c9-sdk-root02-reviewer-projection-root01-independent-review.json`, SHA256
`11c2cd8ef922f794650f46c7769b52ccdf9c50a4cd80caca92a2718edb810320`.
Twelve local projection/policy controls passed and their raw streams are retained;
they are not relabeled Root canonical controls. All actual46-profile/source/success
audits remain unexecuted pending final vectors and actual artifacts. Do not
execute old reviewers for new outputs.

The independent SDK success auditors now require exact Node466/466/zero counts,
all47 original argv/files and source-bound emissions, the actual installed native
worker environment/hash/complete manifest, copied Node executable/PATH, and both
positive native backup cases. The previous generic positive-count check is gone.
Root separately ran11 Node guard controls and11 minimum policy/reviewer controls:
`E/c9-sdk-node-review-controls-root01/result.json` (cb37be8e...) and
`E/c9-sdk-minimum-review-controls-root01/result.json` (1718264d...).
Actual retained C9 Node-only diagnostics are positive guard fixtures; failed C8
missing-worker/two-skip logs are negative fixtures. Neither is a C9 SDK pass.
Reviewer source marker: `E/c9-sdk-reviewer-source-preparation-root01.json`,
SHA256`e8abae3b7a73781e796bfbcbaf0c5595e295b8343e5b19b2caf0aca2d1dc2a15`.
All four actual SDK source/success reviewers remain unexecuted. The minimum
module-load-only first attempt (exit0/tests_run null) is preserved and explicitly
not a test pass; later11-test controls passed. Historical source preimages remain
retained, including the pre-freeze stale output-role correction.
Frozen-draft checkpoint: `E/continuation-after-c9-sdk-drafts-root04.json`, SHA256
`179050dc24def14b4c2d6e5ee73d2e4d909e4d46adf5de1775a19d312dddbe2f`.
Later independent control results are separate records; all13 gates remain open.

Next: observe the existing native Root02 session4499 to actual terminal.
The fresh downstream Source02 packets are frozen and their boundary controls
passed as described above. Only after actual native success and independent
review may those packets bind its host/artifact/audit authority. Finish distribution, full
current/minimum installed SDK, whole offline qualification and the remaining
platform/endurance/benefit/final release gates. No C9 distribution/SDK/offline
success exists yet. No endurance run is active.

**Retained C8 results remain diagnostics for their own candidate.**
C8 native passed all11 maintained commands,180 top-level Rust tests,three exact
helper ignores and41 nested ownership probes separately; native review SHA256
`8006f05b5ef84cdbe312e447ffd7f7c3632052815d10338119048b2473bf441d`.
C8 distribution Source03 passed four owners/five maintained steps; review SHA256
`33e06bc4bd1076de469a0c6bdc5e4768aa6d59ab4ff0fe97a4b81ff31732cd7a`.
C8 current full SDK failed the strict zero-skip gate: Python wheel/sdist each
passed840tests+209subtests; Node464/466 passed with the two native backup tests
skipped because the installed Node worker was not selected. All19 owners
returned0/clean disposal, but qualifier failure is authoritative. Failure review
SHA256`42b64538405dbb388ece1425016df1096d4f739645bb326d5bb33bde88dbd053`.
No actor final post-custody exists for that failure. C8 minimum SDK is admitted
but unexecuted with the same known defect; do not run it merely to repeat this
failure. The unexecuted C8 offline draft cannot bind a failed SDK preparation.
Do not relabel C8 results as C9 or rerun passed historical native builds.

**Historical auxiliary raw retention gap remains UNRESOLVED AND UNWAIVED.**
`E/darwin-c8-minimum-sdk-draft-premature-controls-retention-gap-root01.json`,
SHA256`993588c2e9984b7168aa3f2499bc447a008945525b94d637193d31aed8ef7cdf`.
An earlier44-control draft failed1+2errors and its raw streams were overwritten
by a later41-control pass. Only summaries/tool IDs remain; do not reconstruct
missing raw evidence or claim complete retention. No native/SDK workload ran
in that auxiliary attempt. Actual C8/C9 qualification raw evidence is separate.

Only the five-human trial is waived. All10 original packages/all13 categories,
platform/endurance/benefit/physical-capacity/artifact gates remain required.
Full evidence before this update is preserved by the previous C9 checkpoint
`E/continuation-after-c9-root01.json`, SHA256
`33fb67bc651df09c73ac3110b0a33803e11f7aca9f5d89d260df1ac307d1ce0c`,
and exact documentation preimages. Never read private credentials or VM stores.
<!-- END CURRENT C9 EXECUTION -->

<!-- BEGIN HISTORICAL C7 DIAGNOSTIC -->
**C7 native build and independent raw verification passed. Do not rerun it.**
Host session85210 is TERMINAL (`529420`,exit0), completed in2093.892521958s
within original3600/600/1800/fixed5 bounds. All11 maintained commands passed,
with180 top-level Rust test passes, three exact helper ignores and41 nested
ownership probes counted separately. Output/owner roots are respectively
`/Volumes/BlackThread_3/CIGAR-test-storage/2026-10-16/darwin-native-c7-root01`
and its `-owner` sibling; temporary data is `V/darwin-native-c7-tmp-root01`.
Host result SHA256`6875afe3a8757caf4a3d807ab625bcf9950f17a301ca87acda73763d308c8e62`.
Independent review: `E/darwin-native-c7-build-root01-independent-review.json`,
SHA256`d109f3a31b7afeef4a15f55fb04c26dbb3f19731b0bd0f7d6ba9256dfc0581b8`.
It joins raw commands, tests/probes, artifacts and complete pre/post custody
reports. The actor performed live31045body reads; this audit freshly joins report
bodies/pins/metadata/anchors, not another original-input body census. No full OS
closure, independent second build or release qualification is established.
No endurance study or full SDK run is active. Session84433 is TERMINAL
(cc15d8,exit1); preserve its complete failure and do not restart that packet.

C7 is frozen from clean commit `3648ca50b1884139f58571dfb6013bad8a46f813`,
epoch1792181408, at `V/mac-native-c7-clean-root01`. This contains the committed
wheel-worker selection fix6233da0e. Subsequent documentation commits do not
change this captured candidate. Use that clone for later packaging, not mutable
W HEAD. C6 passes below are historical and cannot qualify C7.

The seven-command Git-only capture passed. Root independently read/joined all
416 maintained public source bodies plus `rust-toolchain.toml`, Git blobs/modes,
original command clocks, raw streams and clean process-group disposal.
Capture: `V/mac-native-c7-source-capture-root01/source-capture.json`, SHA256
`0ac1be1aa7481bffc79ef50b5821042f98540cdd04a2f17e724ff75ce7241739`.
Review: `E/darwin-native-c7-capture-root01-independent-review.json`, SHA256
`e79adb33ae431318910efccd6bedfb311fe329d322fdcac9f109ecc58825a3cb`.

Native Source01 passed36 canonical controls. Independent admission freshly
hashed all31,045 source/vendor/tool inputs,1,633,645,445 bytes, and all55
protected benchmark bodies. Original vendor remains the authenticated read-only
input;69 Rust toolchain files are copied. Output/cache/temp remain external.
Vector: `E/darwin-native-c7-source01/final-source-vector.json`, SHA256
`560900d9f60f36dcd30c5681bbc0581058903d18c56f3680eea351574ef71856`.
Admission: `E/darwin-native-c7-source-review-root01.json`, SHA256
`1f298b55b986144d256afa13632d07f73d2ba44bbd0b83354a78af2d2f14aea8`.
Success auditor `E/review-darwin-native-c7-build-root01.py` completed as
`1fc0af`,exit0, against the actual host result above. Its13 parser/source controls
used retained C6 raw fixtures; the separate actual C7 test results are above.

**C7 distribution preparation/build and independent reviews passed.**
Finalized packet: `E/darwin-native-c7-distribution-source01/final-source-vector.json`,
SHA256`509350b597749b9585ceb3e743ef81e144de99382fedd27c3d173c1ef26db01f`.
Eight finalizer controls and11 canonical distribution controls passed. Source
admission rehashed6589 declared inputs. The first Root admission refusal used an
outdated verifier missing the established exact UV/Cellar role; its preimage and
failure77d409 are retained. Only the verifier was corrected from actual C6Root04;
the frozen C7 packet and permission checks stayed unchanged.
Staging48348 and build4718 are TERMINAL,exit0, with original600/1200/900/fixed5
bounds, all9 staging owners,4 build owners and5 maintained build steps passing.
Candidate: `V/mac-c7-distribution-build-root01/candidate.json`, SHA256
`77dcc814f99f13cb5fcc67b8b1420c09efc15861945b8928e775eba8e401b5d6`.
Prep review: `E/mac-c7-distribution-source-preparation-root01-independent-review.json`,
SHA256`b6a06e1e2cfdc380434dd19f9084e7ea32580b6cc5c7f7720ad72c0e89d45c35`.
Build review: `E/mac-c7-distribution-build-root01-independent-review.json`, SHA256
`3d454e672e2e18793658cdf475006a1397cdd5a9cf7e40af6676f9e464df7c25`.
It replayed the whole maintained verifier, authenticated5838 tool bodies, all5
archives and exact C7 source/native joins. Diagnostictrue/release-readyfalse are
retained; the final-release verifier correctly refused this diagnostic candidate.
The maintained SDK diagnostic ran from these fresh archives under read-only
PythonRuntimeRoot02. Both full Python suites passed840 tests and209 subtests
with zero skips, but npm consumer installation failed before the47 Node files
could run. Do not execute old RuntimeRoot01 or rerun completed C7 builds.

Offline supportSource02 preserves original application exits/stdin/separate
streams and joins application timestamps within the original canonical owner.
Vector: `E/darwin-c7-offline-owner-support-source02/support-source-vector.json`,
SHA256`593d2c2b8447e47982eb2dc011f9835fde0925f557bb7621df27317cdd7a290f`.
Root independently repeated22 pure controls and joined all nine fixture
outcomes/raw streams/groups and application receipts. Three canonical owners
(broken-pipe, spawn-failure, hang) failed as expected with clean disposal; the
wrong-exit fixture's real exit2 was correctly refused when1 was expected.
Review: `E/darwin-c7-offline-support-root01-independent-review.json`, SHA256
`fff3e1e0d06370daff0847438939b6b38634c0cb71e29a7a96d2b51a98ebf23f`.
SupportSource03 now implements aggregate first-failure adoption/latching,
retaining the original child cleanup deadline and refusing further work after
failure. Root independently repeated36 pure controls and checked all nine fresh
fixture outcomes, including exact child/aggregate failure-ledger joins.
Source vector: `E/darwin-c7-offline-owner-support-source03/support-source-vector.json`,
SHA256`5ba3004222e424486b0407fa384805bec0b6ddad1d679129d0b701615e4b9b69`.
Review: `E/darwin-c7-offline-support-root02-independent-review.json`, SHA256
`25a435f70b49ff3f43d58d9a3c43412f638cb181942e80b9cf205a12e0854384`.
This remains support evidence only. The operational entrypoint, preparation and
resource bindings are pending. The complete offline packet still requires188 launches,
172 stdin Rust oracles,15 Runner calls (three expected exit1),516 comparisons,
and both real socket denials under OS-enforced network denial. Preserve original
19290/600/30/900/fixed5 limits; no test substitution or timer renewal.

**Full SDK Source02 is finalized and admitted; actual attempt failed at npm install.**
Source01 remains retained after two pre-publication finalizer refusals: its262-leaf
roster omitted24 nested telemetry fixture emissions. Source02 closes all286
candidate leaves, including those24 files and ten build logs. All73 public
release modules were freshly joined to C7 Git blobs. Six finalizer boundary
controls and all46 canonical contract controls passed, with original41 bodies
preserved plus four worker-selection and one complete-fixture-roster control.
Vector: `E/darwin-c7-full-sdk-source02/final-source-vector.json`, SHA256
`93c9638642e5a8f79099a2fb9c191164ee16dd4bf2a3faa520b5ceaab7f50e4e`.
Controls: `E/darwin-c7-full-sdk-profile-controls-root02/result.json`, SHA256
`8268c77d645479f1944ede880effd94e2c7207e8f9a0e7592478faf79c6d80f7`.
Root admission a53a58 passed after2862 input observations and preserved55 bodies:
`E/darwin-c7-full-sdk-source-root02-independent-review.json`, SHA256
`bd6fa0bb972af55cfea560c7e35c781ec2ec52bd8f5ddf6e3601408eb682058c`.
The first admission refused historical/current proof pin identity. Both bodies
are independently authenticated and parsed-object equal; sorted JSON encoding
makes their bytes/SHA distinct. Only Root's reviewer was corrected; old reviewer
preimage `E/c7-full-sdk-admission-before-proof-identity-root02.py` is retained.
Actual session84433 ended cc15d8,exit1, under original13200 aggregate/600 setup/
14x900/fixed5 bounds, with17 owners launched and cleanly disposed. Roots remain
`V/darwin-c7-full-sdk-root01` and `V/darwin-c7-full-sdk-controller-root01`.
Failure result:13184 bytes, SHA256
`4e4afa343411907742c98b37c13f75bb201d2b63e41e7ceafaae9846c73cf0e3`.
Both complete Python suites passed840 tests and209 subtests with no skips;
wheel/sdist rosters and explicit worker selections match. Six-archive npm test
installation passed, then main consumer npm-install failed ENOTCACHED seeking
protobuf registry metadata, despite the exact protobuf archive being present.
Final npm dependency receipt/tests and offline phase were not reached; original
actor post-custody remains unknown. Root independent failure review5ac6f9 passed:
`E/darwin-c7-full-sdk-root01-failure-independent-review.json`, SHA256
`ac94af6b13dea05f39b1dc311d2422200c6f95028ad798872c540f3c76bbf25a`.
It freshly replays all17 owners/raw streams/journals/original clocks, both JUnit/
stdout joins and worker manifests, original inputs/current1689-file runtime and
all55 protected bodies. Later independent input equality is separate from the
missing actor post-custody. The success auditor remains unexecuted; its11 parser
controls passed separately. No full SDK/offline/release pass is claimed.
The C8 successor above contains the committed runtime-resolution fix. Retain
this completed C7 diagnostic separately; it cannot qualify the changed C8 source.

**Minimum macOS Python3.14.0 runtime is prepared and independently verified.**
Frozen Source02 vector: `E/darwin-minimum-python3140-readonly-runtime-source02/final-source-vector.json`,
SHA256`43720b5e919074397db2b89cdbdff19daaa7cbe24d1551a480df0f1fbf6a9243`.
Fifteen canonical controls,180-second-bounded preparation and60-second-bounded
probes all passed with original fixed5 disposal. Fresh root is
`V/mac-python3140-readonly-runtime-root01`; probe output is
`V/mac-python3140-readonly-probe-root01`. Independent review freshly verified
all1878 runtime bodies/8aliases/168directories, exact official-archive member
pins, actual denied write/replace and isolated/shebang/spawn origins, including
exactly one private loaded libpython3.14.dylib. Review:
`E/darwin-minimum-python3140-readonly-runtime-root01-independent-review.json`,
SHA256`861a13b9edfeaa237b2c4e1320bb74129183e82ccd179b5563318e0a90ee6719`.
Normal importer write protection is established; hostile-owner immutability,
whole OS closure and minimum-runtime SDK qualification are not. The old mutable
runtime was neither executed nor restored. Do not repeat these passed probes.

Storage assessment `E/cold-sdk-generated-storage-assessment-root138.json`
(SHA256`a7b6fcd79492bcb24953d06a9a06add747dd8f7521319670ffceb2fb320f1666`)
excluded1812 previously planned roots and found only379,248,640 preliminary
reclaimable bytes, still requiring newer-reference checks. No new copy/archive/
deletion occurred. Main disk remains below the old64GiB profile; external native
and SDK floors pass, while the separate single-volume2,151,019,446,272-byte
full-endurance capacity gate remains unresolved. Keep all13 categories open.
<!-- END HISTORICAL C7 DIAGNOSTIC -->

<!-- BEGIN HISTORICAL C6 DARWIN NATIVE -->
**Fresh Darwin ARM64 native build completed successfully**, Source03.
Host session26577 is TERMINAL (`195d39`, exit0), with all11 maintained commands,
worker probes and full actor input/copy post-custody checks successful. Its owner
completed in1881.901733542 seconds with closed streams, zero retained processes
and no cleanup errors. Independent raw verification also passed; do not rerun
this successful build. External root is
`/Volumes/BlackThread_3/CIGAR-test-storage/2026-10-16/darwin-native-c6-root03`;
its sibling `-owner` directory holds launch, streams, process-group receipts and
terminal results. TMP is `V/darwin-native-c6-tmp-root03`.

The source is clean commit `126069bb13052c51158bfeb2db281c72d1be7140`, matching
the C6 SDK packages, with unchanged416-file binding and epoch1792143175.
Source03 passed35 canonical controls and independent fresh body checks of all
31,045 declared inputs (1,633,643,853 bytes) plus55 protected benchmark bodies.
Vector: `E/darwin-native-c6-source03/final-source-vector.json`, SHA256
`a7e20ee744a8ecaf74f951e53e9b3d1692a77a34840e045aa21c9e904bf49ae4`.
Admission: `E/darwin-native-c6-source-review-root03.json`, SHA256
`0645d2b818de5a4ea5a078f5f6923a6247ef9bacd9d0599be0efb9584d43d7ae`.
All native commands, unfiltered tests and3600/600/1800/fixed5 bounds remain.
Original vendor input is authenticated before/after and used without a redundant
copy; only69 Rust toolchain files are copied and read back. Build,
cache and temporary output remain external. Read-only describes controller policy
and post-mutation refusal, not an OS-enforced read-only mount.

Source01 stopped on a controller authentication bug before root acquisition;
Source02 then reached its original600-second setup deadline during vendor-copy
verification, before any maintained build/test command. Its owner terminated at
600.2943885 seconds with no cleanup errors or retained processes. Preserve both
failed packets and all partial output. Failure review:
`E/darwin-native-c6-build-root02-failure-review.json`, SHA256
`640b074232c5aa85dc6fbc9472fa37f52c76cbeb25bdfe580d68fae836a7fb9a`.
Source02 original-input post-custody remains unknown; its successful parent
pre/post check covers frozen controller/source inputs only.

Host result: sibling `-owner/result.json`,1743 bytes / SHA256
`5b881cd6d19a0dc87fed6678a9fb89a3c2b53e22bbb8ae5dce20314000342749`.
Independent Root04 raw audit passed: 180 top-level Rust test passes, three
source-defined standalone helper ignores and 41 successful nested ownership
probes (18 + 23), counted separately. Both parent protocols and the crash-helper
reasons are joined to the exact C6 source archive. All 11 maintained commands,
worker version/compile probes, native artifact hashes and input/copy custody
receipts passed verification. Review:
`E/darwin-native-c6-build-root03-independent-review-completion04.json`, SHA256
`0c10191c5fbf4682633511d466c37ec3203b3a0de385974261649103fb3d99a0`.
Thirteen actual-raw parser/source-binding regression controls passed under the
finite canonical owner, including rejection of missing probes, extra ignores,
wrong source hashes and failed outcomes. Controls:
`E/darwin-native-c6-auditor-controls-root04/result.json`, SHA256
`c2e6b19c70c0ec51a0252487c7f31c4f89917b90619fb9cfad40d431e95b9fbb`.

The first auditor remains failed and preserved: it incorrectly required zero
filtered/ignored cases in every Rust footer, including intentional child probes.
Preserved refusal: `E/darwin-native-c6-build-root03-audit-first-refusal-root137.json`.
No SDK result, second independent build or complete OS/SDK closure is established
by this native run. All 13 release categories remain open.
<!-- END HISTORICAL C6 DARWIN NATIVE -->

<!-- BEGIN CURRENT MAC DISTRIBUTION -->
**Fresh macOS C6 SDK distribution built and independently verified.**
Staging session55971 and build97809 are TERMINAL (exit0). The nine staging
commands passed within the original600-second preparation window. Four build
owners and all five maintained build steps passed under the separate1200-second
aggregate/900-second build window, with fixed five-second failure cleanup.
All mutable source/build/cache/HOME/temp data was external under V; the new
profile retained its200GiB external reserve. Earlier main-disk floor refusals
and the separate full-capacity release gate remain unchanged.

Frozen source: `E/darwin-native-c6-distribution-source01/final-source-vector.json`,
SHA256`30af3dbf53c814e8c9334e9b949425bfce86fa4b1a1289c909dbd055e4db7116`.
Ten canonical changed-boundary controls passed. Independent source admission
verified6583 unique input pins, all55 protected benchmark bodies and the exact
416-file C6 binding plus separate Rust toolchain config. Fresh checkout:
`V/mac-distribution-clean-root01`; product commit remains
`126069bb13052c51158bfeb2db281c72d1be7140`.

Staging audit: `E/mac-distribution-source-preparation-root01-independent-review.json`,
SHA256`23efd135a9cb419c62febf17acc330ee3f49a9e7846e657b4a34e644c7c3a6cc`.
Build audit: `E/mac-distribution-build-root01-independent-review.json`, SHA256
`48f9bbce7738966721a8e9ccf55bf0f1fffe30c3f082e654f5b03f6df8599360`.
It replayed the maintained whole-candidate verifier, rehashed5838 Node/tool
bodies and checked all five archives, full C6 binding and packaged native worker.
Original actor pre/post authentication remains an attestation; no independent
historical live-filesystem census or current Git-status observation is claimed.

Artifacts are retained at `V/mac-distribution-build-root01/artifacts`:

- Python wheel `hol_cigar-0.15.0-py3-none-macosx_11_0_arm64.whl`,4457108 bytes,
  SHA256`9a2a4468e377adb25546f44ff4690596f14e98a9095c9177556b9bc848796799`.
- npm `hol-org-cigar-0.15.0.tgz`,4933602 bytes,
  SHA256`05053e813fc48f0dca5844a875f9e817c3e745837bc7bb556ca7716bdc6959dc`.
- Python sdist plus the exact CIGAR and Windows IPC Rust source archives.

The final-release verifier correctly refused this diagnostic candidate. It does
not establish a second independent build, all-platform support, full OS/stdlib
closure or an installed SDK pass. All13 release categories remain open.

<!-- END CURRENT MAC DISTRIBUTION -->

<!-- BEGIN CURRENT MAC INSTALLED -->
**Current and minimum-Node clean-install diagnostics passed; release qualification remains pending.**
The current cell used Python3.14.7 and Node24.19.0 against the fresh C6 Mac
wheel/npm archives above. Host23833 is TERMINAL (`262ab2`, exit0): all62 maintained
commands, six paired reference-app journeys and four installed maintenance cases
passed. All62 canonical command owners report closed streams, zero retained
handles, no cleanup errors and a final scoped group-not-running observation.
Controller: `V/darwin-c6-installed-sdk-current-controller-root01/result.json`,
301881 bytes / SHA256
`a0d3b5c3c63ea7004c35d3f17d92aa7a343bdae0b37f0c22df080a98d3adb571`.
Independent raw-result replay passed, including complete installed archive
verification, immutable-input/runtime custody, actual raw probe/oracle/journal/
maintenance joins and original/backup database pins. Review:
`E/darwin-c6-installed-sdk-current-root01-independent-review.json`,1080031 bytes /
SHA256`0dcb143392c39308d1f0ff899a4f68d298e64ba695704ee7c7c630d2769612c8`.
This diagnostic does not establish release qualification or the complete
50-Python/466-Node SDK suites.

Frozen execution packet:
`E/darwin-c6-installed-sdk-source01/final-source-vector.json`, SHA256
`31b67065e8a76d0231f3a2600db16ddd79bd65c77c916042f2e8b6a1e42ff82e`.
Eleven pure controls passed under the canonical30-second owner; four separate
real process controls had already passed (same-group descendants, held-open
pipes, timeout and8MiB overflow). Root admission freshly authenticated1972 input
pins, all1689 external-runtime bodies/eight aliases,1873 npm bodies, helper Git
blob identities, both plans and all55 protected benchmark bodies. Admission:
`E/darwin-c6-installed-source-root01-independent-review.json`, SHA256
`d9cc1bcd7c090caea6afc6d2bb58095c6866f86850102909e3acf634d046c084`.

Each maintained command has its own canonical process owner; the controller is
not wrapped in an outer single-group collector. Original120s command/1800s
aggregate/8MiB combined-log/fixed5 failure limits remain unchanged. The256MiB
stage/log and4GiB temporary bounds and200GiB external reserve remain enforced.
The original framework-Python plan remains byte-identical and unexecuted; the
standalone plan changes only its Python binding. Every baseline input remains
immutable. Mutable caches remain external: projected prefix caches count
against the256MiB stage/log budget; generated runtime-local caches additionally
have a128MiB cap. Generated caches are not independently qualified code. Top-level `-B` is not a transitive no-bytecode guarantee.

External CPython3.14.7 came from the public, exact-SHA Astral standalone asset.
Independent origin/custody probe:
`V/mac-python3147-runtime-probe-root01/result.json`, SHA256
`38a1f32e84913b479cee128d96b6a0d97781ac3628728dcae526ed8f10b25280`.
It verified all1689 files/eight aliases before/after and private executable,
prefix, import and stdlib origins; it does not establish complete OS/library
closure. The original system-framework cache-write concern was not waived.

Both earlier minimum-Node attempts remain FAILED. Their plans bind Python3.14.7/Node24.10.0;
Source02 stopped before any Node command.
Preserve Source01/root01: four commands completed; npm install stopped on
`FileNotFoundError`, with disposal/kill errors and unknown runtime post-custody.
Its later empty scoped process observation does not grant original cleanup
credit. Independent failure review remains
`E/darwin-c6-installed-sdk-minimum-node-root01-independent-review.json`, SHA256
`01ee3ff7726cacdc2b6547142f214ca05cf1202545c41d8647e78182a54fbde6`.
Exact original missing path/cause remains unknown.

**Source02 captured a concrete monitor refusal, before any SDK probe.**
Frozen vector `E/darwin-c6-installed-sdk-source02/final-source-vector.json`,
12129 bytes / SHA256
`25e11a2e9d9dfd0b976ffae23c3a5335f984df87761d420946f0785d853cb422`.
It preserves the entire original monitor body, helpers, input catalogs and all
limits; only bounded exception capture and a transparent owner proxy were added.
Seventeen canonical controls passed, including whole-module restoration,
identical exception/owner-row preservation and refusal to publish after expiry
or with a mismatched ledger. Root admission verified1993 pins plus all1689
runtime files/eight aliases and55 protected benchmark bodies:
`E/darwin-c6-installed-source-root02-independent-review.json`, SHA256
`8b97824ab3a600b347e56efcf918920ac0312321cb4a3b7175fbb3219fad585d`.

Host10855 is TERMINAL (`8d088c`, exit1). The first command, virtual-environment
creation, stopped when a disappearing output path reached `MutableAbsenceRole`:
`monitor` → `monitor_impl` → `MutableAbsence.absent` → `require`. This establishes
a disappearance outside the two enrolled tmp/npm-cache roles, not its exact
filename: the top-level ValueError witness did not retain the preceding
FileNotFoundError context. The1306-byte witness is under
`V/darwin-c6-installed-sdk-minimum-node-controller-root02/commands/0/monitor-first-refusal.json`,
SHA256`2f24e0b9748521be54d0b36659645ebbea474b876f7b3cf55748824fa5d93198`.
The failed command's cleanup passed within its original fixed5 allowance:
streams closed, retained0, cleanup errors[] and final scoped group not running.
Runtime post-custody remains unknown. Failed controller7528 bytes / SHA256
`693cf5d7563155f8f40198f57a2e76f5f2c502af01bfc109444568b6677102ec`.
Independent failure/witness replay passed with `study_passed:false`:
`E/darwin-c6-installed-sdk-minimum-node-root02-independent-review.json`,27870 bytes /
SHA256`9fcfaa992b32f1edf7879981e255d8069747bd41ae60e0086a0666213dc0c655`.

Two source-backed findings guide the fix. A deterministic fixture reproduced
the original mutable-absence implementation raising FileNotFoundError when an
enrolled temporary directory disappears between stat/open while its private root
stays unchanged. Separately, all277 retained root02 cache paths map to1463 pinned
runtime/bundled-pip source roles. The pinned venv helper preserves the projected
`PYTHONPYCACHEPREFIX`; bundled pip explicitly calls forced compileall, creating
legitimate temporary bytecode files under the installed-output root's `home/pycache` directory. Source/path mapping
does not prove bytecode semantics or the exact historical missing filename.
Evidence: `E/darwin-c6-installed-mutable-absence-open-race-root01/result.json`,
SHA256`524e9011fbef254e7dd8078b4acc72d0ef4119bbdd6ec4a5b5fe5131d96a48ac`,
and `E/darwin-c6-installed-prefix-cache-mechanism-root01.json`, SHA256
`cb01a374f68e3a4ca4d0d0744a8c14c4071b38b7bfff8bc52e2a21294a468489`.

**Minimum-Node fixed-profile diagnostic passed**, Source03/root03.
Python3.14.7/Node24.10.0 completed all62 maintained commands, six paired
reference-app journeys and four maintenance cases. Host96695 is TERMINAL
(`d80e05`, exit0). All62 owners report success, closed streams, retained0,
cleanup errors[] and final scoped groups not running. Controller310242 bytes:
`V/darwin-c6-installed-sdk-minimum-node-controller-root03/result.json`, SHA256
`82eb4b441189e2905cd094da483b1a20829fd9f302308a4840f575bf8a7a7a65`.
Independent raw-result replay passed, including all62 canonical records,
complete archive/file checks, raw application/maintenance joins, immutable input
and runtime custody, and exact1570 source-role reconstruction. Review:
`E/darwin-c6-installed-sdk-minimum-node-root03-independent-review.json`,1097834 bytes /
SHA256`67bf30b551ae476e1935f9c2ec0ba8af270fe214f70bd5af8304c16b52000423`.
This is a clean-install diagnostic, not a full SDK-suite, minimum-Python or
all-platform release qualification.

Frozen vector `E/darwin-c6-installed-sdk-source03/final-source-vector.json`,16662 bytes /
SHA256`1a994349841c6c6cf86daf034495726db36b28faf795012209233f2f6e7ab398`.
Twenty-nine canonical controls passed. They retain the original11 controls and
add real directory deletion/content-churn/replacement tests, mapped-source
hash/type/alias/mode/phase/cutoff negatives, bounded exception contexts and whole
runner/module restoration checks. Source admission independently joined2005 pins,
all1689 immutable runtime bodies/eight aliases, all1570 cache source roles
(1059 runtime +404 bundled pip +49 SDK +58 protobuf) to exact wheel members,
and all55 protected benchmark bodies:
`E/darwin-c6-installed-source-root03-independent-review.json`, SHA256
`3ec3765364e2330ba9931cdacbfe26154313a5d73afe4bfffd12d128e3f0022c`.

The fix accepts a disappeared existing tmp/npm-cache path only after two matching
fresh observations from the original private root, with bounded16 observations
under the same deadline. Mutable directories retain dev/inode/UID/GID/mode/type
identity; normal content timestamp/nlink changes are allowed. Replacement,
symlink, wrong role/mode or unstable absence still refuses. Separately, only
source-mapped atomic `.pyc.<uint64>` names may disappear in phase0 projected
prefix caches or phase1 SDK/protobuf local caches. Source files are authenticated
before/after each such acceptance. Input copies, external runtime baseline,
collector/profile/adapter, SDK assertions and all original resource/deadline
bounds remain unchanged. No blanket mutable-output exemption was added.

The actual run reports one existing-role mutable-absence acceptance and zero
mapped-bytecode acceptances. Its empty diagnostic state and successful final
custody do not prove every possible filesystem race. The29 regressions exercise
mapped-cache behavior; no live mapped-cache coverage or independent bytecode
semantics is claimed. Earlier Source01/root01 and Source02/root02 failures remain
failed, with their original cleanup/post-custody limits intact.

Next: execute maintained `qualify_context_distribution.py prepare` for the
same-C6 current3.14.7/24.19 full Python wheel/sdist and47-file Node suites, after
reviewing its prospective external-only profile and complete offline closure.
Use fresh candidate/worker/stalled-fixture copies: prepare changes their modes.
Preserve each maintained900-second command limit; preregister the separate
aggregate/resources before dispatch. The mixed3.14.7/24.10 diagnostic does not
establish maintained minimum-runtime qualification. Minimum macOS Python3.14.0
and remaining platform/endurance/benefit/exact-artifact gates stay required. All13 categories remain
required. Do not repeat these successful diagnostic cells without a material
change requiring new evidence. No Root SDK process or endurance study is live.
<!-- END CURRENT MAC INSTALLED -->

<!-- BEGIN CURRENT MAC FULL SDK -->
**Full macOS SDK qualification remains pending. Six diagnostic attempts failed.**
The next workload is maintained `qualify_context_distribution.py prepare`,
including complete installed wheel/sdist Python suites and all 47 emitted Node
test files. Five 30-second preflight commands and fourteen 900-second commands
each have a canonical owner; a prospective 13,200-second aggregate includes
600 seconds for setup. Private external stage/log/cache and temporary outputs
are separately bounded at 8 GiB each, 100,000 entries, 8 MiB per log stream and a
200 GiB external free floor. This is a separate declared workload, not a change
to earlier subset or failed Linux profiles. Current Python 3.14.7/Node 24.19.0,
19 Python wheels, a separate uv tool wheel and six Node dependency archives
are pinned. A later OS-enforced offline phase remains required.

Frozen Source01 vector SHA256
`02475b691aada9a9bb135c4a0d8f0f4860b1ee363739e6fb9c361ab743ab46ca`
passed 11 canonical controls and independent source admission, but actual
host 40268 terminated (`a32488`, exit1) before acquiring any SDK command owner.
Its candidate copy omitted ten top-level distribution build logs required by
the unchanged verifier. Failure review independently matched all 278 copied
files to their originals and joined the ten omitted logs to candidate checks:
`E/darwin-c6-full-sdk-root01-failure-independent-review.json`, SHA256
`4d8f63e4c58c7851e333937614be901f79a6e34140d3366ad78bbffbc72c8147`.
An earlier canonical-control attempt passed its 11 tests but failed scoped
process inspection under the sandbox; its original failure is retained. A
separate scoped check found that group absent; the authorized fresh control
run then passed. No original failure was relabeled.

Source02 adds those exact ten logs and bounded outer-failure diagnostics.
Its 16 canonical controls and independent admission passed. Frozen vector SHA256
`1e3ccee853924b878403f6d78c179c076a624af475bfdf9b9bdc8b9a3ea42ce4`.
Actual host 7934 terminated (`b6fdd6`, exit1): all five preflights passed, then
the resource monitor refused a type/mode during `wheel-venv`. All six canonical
owners closed streams, retained 0, reported no cleanup errors and ended with
their scoped groups not running within their original boundaries. Original
runtime post-custody is unknown. The bounded raw witness records
`FullSDKTypeMode` but no refused pathname. Later metadata separately observes
a zero-byte mode-0666 uv `.lock` under private mode-0700 temporary ancestors; it does not
prove the historical refused leaf. Independent raw failure review:
`E/darwin-c6-full-sdk-root02-failure-independent-review.json`, SHA256
`795cc1519a021349d7dad00678a4136da896a3aa59f0dbf7b9546c36ade8982d`.

Source03 was frozen with 24 local controls but remains UNEXECUTED. Source
review identified additional venv and nested-cache locks before launch; Source04
superseded that proposed attempt. Its 28 canonical controls and source admission
passed. Actual host31485 terminated (`61da41`, exit1): five preflights and
wheel-venv passed, then wheel-install refused a version-named zero-byte mode-0666
UV cache lock. The new bounded observation identifies that exact leaf. All seven
owners disposed within their original boundaries. Failure review:
`E/darwin-c6-full-sdk-root04-failure-independent-review.json`, SHA256
`410ac126fd7f0d1b9752bf037e90d964b712f9e89dd568b54ac895444571481c`.

Source05 generalized only bounded lock target names and paired publication
checks. Its 32 canonical controls and independent admission passed. Vector SHA256
`4c76cee10d7d5c83adba04b027629c167167feec3634f7622fd29e1702bd8d58`.
Actual host74523 terminated (`3822cc`, exit1). The first eight owners passed:
five preflights plus wheel-venv, wheel-install and wheel-dependencies. The full
wheel pytest suite began but was stopped on `RuntimeBaselineMetadataDrift`.
Partial progress dots are not a completed suite or a JUnit pass. The failed
owner closed streams and retained zero owners, but recorded disposal/kill errors
and a running last group observation. Later scoped `ps` found that group absent;
this does not prove original fixed-five-second disposal. Runtime post-custody
remains unknown. Failure review:
`E/darwin-c6-full-sdk-root05-failure-independent-review.json`, SHA256
`086dc0cd4acfe799d5daaf14dcc4cbd0e16a6cceaaeb8c59b77c5b8a8563f6d1`.

**Do not reuse RuntimeRoot01 for further execution or rebaseline it.** Later
inspection found three baseline encoding `.pyc` files with changed bodies,
inodes, times and modes; all other 1,686 baseline bodies matched. Original bytes
were joined to the retained official archive, and changed bodies were copied
without execution into `E/darwin-c6-full-sdk-root05-runtime-drift-evidence`.
The earlier installed passes remain historical observations before this drift.
Source inspection identifies an intended sanitized child environment in
`store_cli._execute` and a Python-shebang test fixture that can lose bytecode
environment settings. It does not independently identify the historical writer.
No product assertion, credential-isolation contract or baseline-integrity guard
has been waived.

RuntimeRoot02 was freshly extracted from the same retained official archive.
Its baseline files/directories deny ordinary write and replacement attempts;
sanitized-shebang launch, isolated imports and multiprocessing probes passed.
All 1,689 baseline files and eight aliases matched before/after. Canonical
preparation/probe ownership and an independent raw/runtime review passed:
`E/darwin-c6-readonly-runtime-root02-independent-review.json`, SHA256
`0caa7b3813d9ecad90543b0fa6475978b0e947cc768f1654d0d5472d5bc95bd2`.
This protects normal process writes, not a hostile owning user or the full OS.

Source06 binds that audited runtime; its four execution modules are byte-identical
to Source05. All 33 canonical controls and fresh admission of 2,820 inputs passed.
Frozen vector SHA256
`fa0ed2a4ba9ec9b2b654c3714605929be6a833f041263b66bfc1c65166371e6b`.
Actual host95439 terminated (`028b36`, exit1): five preflights and wheel-venv
passed, then wheel-install stopped on `MutableAbsenceRole`. The raw witness
identifies a vanished UV `.tmpB62vDf` beneath installed
`wheel-venv/lib/python3.14/site-packages/prov/tests/json`, outside the existing
temporary-tree absence roles. No SDK suite completed. Original cleanup recorded
disposal/kill errors and a running last group; a later scoped check found group3257
absent, which does not prove original fixed-five-second cleanup.
Independent failure review:
`E/darwin-c6-full-sdk-root06-failure-independent-review.json`, SHA256
`f3f177421753d712f90f99ce5f6ef06f2289e41aff2a59740a9ccf3e70af4f92`.
That later review freshly matched all runtime baseline bodies, metadata,
directories and aliases to the original before-snapshot. Original post-custody
remains unknown; the later check is a separate observation.

Source07 added source-backed UV atomic-install `.tmpXXXXXX` absence handling
only under anchored private wheel/sdist site-packages parents in the exact UV
phases. Ordinary missing files, missing ancestors, aliases, changed inputs and
runtime baseline drift stay refused. All 41 canonical controls passed and fresh
admission verified 2,830 inputs. Vector SHA256
`297bcd3eb7e8cc11e036c1397268b0c8e8d01f89f2a720c3dfd6ba470484b846`.
Actual host2648 terminated (`adff44`, exit1). All nine command owners passed,
including full wheel pytest; all original process-group disposal checks passed.
Pytest reported **838 passed, 209 subtests passed, two skipped**. JUnit contains
840 testcase elements and a testsuite count of 1,049 including subtests.
The maintained zero-skip gate correctly refused the two real store CLI
backup/restore cases. They require explicit `CIGAR_TEST_WORKER`, while the wheel
prepare step removes that setting. This is a release qualification defect;
neither test nor skip rule is waived. Source-package and Node suites were not
reached. Independent failure review:
`E/darwin-c6-full-sdk-root07-failure-independent-review.json`, SHA256
`70270dbca84c10d320c35fdf1108e89664c6302129e5c7aa2308cc85102a2a38`.
A separate later full runtime check again matched baseline bodies, metadata,
directories and aliases; original post-custody remains unknown.
Two review-script refusals (outer-witness clock direction and pytest-subtest
count interpretation) are retained with preimages. They did not rerun SDK tests.

The maintained qualifier fix is committed as
`6233da0e0b5017cb184f0235a24b7e798c88800d`: wheel tests explicitly select the
installed bundled worker, match its full manifest to the verified candidate,
and verify its binary hash. Sdist tests retain the explicit source-bound external
worker. All 46 release-module tests passed, including six new regression tests
covering actual prepare control flow, platform paths, missing/tampered payloads,
manifest/alias refusal, no fallback and the unchanged zero-skip gate.
Test receipt:
`E/installed-wheel-worker-selection-repair-source01/whole-test-root02-result.json`,
SHA256 `c808df99a615e22af126da8e0cdff1b44c90e4a3d3ee93be3c64b76fae266808`.
The initial synthetic basename error and an unchanged-test failure caused by
macOS default `/var` temporary ancestry remain retained. The successful rerun
used a physical private temporary directory; old test bodies were preserved.
Independent direct selection against real retained C6 installed/candidate
payloads also passed, without executing a worker or rerunning SDK tests:
`E/installed-wheel-worker-selection-root01-independent-review.json`, SHA256
`c933599511bc30a27c32c62d5b62c409ff39aadc3efa8deb99b96cc1f3a19901`.

C6 follow-up required fresh source-bound artifacts including the committed
qualifier fix. The active C7 build and next complete suites are recorded above.
C6 evidence remains historical; do not relabel it for the changed commit.
The separate offline phase still needs owned stdin/original-exit-code support
for all 188 launches, real socket-denial probes and unchanged 516 comparisons.
Full Python wheel/sdist and all 47 Node suites, the OS-enforced offline phase,
all numerical/platform/endurance requirements and all 13 release gates remain
required. Current active handles are recorded in the C7 section above.
<!-- END CURRENT MAC FULL SDK -->


Exact macOS-compatible Hypothesis 6.168.0, protobuf 7.36.2 and uv 0.12.18 wheels
were acquired from official PyPI metadata/files and independently rehashed with
ZIP metadata/tag checks. Root review:
`E/darwin-native-c6-mac-wheel-root-review137.json`, SHA256
`7c6e8d4af013d92ba7320ff5a7ead5300e7270287bd60638d0b1294d170ba976`.
The wheels are retained externally under `V/mac-python-current-wheels-root137-completion01`.
The wheel acquisition alone established no installed SDK evidence. The current
standalone-runtime diagnostic is above; minimum macOS Python authority and
complete installed suites remain pending. The first
acquisition's directory-link-count refusal and its separate completion remain
preserved; no product guard was relaxed.

**Current Node functional diagnostic: 47 files / 466 tests passed**, with zero
failures, cancellations, skips or todos. Source07 explicitly selects TAP; all
original tests/assertions and the 600-second Node phase remain unchanged.
Host session 52116 is TERMINAL (`6274b4`, exit 0); readback 30917 is TERMINAL
(`ded3fe`, exit 0). No Root SDK/VM qualification handle or endurance study is live.
Twenty-one source contracts and 11 evidence contracts passed before acceptance.

Independent replay verified all 20 raw files and the actual Host terminal pin.
Fresh custody matched 377 staged inputs, 210 SDK members, 2249 dependency members,
and 2651 runtime files / 52 cache roles before install, after install and after the
suite. Entry reauthentication proves complete staged-body hashes after execution;
it is not a separate postmetadata roster or a whole-descendant census.
Review: `E/linux-node-whole47-root07-independent-review.json`, 6535 bytes / SHA256
`a1b7ddeaef709bf0b0978d824e0fc2aa917128ed6f19b27fffd475fc425e580a`.
Exact facts: `E/root131-runtime-facts.json`.

The earlier source06 run also reported 466 passes in Node's human-readable reporter,
but its controller stopped at the required TAP assertion before final custody.
That study remains FAILED. Separate 17-contract failure audit/replay retained
all 19 raw files and exact 466 checkmark/summary agreement, while keeping post
custody unknown and qualified count 0. Review:
`E/linux-node-whole47-root06-failure-independent-review-completion03.json`.
Both original auditor refusals and all source/contract/dispatch failures remain
preserved. No test assertion, product deadline or release gate was waived.

**Minimum Node 24.10.0 functional diagnostic: 47 files / 466 tests passed**,
with zero failures, cancellations, skips or todos. The original assertions and
600-second Node phase were retained. Host 14233 is TERMINAL (`4f0009`, exit 0).
Pre/final readers 77289/62843 and corrected commands reader 78794 are TERMINAL
(`7473f6`/`9169e2`/`9b2e1d`, exit 0). Independent audit 73250 is TERMINAL
(`fd7d72`, exit 0).

Independent replay joined all 20 raw files from three disjoint read segments,
the exact Host result and commands, TAP counts and parent/child Node origins.
Fresh observations verified 379 staged inputs, 210 SDK and 2249 dependency members,
2651 current runtime files / 52 cache roles and the complete minimum Node roster
of 4902 files / 3 aliases / 1152 directories at all three runtime observation phases.
Lossless encoded snapshots retain timestamps; only identity comparison omits
observation times. Successful entry flow reauthenticates staged-source body
hashes; this is not an independent live-filesystem or whole-descendant census.
Review: `E/linux-minimum-node-whole47-root01-independent-review.json`, 8822 bytes /
SHA256 `60e6284b9b7223d31c3b7ff23e69f875a3a85ab6ecf1120d7240544e973cbd63`.

The first commands reader failed because a module-level stat variable shadowed
the selection function. Its outputs and Source01 remain intact. Source02 changes
only the two variable references and restricts output to fresh commands retention;
15 canonical contracts include execution that reproduces and fixes the generator
failure. The first actual auditor refused its documented CLI due to an arity
check defect; Source03 corrects that one check. All 24 canonical auditor contracts,
including real CLI regressions, passed before the successful raw audit. Original
refusals, failed controls and sources remain retained; the SDK was not rerun.

Current/minimum Node and Linux packaging passes are installed functional
diagnostics. Exact final native/full-source qualification remains pending.
All 10 packages / 13 release categories remain required; estimated readiness stays
45%, with 0/10 packages fully release-qualified.

The latest original installed SDK diagnostic remains **46 passed / 4 failed**
out of 50 cases in 63.37 seconds. All 35 encoding cases and the new cold-import
regression passed. The four telemetry startup failures remain failed; no SDK
assertion or deadline has been relaxed. Independent replay:
`E/linux-telemetry50-root02-independent-review.json`, SHA256
`af8d2447c675ec3114ffbffdc8e061092bd5f68c76c94c86fb5f110b68e4614f`.

A separate five-case startup probe now supplies measured observations. It used
the exact installed `_run_worker` target for three cases, with no instrumentation
of that function and no exported batches. Parent receipts measured:

| Direct target and factory | First ready/failure receipt after before-start |
| --- | ---: |
| Minimal synthetic Meter | 2.474 seconds, ready |
| Real OpenTelemetry Meter | 5.242 seconds, ready |
| Startup-failing factory | 2.734 seconds, failed/startup |

These observed delays can exceed the original 1/2/5-second startup budgets in
this VM and are consistent with the earlier timeouts. They do not establish the
underlying OS/interpreter/emulation mechanism, historical exact timings or a
performance bound. One case per role is not a statistical comparison. Two
additional staged wrappers changed import ordering to localize the work: real
wrapper target entry was about 2.343 seconds after before-start; SDK import took
another 0.394 seconds and the real Meter module import another 2.931 seconds.
Those wrapper timings are diagnostic, not production-path latency proof.

The probe completed all five cases with unchanged 30-second case limits and a
180-second Guest phase. Host dispatch retained the 30-second transport gap
(210 seconds), inside the original Host 2190 / Guest 2160 global bounds and
fixed five-second failure disposal. Its startup observations do not qualify the
original SDK deadlines. Both transports enforced the inherited output and disk
envelopes; no old installation, prior output, test or product source was changed.

Test handle 65578 is TERMINAL (acf68a exit 0); readback 23799 is TERMINAL
(c0ae71 exit 0). All 28 retained raw files were independently decoded and joined
to their bytes, metadata and parent anchors; the Host terminal pin matched the
Guest result. Fresh pre/post custody matched 233 staged inputs, 69 SDK members,
2730 dependency members and 2651 runtime files / 52 cache roles. All observed
owners closed. No whole-descendant census or later Guest-absence claim is made.
Review: `E/linux-telemetry-startup-probe-root01-independent-review.json`,
14677 bytes / SHA256
`51bb178444b85eadff12721da40f3dc4bad5cf7dd56e60f5d57e5616bb0bf796`.
Facts and exact integer timestamps: `E/root130-runtime-facts.json`.
Read-only inventory `E/python-runtime-bytecode-inventory-root01.json` found 655
declared standard-library source files and 20 bytecode caches. Five selected
startup imports, including typing and multiprocessing, lack declared caches.
Whether this contributes to the measured delay is unproved. A separately named,
fully authenticated checked-hash cache variant is a candidate experiment; no
runtime, test, deadline or historical cache catalog has been changed for it.
Static source review `E/python-cache-prefix-static-source-review-root01.json`
matched four public stdlib bodies to the declared Guest runtime. The source shows
spawn forwards `-B`, `-I` and `-X` options, and uses the cache prefix for bytecode
paths. This supports a separately named prefix experiment without cloning or
mutating the original runtime. Actual Guest flags/cache origins, prospective
checked-hash source/code equivalence and startup benefit still require evidence.
No cache variant has been created or measured by that static review.

The separate checked-hash prefix preparation is now frozen as
`E/linux-python-checked-prefix-source01`. All 22 canonical source contracts and
seven canonical Host-launcher contracts passed. Independent source/command review
`E/linux-python-checked-prefix-source-review-root01.json` passed (24942 bytes /
SHA256 `4ca96b16a073864b20fc3b5ee5d29cbef4c7197fca0002bd3a97fa2a22781689`).
The admitted preparation has a separate 300-second Guest / 330-second Host build
budget and fixed five-second failure disposal; original SDK deadlines remain
unchanged. It compiles only the 655 authenticated stdlib sources into a new
private prefix, verifies checked-hash headers and source/code equivalence, and
checks the complete original runtime and cache roles before/after. No generated
cache is executed by preparation.

Actual launcher attempt `a5c372` stopped at `BuildHostFreeFloor` before creating
its output root or dispatching a Guest process. The main disk had approximately
50.3 GB free, below its unchanged 68.7 GB / 64 GiB floor. The external drives had
ample space. No Guest cache build or SDK test ran; all four startup failures stay
open. Refusal: `E/linux-python-checked-prefix-host-preflight-storage-refusal-root01.json`.
The original 153-root metadata plan remains preserved. Its refined frozen
`E/generated-test-storage-transfer-source02` selects 1812 disjoint safe subtrees,
with sensitive/unsafe paths and pinned inputs excluded. Twenty canonical transfer
contracts passed. Root independently admitted its source, original-plan mapping,
reference exclusions, exact BlackThread_3 mount and private destination identities.
The separate phase controller `E/generated-test-storage-phase-controller-source02`
passed 13 canonical contracts and independent review. It retains one original
1800-second copy/verify or 300-second delete owner, fixed five-second failure
cleanup, permanent absent bytecode prefix, and separate explicit receipt-based
delete admission. Its two exact public Python files and three parent directories
require pinned metadata/GID/body checks; ordinary permission guards remain.
Controller Source01 and both Root pre-admission wrapper failures are preserved.

Three copy, separate verification and approved deletion batches completed:
50 generated-cache subtrees, 11,004,065,256 logical source bytes, retained as
11,066,798,080 archive bytes under
`/Volumes/BlackThread_3/CIGAR-test-storage/2026-10-16`. All 50 local source roots
were confirmed absent after deletion; archives/manifests/receipts remain retained.
Body hashes were checked during copy readback, separate verification and mandatory
delete preflight. Root post-deletion replay joins receipts, manifest hashes,
archive metadata and source absence; it does not claim another archive body replay.
Completion reviews: `E/storage-transfer-batch1-completion-review-root02.json`
(SHA256 `f8b9b72015edc3702b404571a1769e7d27a1a9335943f715320ea349686a1e47`),
`E/storage-transfer-batch2-completion-review-root02.json`
(SHA256 `80c80f41bac009170e5b1576ed84204f31907d8cfe41945822ab29fa14594cf8`),
and `E/storage-transfer-batch3-completion-review-root02.json` (54182 bytes / SHA256
`5add5d7bbdfdab8df97b4fe4d2ecc39f12a47928a74dc9d3dc82e1f4bd5eb4c7`).
All three batches' transfer/verification/deletion and receipt-review handles are
TERMINAL. Batch3 copy62834/verify42928/review95445/delete10572 terminated with
exit0; do not repeat these phases or reuse their roots.

At batch3 completion, the main disk had 62,909,726,720 bytes available, below the
unchanged 68,719,476,736-byte/64 GiB Python-prefix experiment floor. Available
space fluctuates; require a new observation before that experiment. Remaining
eligible generated caches alone cannot close the deficit. A metadata-only W cache
review found 840,323,072 unique allocated bytes in five safe whole-cache roots;
the pinned Python venv/TypeScript dependencies were excluded. No W cache has been
transferred or removed. A separate review found no generated caches in the old
native-Darwin qualification worktree. Preserve all pinned active inputs, raw
failures, sources, 0.14 worktrees, signed artifacts and other projects.

The fresh native Darwin build described above uses external build/cache/TMP
storage and its own preregistered external-volume reserves. It does not waive the
frozen Python experiment's main-disk floor or the separate full-capacity release
gate. The Guest cache build still needs sufficient main-disk capacity, a fresh
public VM observation326, and its original admitted dispatch. No Guest cache build
or original SDK rerun occurred; all four startup failures and all13 qualification
categories remain open. The four-report reader remains a mutable draft awaiting
that actual build terminal receipt. Readiness remains45%, with0/10 qualified.

The earlier startup-probe handles are terminal. The Node06 and Node07 handles are terminal;
no endurance study is running.

Seventeen probe, five transport and four audit controls passed. The first
11-control attempt retained one false-positive check: it inspected an unchanged
reporter's flush call. A separate completion scopes that check to added probe
functions, proves inherited definitions unchanged and tests actual malformed
decoder input. All original failed controls/packets remain preserved. Four
public stdlib bodies also matched the declared Guest manifest; Host mode0664
files were read only as exact public source data, never as a Guest mode waiver.

The tested wheel remains4926333bytes/SHA256
`c9930271e6a9219df3b22bc63ea8b05cdbd1e9634012a72aa891d1416803f98c`,
from clean product commit`126069bb13052c51158bfeb2db281c72d1be7140`.
Five maintained build steps and five-archive verification passed earlier;
exact final native-source qualification is still pending.

**Linux-native TypeScript/packaging diagnostic passed**, with independent replay
of all 56 retained raw files. All nine Guest command owners and four Host owners
passed. This includes strict Linux TS7 compilation, maintained plain-npm public
installation, all 10 install-guard tests and all three native reference
applications. Strict SPEC parsing found zero failures, cancellations, skips or
todos. Complete pre/post custody passed; this remains a diagnostic, with final
native/full-source release qualification explicitly false.

Host session30497 is TERMINAL (`67aa7a`, exit 0); reader47287 is TERMINAL
(`4e053a`, exit 0); independent audit22043 is TERMINAL (`739b04`, exit 0).
Host result: `V/linux-native-ts-packaging-controller-root03/result.json`,
2302640 bytes / SHA256
`5c7be423719ad1595768629dd672cd455f9e482b8067bef4491e67cf7dfe13ac`.
Readback: `V/linux-native-ts-packaging-evidence-root03/result.json`,
1286852 bytes / SHA256
`9e8575cd2a991d4ac7738ffad3d05ee289baf29958ac0e159e65048fdea0a698`.
Independent review: `E/linux-native-ts-packaging-root03-independent-review.json`,
8359 bytes / SHA256
`aef5b13ca1a4abadf1b71c342800bcb5a7cf782e6e5b78d05305cdeb3df4f04b`.

Source04 controls passed56 cases under the canonical owner, including16 cleanup
contracts. Seven actual-function Host controls,12 canonical reader controls and27
canonical audit controls also passed. Independent source review authenticated all
4006 staged bodies /68180139 body bytes, the command plan and unchanged SDK
scripts/assertions. A separate whole-module AST restoration proves that only the
two reviewed monitor/alias functions, five added helper functions/state and two
bounded summary fields differ from the previous controller. Existing clocks,
resource caps, runtime catalogs and npm-body proof remain unchanged.

Frozen source: `E/linux-native-ts-packaging-source04/final-source-vector.json`,
1216160 bytes / SHA256
`cf67bc0b9483cdebc68b41558be0c62aeaae8eba4f379c1d19a359f4d2d8e4b4`.
Operational admission: `E/linux-native-ts-packaging-source-review-root09.json`,
2194677 bytes / SHA256
`6bcb1e40ebc5d06b5530662c3787d3a0eae47dfd981f14cfbc64d3ec6c82ba30`.
Payloads: `V/linux-native-ts-packaging-payload-root03`. Guest:
`/home/cigar015-native-ts-packaging-root03`. Preserve all older namespaces.

Fresh pre/post checks joined4005 immutable staged inputs,2651 current runtime
files / 52 cache roles,4902 minimum Node files/3 aliases/1152 directories and114
compiler members. The run used minimum Node24.10.0, npm11.17.0, pnpm10.34.5 and
genuine Linux TypeScript7.0.2. Authenticated npm package/CLI/version/bin/engines
checks passed; offline installation exercised the cache acquired with npm11.13.0.
The npm package body is6597 bytes / SHA256
`a4f04ad50219f82e0e8f262d3e1acbdbd678040198ea36fca10fe7bbb38da726`.
Identical54-byte CLI wrappers alone do not establish a package version.

The cleanup observer enrolled two exact phase-owned private fixture roots and69
directories. It accepted zero disappearance events in this actual run; positive
cleanup behavior is established by dedicated controls, not an observed race here.
Its retained summary/hash chain was replayed. Live absence and the RAM directory
identity map remain actor-attested, with no claim of independent live-filesystem
replay or later Guest absence. Unknown/replaced roots or parents, wrong phases,
symlinks, changed permissions, expired cutoffs and resource excess still refuse.

The earlier root02 study remains FAILED: its last process returned0, but the
observer rejected fixture cleanup before capturing a complete native summary.
Post-custody stays unknown. All57 raw files were independently verified in
`E/linux-native-ts-packaging-root02-independent-review.json` (SHA256
`ad681a6b3308048c5a8e2cbe66493ebe2dbe3b8bb39d14c20b9a316c2d7cac6b`).
The earlier root01 npm-version failure also stays FAILED, with all20 raw files
audited in `E/linux-native-ts-packaging-root01-independent-review.json`.
Auditor02's typed-error/shadowing defects were corrected only in immutable
successors; its refusal remains retained. An initial Root03 assembler invocation
had a nonexistent Python-path typo and executed no assembler; the corrected
invocation completed once in the fresh namespace. No study or gate was relabeled.

No Root SDK/VM qualification handle or endurance study is live. Latest public VM
observation 325; next counter 326. Minimum Node 24.10.0 and current Node 24.19.0 each
have a separately replayed 466-test functional pass. The next local work is
verified old-test storage recovery, then the admitted Python cache-prefix
preparation and unchanged installed Python suites. Preserve the pre-dispatch
storage refusal; source preparation is not a startup-fix claim.
The whole47 harness retains its original test-only `CIGAR_TEST_WORKER` projection
to the same authenticated installed genuine worker. Default-origin checks run
before that fixture; do not describe all47 files as default-environment coverage
or add an arbitrary worker override.


The preregistered maintained four-clause chain retains every original assertion
and plain `npm install archive`. It uses minimumNode24.10.0 and genuine Linux
TypeScript7.0.2, with an exact24101026byte/32MiB tool role and ordinary16MiB leaf
limits. Clocks: setup360seconds shared from first staging; initial build900;
shared packaging900 split guards30/public install435/native install435, including
nested prepack builds; Guest2160/Host2190 global and fixed5failure disposal.
Literal `pnpm run pack:check` is decomposed into its unchanged four command bodies
for separate ownership. No release gate, assertion or deadline was waived.
Final native-source binding remains unqualified.

Current core-source equivalence supports diagnostics only. Maintained final
native validation requires full recorded source binding, commit/epoch equality
and independent-build comparison. Do not rewrite a genuine receipt to close it.
Existing source01 through source07 and all failures remain preserved; source07 changes
only the reporter argument relative to the actually executed source06 controller.

The narrow request encoder fix is implemented and passed all35 source encoding
tests on native Host Python3.14.7/pytest9.1.1 in1.42s: original25cases plus10new
Unicode/wire-budget/chunk/cancellation/hook cases. All original test bodies,
assertions and timeouts remain unchanged. The encoder uses native JSON string
escaping within the existing1024char chunks, retaining exact input-type checks,
strictUTF8, limits, poll cadence, cancellation and selection-policy handling.
That encoder patch changed no telemetry product code. Source-unit evidence:
`V/host-encoding-source-unit-root02/result.json`,
SHA256`e3f1b1ac63c2830d6d4b7e70b16ef10eaa2a4087c928b04aa5a1bd166456e178`.
Its five offline purepytest dependency wheels and all source files matched pre/post.
This source check is not Linux distribution or complete release qualification.

Focused source04 is TERMINAL: original session44282, tool d50bbe. Fourteen pure
reporting controls and independent admission passed. The unchanged old installed
SDK still produced34passed,5failed,1teardownerror in111.03s. Closed readback and
independent nine-file replay passed; all2651runtime/480source/69SDK/2730dependency
preflight inputs matched. New reporting captured inner SDK/test frames without
traversal truncation. Boundary request test145 reached broker._call846 with
Timeout/dispatchedFalse; telemetry cases failed startup/flush before submitting
any batch, with observed timeout states. Some private fields were captured after
close and are explicitly unsynchronized. Internal timing cause is not fully proved.

Independent replay: `E/linux-focused-python-root04-independent-review.json`,
SHA256`76ab2f3a137b5d8132e9bfef1c8c7efe2d53e5be17ea5670a3f30c7b140a20bf`.
Host: `V/linux-focused-python-diagnostic-root04/result.json`,
SHA256`bf1bbd4057b631d046f6a2c0f82076aeb68e9ced0c0282d95029a400c826a189`.
Readback: `V/linux-focused-python-diagnostic-evidence-root04/result.json`,
SHA256`6140c526255578384293fd3019a58ebe89d4594b2f377548092e31fab70ee1e3`.
Terminal facts: `E/linux-focused-python-terminal-observation-root04.json`.
All Root test/read handles are terminal; no endurance study is running.
Public312 confirmed lin01 Running with unchanged PID/birth identities; macOS and
Windows are Stopped. This observation is historical; next public counter313.

The runtime-cache investigation is complete for the precise observed inputs:
52 roles,47 absent directories,5 present directories and20 exact cache files.
Read-only observation and independent audit passed. Semantic comparison03 and
independent replay proved all20 cache/source pairs,726 nested code objects,
including exact filenames, tables and slice constants. All cache/source metadata,
parent anchors and52 rosters remained identical before/after. Cache origin is
still unknown; these proofs do not qualify the original2651-file runtime.
Independent review: `E/linux-current-runtime-cache-equivalence-root03-independent-review.json`,
SHA256`1cd07eb71566bc4ed862da5e99749f4fe283ab2b1fb0bcba143d9cb5aac44518`.

Focused source03 declares only these20 exact derived inputs, checks all2651 runtime
files and exact cache rosters before/after successful execution, and isolates its
controller imports through an absent pycache prefix. All39 original SDK test bodies,
assertions, fixture timeouts and600s/2160s/2190s clocks remain unchanged. Failed
execution leaves post-custody unknown. No runtime/cache deletion, chmod, reinstall
or broad monitor exemption occurred. Source01's preflight refusal is preserved.
Source02 never executed: Root found its runner still named the prior closed root;
source03 corrects only that literal and adds a coherence control.

All investigative failures remain: the first semantic-control fixture compiled
away an unreachable nested function; its corrected fixture retained the same
assertion. Semantic01/02 refused a real Python3.14 slice constant;03 implements
recursive typed slice comparison and passed11 controls. The initial Root03 review
assumed an obsolete status string; its source-only schema assertion was corrected
before admission. No SDK/model failure was converted into a passing result.

Source05 original session75242 is TERMINAL: tool31c988 exit1. Do not restart
or poll it. Stage, negative controls and offline installation passed. Python
reached93% with visible failures in request-encoding and telemetry-isolation
tests before the original600s phase cutoff. No complete Python summary exists;
Node did not start. All owned processes closed cleanly. The bounded monitor
receipt identifies EXCEPTION/TimeoutError at the unchanged phase cutoff;
it does not prove the historical source03 setup refusal's cause.

All50 raw files were retained and independently replayed877650. Partial review:
`E/linux-full-sdk-partial-evidence-independent-review-root05.json`,175257bytes,
SHA256`6ec698c0c5bce85e705334449115ce2d8c948dc1457ce18f178ff3d9e00b4a74`.
Terminal facts: `E/linux-full-sdk-terminal-observation-root05.json`.
Source05 passed47 source controls and independent admission; its readers passed
19 controls. Source04 never ran in a VM: six fixture-projection tests failed,
then source05 corrected fixture support. All original SDK test bodies and
600s/2160s/2190s clocks remain unchanged. Focused diagnostics must retain early
failure reports before another whole-suite attempt. No qualification handle or
endurance study is running at this checkpoint.

Genuine public npm cache acquisition completed490f3d. Independent audit ef3790
passed: all1889 input pins, seven cache files, four index records, both registry
metadata variants and the archive/lockfile integrity match. Review:
`E/linux-native-ts-npm-cache-root01-independent-review.json`,603676bytes/SHA256
`35be91ad53c7b825ec559148b0be244916ea2ddca534b4d9dbb7e21192dfc818`.
Offline Linux native TypeScript packaging retains the maintained plain install
commands. The later root03 packaging diagnostic and independent replay passed
as recorded above. Full SDK and final native-source qualification remain pending.

The earlier four installed diagnostic cells below used clean source
`7ed81c11f97a97edb5971aec63f85ccd673fe1f0` and the separately built genuine Linux
worker SHA256 `0f70f06763669fade1a10b0183eeaf054efba5460c43a7d7525049638aceb0b1`.
This is not a final exact-commit native release build. Passing diagnostic cells
must not be advertised as final-platform, numerical-benefit or endurance gates.

| Python / Node | Linux diagnostic installed checks | Independent evidence under E |
| --- | --- | --- |
| 3.14.7 / 24.19.0 | Passed: 62 SDK + 14 doctor | `linux-current-installed-root03-independent-review.json` |
| 3.14.0 / 24.19.0 | Passed: 62 SDK + 14 doctor | `linux-installed-python3140-node2419-root02-independent-review.json` |
| 3.14.7 / 24.10.0 | Passed: 62 SDK + 14 doctor | `linux-installed-python3147-node2410-root02-independent-review.json` |
| 3.14.0 / 24.10.0 | Passed: 62 SDK + 14 doctor | `linux-installed-python3140-node2410-root02-independent-review.json` |

All four Linux cells are independently verified: **248 maintained SDK checks
and 56 doctor tests** across four runtime combinations. The final cell's517raw
files total9,803,900bytes; all minimum Python/Node regulars, aliases and directories
were checked pre/post/final. Its review SHA256 is
`05422adb45543edf55643986985a34a952bf121e55d784dc8bd481625266fab9`.
Original session19743 ended successfully (tool412348); raw retrieval15248 and
independent review101f41 are terminal. Those matrix handles remain terminal.
The prior macOS four-cell matrix also passed diagnostically. Final seven-target
and exact frozen-artifact qualification remain pending; no endurance study runs.

The first Linux source01 minimum-Python attempt failed before any SDK assertion:
its plan had a three-key observation pin where the maintained qualifier requires
exactly `path` and `sha256`. Its stage, negative controls and real runtime
preflights completed. Source02 corrected only that input shape in fresh roots;
original assertions and deadlines remain. Failed raw evidence and independent
replay remain under E/V. Do not rerun the failed source01 or any passing cell.

The complete unchanged 60-file Python/47-file Node functional-suite packet
source01 was finalized, passed 24 source contracts and independent admission,
then FAILED before either whole suite ran. Original session71357 is terminal
(tool6d79a9 exit1); do not poll or restart it. Stage and three negative controls
passed. Fresh venv creation, real offline installation and pip check passed.
The installed-worker inventory guard required mode0755; a separate readonly
observation proved the exact expected worker bytes were installed as0711.
No SDK test body was changed. This is a harness permission expectation to
correct in a fresh source02 and exclusive roots, not a full-suite SDK result.

All43 partial raw files were retained on V. Independent partial review:
`E/linux-full-sdk-partial-evidence-independent-review-root01.json`, SHA256
`421e8a169ee2e0a7242519e132167552f230a68caa8e5e57e20b974227c3cc0c`.
Exact worker observation: `V/linux-full-sdk-worker-observation-root01/result.json`,
SHA256 `b6a727e0bb91610c736f3882ced7f3b920cc7d961119cff98004e286212319e9`.
The ten closed-reader contracts passed; all read owners completed cleanly.
Source02 passed30 contracts and independent source admission, retaining every
original SDK test body and numerical bound. Vector SHA256
`3f391ddd60d1f927e7ca4b56897a41dc0e5e93a774ed7659f270cd477bd33a76`.
The fresh offline Linux attempt launched as original session24877 (tool7dd93e)
and is now TERMINAL: tool4f8b34 exit1. Stage, negative controls, install and pip
check passed. The whole Python command reached its original phase deadline while
verbose pytest output was printing an oversized whitespace parameter ID. Its
1,966,272-byte stdout ends with1,884,163 literal spaces. Before interruption,
535 primary PASSED status lines across35 files were reported; no complete Python
summary exists and Node did not start. These are partial observations only.
All Host and final guest command owners closed cleanly; no deadline was renewed.

All49 raw files were retained and independently replayed. Review:
`E/linux-full-sdk-partial-evidence-independent-review-root02.json`, SHA256
`7a4b124fa8f15d6eeac4e8f9b2684e02ec887d7fe1239380fc2dde912237b028`.
Diagnosis: `E/linux-full-sdk-failure-diagnosis-root02.json`, SHA256
`2d9ef815f1b63dbda98f2e9fda6d1bd7e060e638a51db5312511172452f58a42`.
The original source02 auditor's stale constructed root01 output roles refused;
a separate retained completion auditor corrected only exact evidence/output
paths. Both source packets remain immutable. The12 reader contracts passed.
Source03 uses bounded collection reporting and default pytest verbosity. All
test parameters, nodeids, assertions,60/47 file counts and original600s phases
remain unchanged. Its35 source contracts and independent admission passed.
Original session36807 launched7cec81 and is TERMINAL7fce3d exit1. Stage and
negative controls passed; the live filesystem monitor refused during python-venv
about34.75s into its120s budget. This was ValueError, not a deadline expiry.
Neither whole SDK suite started. All owned processes closed without retained
owners/cleanup errors. Do not poll or restart terminal36807 or24877.

All34 raw files were retained and independently replayed. Partial review:
`E/linux-full-sdk-partial-evidence-independent-review-root03.json`, SHA256
`e57fb34417418b39d2ee52f81fc749d4467e9604dacda96ea2d6dfcf324e7205`.
The13 reader contracts passed, including both constructed path roles. Both
source03 packets remain immutable. A separate45s Guest/60s Host metadata-only
replay of the exact stopped monitor PASSED current metadata:1376entries,
15,991,771,136bytes free, and only five declared venv aliases. It did not execute
SDKs or mutate the guest; current replay does not prove the earlier cause.
Result: `V/linux-full-sdk-monitor-observation-root01/result.json`, SHA256
`63a5d850bdf2ac72e11d482559da67fadd1428acc1f0e4c325fc6612fe57b0fd`.

That source03 attempt and its readonly replay are terminal. Source04/05 add
bounded first-monitor-refusal diagnostics with unchanged guards, tests, original
clocks and fixed5s failure disposal; source05 terminal status is above. An exact legacy ensurepip
temporary-wheel role is a candidate to inspect; no permission exception has
been added and the historical refusal remains unproved. Full suites pending.

Strict Host TS7 compilation passed: 5,956 authenticated inputs, all416 emissions
(224 test/support files), and96 production JavaScript/declaration bodies equal
to the B3 archive. This is Darwin compiler preparation for Linux execution;
it does not establish a full-suite pass.

The exact lockfile-pinned Linux x64 TypeScript 7.0.2 archive was independently
inventoried, extracted and executed in the root03 packaging diagnostic. Its114
members and subsequent pre/post custody passed independent replay. That result
does not replace minimum-runtime full-suite or final release-artifact tests.

## Work packages

Implementation and local diagnostics exist for all packages. The table records
the remaining release acceptance, without turning partial coverage into a pass.

| ID | Implemented/local evidence | Required acceptance still open |
| --- | --- | --- |
| 01 | Resource/GC/retention diagnostics; bounded request encoders; [memory guide](context-sdk-0.15.0-node-retention.md) | Explain remaining Node growth; demonstrate the registered memory plateau and aggregate bounds on final eligible runs. |
| 02 | Owned endurance producer/reducer, monotonic clock witnesses, recovery and fault fixtures; [guide](context-sdk-0.15.0-endurance-producer.md) | Separate uninterrupted 72h and recovery 24h studies on both required platforms, plus supported-platform and Windows sustained/fault qualification. |
| 03 | Paired scoped lifetime, cancellation/deadline, overload and race handling; [guide](context-sdk-0.15.0-lifecycle-development.md) | Final-distribution lifecycle, abandonment, stale authority, cancellation races, overload/fairness and bounded-resource acceptance across supported targets. |
| 04 | Opt-in rank-preserving retrieval, packing/budget diagnostics, frozen evaluation tooling; [guide](context-sdk-0.15.0-ranked-development.md) | Preregistered independent held-out benefit and lexical-control/noninferiority analysis, exact budgets/citations and matched runtime overhead. Labels remain sealed. |
| 05 | Opt-in incremental storage, migration and operator recovery CLI; [guide](context-sdk-0.15.0-durable-evaluation.md) | Full registered update/bytes/physical-capacity comparison, mixed-load read/restore limits, crash matrix, independent recovery, migration and backup/restore acceptance. |
| 06 | Revision-bound source deltas, reconciliation and freshness recipes; [guide](context-sdk-0.15.0-source-deltas.md) | Final-artifact, concurrent/fault/recovery acceptance of receipts, versions, uncertainty and ingestion/freshness guarantees. |
| 07 | Bounded content-free diagnostics/doctor and optional OpenTelemetry; [guide](context-sdk-0.15.0-telemetry.md) | Final registered enabled/disabled/outage overhead and bounded exporter/cardinality evidence, preserving native errors and authorization. |
| 08 | Paired PROV-O/Turtle and JSON adapters, corpus and independent parsers; [guide](context-sdk-0.15.0-prov.md) | Current complete Linux and final-artifact/platform corpus/parsing checks; zero restricted-lineage disclosures and accurate round-trip semantics. |
| 09 | Three paired reference apps and independent application oracle; [guide](context-sdk-0.15.0-reference-apps.md) | All clean final distributions and independent task evaluation. Only the five-human timed trial is waived. |
| 10 | Capability negotiation, upgrade/compatibility tools, offline installed qualifier; [guide](context-sdk-0.15.0-installed-qualification.md) | Finish runtime/platform/packaging matrix, freeze exact native/source/dependency inputs, independent builds, SBOM/signing and accurate release claims. |

## Mandatory gates

The thirteen open categories are retained exactly from the verified continuation:

1. Node memory diagnosis and bounded-retention acceptance.
2. Separate 72-hour uninterrupted and 24-hour recovery studies on both required platforms.
3. All seven distributed targets and Windows sustained/fault qualification.
4. Client lifecycle/cancellation/deadline/overload acceptance.
5. Held-out rank-preserving retrieval benefit and budget diagnostics.
6. Incremental durable-storage benefit/migration/backup/restore.
7. Revision-bound delta reconciliation/freshness recipes.
8. Content-free diagnostics and optional OpenTelemetry.
9. Modular PROV-O/Turtle and JSON interoperability.
10. Paired clean-install reference applications and independent task evaluation.
11. Exact minimum/current runtime installed-distribution compatibility.
12. Complete physical-capacity gate.
13. Final freeze, independent concrete artifact build, SBOM/signature/release qualification.

The [plan's quantitative gates](../proposals/context-sdk-0.15.0-release-plan.md#proposed-quantitative-release-gates)
remain authoritative. In particular: 72h identities stay unchanged; recovery is
a separate 24h run with 23 hourly recoveries; maintenance remains bounded to 30s.
After 2h warmup, per-process hourly-median RSS slope must be at most 0.25 MiB/h,
and the last two-hour median must satisfy the larger-of-5%-or-16-MiB rule.
The original twelve-client corpus retains its sampled 2 GiB aggregate cap.
Matched median/p99/RSS, fairness and observation-continuity gates also apply.

Retrieval requires at least 10 absolute recall points over 0.14.0 at 2,048 tokens
with a paired cluster interval excluding zero, plus the registered strong-control
and domain requirements. Durable small-source updates require at least 2x lower
median acknowledgement latency and 80% fewer application bytes in both 5,000-
and 10,000-document fixtures, with mixed-load p99/restore limits. Enabled telemetry
must stay below 5% median latency overhead in its registered fixture. Diagnostic
passes and correlated RPC counts cannot substitute for independent cohorts.

Dedicated uninterrupted and recovery reservations remain open. The
[December 28 storage plan](context-sdk-0.15.0-qualification-hosts.md)
uses separate evidence and live-store devices under the combined v7 contract.
Its capacity fits the two existing backing volumes. Exclusive writable mounts,
an authenticated run and independent replay are still required.

## Evidence and preservation

`E` = `/Users/construct/Documents/projects/cigar-project/CIGAR/releases/cigar-0.15.0-development`.
`V` = `/Volumes/BlackThread_4/cigar-0.15.0-qualification`.

Verified C8 continuation checkpoint:
`E/continuation-after-c8-latest01.json` links
`E/continuation-after-c8-root01.json`,31149 bytes/SHA256
`3868a7dc02a178d6ee00867b9c84a3d0b217a5b535004dee321b99fe0994b9cf`.
It was verified at documentation HEAD4306e1e5 and records native session26501
confirmed live by poll d48c5f. It includes92 fresh pinned leaves/35,854,143 bytes,
frozen C8 native catalog/36 controls/admission/success-review source, all55
protected inputs, and links the prior366-leaf C7/C8 increment. Active native
outputs and later distribution/SDK/minimum drafts are deliberately excluded.
Current execution and session observations at the top supersede all historical
next-action text. Poll session26501 to terminal; never restart it because a poll
expires. Sessions85210 and84433 are terminal historical C7 attempts.

Previous verified increment: `E/continuation-after-c7-latest03.json`, with
checkpoint SHA256`21e62f0542c64a3caa36653f5975d2f2a7d442604063f03331a472a66a64498c`.
It retains completed C7 native/distribution results, C7 failed SDK raw evidence,
committed npm fix and actual regression, C8 complete417-source Git capture,
and links earlier runtime preparation/support and all failures. The full
historical Linux checkpoint130 remains `E/continuation-after-linux-root130.json`,
SHA256`f9bc92f626830054536958859925e3a2ae29404241ae9c2d066e442a6c0b7423`.
Do not run an old document verifier against changed paths without its recorded
preimage mapping. Do not restore or rebaseline old changed RuntimeRoot01. All55
protected bodies, held-out label sealing, unknown inherited931 provenance and
all original release gates remain required.

Keep the original 0.14.0 worktrees, signed artifacts, failures/raw observations,
all 55 dirty benchmark inputs protected and held-out labels sealed. The inherited
931-held-input count/path has not been independently established; no unscoped
corpus contents were opened. Do not inspect labels for tuning.
C252/P2 stays closed. Default selector behavior, scope, budgets/citations, atomic
updates, fresh recovery epochs, uncertainty, optional Honey and Apache-2.0 remain
invariants. Authorized work is local implementation, tests and branch-local
commits. No push/tag/merge/publication, company-data access, live models or billable
cloud deployment is authorized by these local qualification results.
