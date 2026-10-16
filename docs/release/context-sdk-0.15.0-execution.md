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

This acceptance is a current-runtime installed functional diagnostic. The later
failed packaging diagnostic includes passing Linux compilation and public-install
command owners; complete packaging, minimum Node whole-suite coverage and exact
final native/full-source qualification remain pending. All 10 packages / 13 release categories remain required; estimated readiness
stays 45%, with 0/10 packages fully release-qualified.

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

The latest Linux-native TypeScript/packaging diagnostic reached all nine command
roles. The first eight command owners passed, including the strict Linux TS7
build, native-install guards and maintained public-package installation. The last
native-install process returned0, but its canonical owner FAILED when the monitor
observed a file disappearing during the fixture cleanup. Only two of three native
reference checkmarks and no complete footer were captured. This study remains
FAILED; post-custody is unknown and final native-source binding is unqualified.

Actual Host session41488 is TERMINAL (`395812`, exit1). Reader session23596 is
TERMINAL (`344e75`, exit0), retaining57raw files. Host evidence:
`V/linux-native-ts-packaging-controller-root02/failed-result.json`,1738821bytes /
SHA256`06110408935419bf4ea648fb0406bb2684f3bdd5cd8303e50c7f61bd12090b5a`.
Transport receipt: `V/linux-native-ts-packaging-evidence-root02/result.json`,
1287697bytes / SHA256
`33bbafde188599a0314315425e8e5736b65340a34a8a6e5c4ca7de29704a724e`.
Readback success proves retention, not study qualification. No Root SDK/VM
qualification handle or endurance study is live. Latest public observation317;
next counter318. The reader packet with suffix launch-completion01 was frozen
but UNUSED; the actual readback used evidence-source02.

Actor source03 authenticates actual deployed npm11.17.0 with a bounded retained-FD
package-body parse, hash, metadata, version/bin/engines checks and fresh replay.
Its6597-byte package hash is
`a4f04ad50219f82e0e8f262d3e1acbdbd678040198ea36fca10fe7bbb38da726`;
the shared54-byte CLI wrapper alone establishes no npm version. Forty actor
controls passed under the canonical owner. A separate Host descriptor completion
moves the historical auditor vector to its proper historical-source role,
retaining every actor/payload pin and all nine actually passed prerequisite
reviews. Four completion controls and seven actual-function Host controls passed.

Frozen actor: `E/linux-native-ts-packaging-source03/final-source-vector.json`,
1213823bytes / SHA256
`78d8dcdf18da54f70c5c78bd3bb91506400b2a14f1f44942d5a902c0cb6c4c8f`.
Operational completion:
`E/linux-native-ts-packaging-descriptor-completion01/final-source-vector.json`,
1216232bytes / SHA256
`a70bb2c8877436e30b36f976dbf324ec7e676357c68ce7277a79d27edfa5ae5e`.
Independent operational admission:
`E/linux-native-ts-packaging-source-review-root07.json`,2193168bytes / SHA256
`9ae3c62b83de3f17288e3d2c1b8ecb2cda9892b3cde02fb9ebac4c4d9e813446`.
Payload namespace `V/linux-native-ts-packaging-payload-root02` contains4006files /
68173774bodybytes across three streams, each below24MiBbody/64MiBwire. Guest root:
`/home/cigar015-native-ts-packaging-root02`. Preserve all original namespaces.

Independent full replay verified all57 retained leaves, all nine command roles,
three stage receipts, nine group journals and fresh pre-custody for4005staged
inputs,2651current runtime files/52cache roles,4902minimum Node files and114
compiler members. Actual npm11.17.0 package/CLI/identity joins passed, and the
offline cache acquired with npm11.13.0 was exercised by public installation.
The ten install-guard tests passed strict SPEC parsing; the incomplete native
reference output refused it. Post-custody remains unknown and study_passed=false.
Review: `E/linux-native-ts-packaging-root02-independent-review.json`,6933bytes /
SHA256`ad681a6b3308048c5a8e2cbe66493ebe2dbe3b8bb39d14c20b9a316c2d7cac6b`.

Auditor source03 passed20 canonical controls and the actual replay. Its original
source02 predecessor passed18 controls but refused replay by equating distinct
latched/outer errors; source review also found a local npm-helper shadowing bug.
Both are corrected in the immutable successor with typed owner/cutoff/monitor
joins and an entrypoint binding regression. Original auditor/refusal remain in
`E/linux-native-ts-packaging-audit-root02-refusal.json`; no failed study changed
classification and no release qualification was granted.

The monitor witness names only the first refusal:
`temporary/cigar-native-install-wjTBse/node_modules/@bufbuild/protobuf/dist/commonjs/reflect/index.js`.
The implementation agent is preparing actor source04 in fresh root03 namespaces.
It must recognize only matching-phase, exact source-owned fixture roots with
fresh anchored original identities and double absence proof. Unknown roots,
changed parents/identity, symlinks, wrong roles, resource/cutoff failures and other
temporary paths must still refuse. Existing scripts, assertions, runtimes, fixed
five-second failure latch and resource envelopes remain unchanged. Review and
canonical controls are required before any successor launch.

The earlier root01/npm-version failure is now independently audited, with all20
raw leaves verified and study_passed=false. Its controller expected11.13.0 while
the deployed npm was11.17.0; no compilation/install occurred in that attempt.
Review: `E/linux-native-ts-packaging-root01-independent-review.json`,3852bytes /
SHA256`06e0f5934f4341be70118afc590bdd3c2920c966c76f3778c300f102f6d122ca`.
Twelve audit controls passed. All failed fixtures, reviewer refusals, sandbox
owner failure and Host04 preflight failure remain preserved; no gate was waived.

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
commands. Its source assembly is pending while the actual focused SDK evidence
is investigated. Native packaging and full SDK qualification remain pending.

The current diagnostic distributions use clean source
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

The exact lockfile-pinned Linux x64 TypeScript 7.0.2 archive is acquired and
independently inventoried, but unextracted/unexecuted. It supports subsequent
native packaging gates; it does not replace functional-suite or release tests.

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

Dedicated uninterrupted/recovery reservations and one eligible volume with at
least 2,151,019,446,272 bytes free remain unresolved. Two separate 2-TB volumes
cannot be treated as that single-volume capacity. Existing questions are pending;
do not silently waive these gates or repeatedly ask the same questions.

## Evidence and preservation

`E` = `/Users/construct/Documents/projects/cigar-project/CIGAR/releases/cigar-0.15.0-development`.
`V` = `/Volumes/BlackThread_4/cigar-0.15.0-qualification`.

Latest full historical checkpoint130:
`E/continuation-after-linux-root130.json`, 11989106 bytes / SHA256
`f9bc92f626830054536958859925e3a2ae29404241ae9c2d066e442a6c0b7423`.
Its audit covered 39315 critical / 43688 supplemental leaves. This update retains
both checkpoint130 documents in `E/root131-all-preimages.json`. After commit, use the new
`E/continuation-after-linux-latest-incremental131.json`: it verifies new terminal
evidence/current docs/all 55 benchmarks and retains historical checkpoint130 by hash; it does
not claim to rerun all historical leaves or complete release qualification.

Keep the original 0.14.0 worktrees, signed artifacts, failures/raw observations,
all 55 dirty benchmark inputs protected and held-out labels sealed. The inherited
931-held-input count/path has not been independently established; no unscoped
corpus contents were opened. Do not inspect labels for tuning.
C252/P2 stays closed. Default selector behavior, scope, budgets/citations, atomic
updates, fresh recovery epochs, uncertainty, optional Honey and Apache-2.0 remain
invariants. Authorized work is local implementation, tests and branch-local
commits. No push/tag/merge/publication, company-data access, live models or billable
cloud deployment is authorized by these local qualification results.
