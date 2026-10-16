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
independent review101f41 are terminal. No Root qualification handle remains live.
The prior macOS four-cell matrix also passed diagnostically. Final seven-target
and exact frozen-artifact qualification remain pending; no endurance study runs.

The first Linux source01 minimum-Python attempt failed before any SDK assertion:
its plan had a three-key observation pin where the maintained qualifier requires
exactly `path` and `sha256`. Its stage, negative controls and real runtime
preflights completed. Source02 corrected only that input shape in fresh roots;
original assertions and deadlines remain. Failed raw evidence and independent
replay remain under E/V. Do not rerun the failed source01 or any passing cell.

The existing GPT-6.1 Sol implementation agent is preparing the broader unchanged
60-file Python and 47-file Node Linux functional suites. That controller/courier
is still a draft, not execution admission. Strict Host TS7 compilation passed:
5,956 authenticated inputs, all 416 emissions (224 test/support files), and 96
production JavaScript/declaration bodies equal to the B3 archive. This is Darwin
compiler preparation for later Linux execution; no full-suite pass follows.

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

Latest fully verified checkpoint before this documentation update:
`E/continuation-after-linux-root117.json`, 11,922,247 bytes, SHA256
`5e2c00a163be4cd7130d49eba8ea697db23c0231b911edd3c4bd75334bf114ae`.
Its independent verification covers 39,302 critical and 38,027 supplemental
leaves, all 55 protected benchmark files and all thirteen categories.
`E/continuation-after-linux-latest-verified117.json` pins the correct verifier and
the retained stale-pointer refusal. The original117 writer must not be rerun;
its separate pointer-completion verifier is the successful implementation.

Keep the original 0.14.0 worktrees, signed artifacts, failures/raw observations,
all 55 dirty benchmark inputs and 931 held-out labels protected. Labels are unread.
C252/P2 stays closed. Default selector behavior, scope, budgets/citations, atomic
updates, fresh recovery epochs, uncertainty, optional Honey and Apache-2.0 remain
invariants. Authorized work is local implementation, tests and branch-local
commits. No push/tag/merge/publication, company-data access, live models or billable
cloud deployment is authorized by these local qualification results.
