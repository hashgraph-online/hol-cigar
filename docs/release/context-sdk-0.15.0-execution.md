# CIGAR 0.15.0 execution goal

Status: active implementation goal. Executor requested by the maintainer:
`gpt-6.1-sol`. Branch: `release/0.15.0`.

Implement and qualify every P0 and P1 work package in the
[0.15.0 release plan](../proposals/context-sdk-0.15.0-release-plan.md), producing
a reviewable Apache-2.0 release candidate with measurable retrieval, memory and
durable-update benefits. Finish working features, SDK parity, meaningful tests,
examples, migration/recovery tools, documentation and exact-artifact evidence.
Planning documents or smoke tests alone do not satisfy this goal.

## Execution location and baseline

- Repository: `https://github.com/hashgraph-online/hol-cigar`.
- Isolated worktree: `/Users/construct/Documents/projects/cigar-project/CIGAR/hol-cigar-0.15.0`.
- Branch base: `fa2f4690cfb573d1a6cab6ec9544b18599e22baa`, fetched from upstream
  `main`; merges 0.14.0 and its completed soak evidence through PR #38.
- Compatibility and performance control: exact published 0.14.0 distributions,
  rather than assuming the branch base is byte-identical to those distributions.
- Retained evidence destination: `CIGAR/releases/cigar-0.15.0-development/`,
  outside the source worktree. Create bounded study subdirectories as needed.
- Original roadmap: `CIGAR/research/cigar-0.15.0-release-plan.md`, SHA-256
  `a8403109d390493ae7408dbe92868515845ae00d987df1973aa4332489716fbe`.
- Initial branch roadmap SHA-256:
  `c3772cb6a605bccff3b5ed1ef0b09dfe5b996b65710642049ced6504dcd1defd`.
  This copy adjusts status and reference destinations for the new worktree.

## Work package tracker

Update status with evidence links and the next concrete action. Distinguish
implemented, locally verified, platform qualified and release qualified.

| ID | Required outcome | Initial status |
| --- | --- | --- |
| 01 | Diagnose Node RSS growth; correct demonstrated retention problems and qualify bounded operation | Partial implementation: bounded content-free actor resource sampler and diagnostic driver; five-second smoke verified. Root cause and memory qualification pending. Historical node-soak-retrospective-01 retains SHA-stable streamed replay of all86,400 original recovery cycles and correct supervisor/worker/actor RSS ordering. Post-warmup hourly-median Node RSS slopes2.699–3.205MiB/hour across six actors are descriptive; no V8/allocator cause, authenticated OS births, rewritten0.14 verdict or72h qualification inferred. Frozen node-memory-comparison-01 completes all six signed/current SDK idle/cycle/same-grant reconfigure conditions at120 seconds each, with stable SDK/helper/executable inputs. Both hot-loop SDKs reach similar late-window RSS100.6–101.7MiB and reserved V8 heap43.3MiB, versus idle62.8–62.9MiB/8.3MiB; resources remain PipeWrap=2 and harness maps zero. node-memory-comparison-tests-01 passes six units/Ruff/strictmypy and binds plan/result hashes. Single-cohort accelerated diagnostic and differing call cadence establish neither original24h cause nor a memory bound; Natural-GC comparison02 now completes all six120-second conditions with47,489 samples/26,412 cycles and stable frozen inputs. Full journal audit validates every counter/space/resource/map/hash; active conditions each observe3 major GCs and nursery reservation32MiB versus idle4MiB. Major-notification used heap6.45–6.66MiB/old-space4.02–4.12MiB remains distinct from increasing RSS. node-natural-gc-tests-02 passes3Node+7projection units/lint/types/syntax. Asynchronous GC snapshots, observer overhead, unequal exposure/sampling and single cohorts limit inference; Same-process cooldown01 now completes two300-second conditions:20,544 samples/7,125 actual cycles, no admissions after120s, full journal audit and stable inputs. Natural major GC during sampler-only cooldown accompanies nursery32→2/1MiB and final RSS74.05/73.50MiB with reserved heap9.78/9.03MiB. Initially persistent RSS later falls naturally; no historical cause/long-term bound or SDK fix inferred. node-cooldown-tests-01 passes9projection+3sampler units/lint/types/compile. Aggregate own-process VM cooldown01 now completes two300-second conditions:19,552 samples/6,372 cycles and all6 PID/birth/tool-bound snapshots pass full independent journal/table/hash replay. OS malloc allocated display returns near/below initial while zone resident/fragmentation remain elevated; these separate rounded categories establish no ownership or historical cause. Actor stderr0B both; unequal exposure/helper pauses/observer/host confounds retained. node-vm-tests-02 passes32 checks/lint/types/compile. Public transport comparison01 additionally passes all4conditions:34,873samples/10,269two-RPC pairs and full GC/space/traffic/control/hash audits. Public revalidation alone reproduces nursery growth/reclamation in bothSDKs, with explicit1retainedcontext/ticket active and0onlyafterACKrelease. node-transport-tests-01 passes4Node+30Python/lint/types; unknown release and firstRPCfailure preserve uncertainty/no retry. Unequal exposure, reply sizes, cadence and observer/host confounds preclude causal/regression conclusions. Historical cause, supported production fix, bounds and final endurance remain pending. Guide context-sdk-0.15.0-node-retention.md. |
| 02 | Separate 72-hour uninterrupted and 24-hour recovery studies; Linux/macOS endurance and explicit Windows/platform coverage | Partial implementation/local verification: reducer 96eb7fb2 and frozen producer 85284cb0; archive/imported-helper bindings, OS birth/RSS paired journal, explicit checkpoint/rows registration and clock witnesses. 29 producer/legacy/reducer tests pass; candidate Python actor timing compatibility and published 0.14 60-second/12-client/720-cycle diagnostic pass (endurance-producer-tests-03, endurance-producer-smoke-03). Failed smoke-01 retained. Independent API/clock/environment replay, full candidate 72h/24h studies, platforms and final bytes pending. Clock checkpoint34257232 adds bracketed macOS mach_continuous_time/Linux BOOTTIME witnesses with frozen clock identity and SDK-free paired-journal projection/PID/clock-coherence replay. endurance-clock-tests-03 passes41 units/Ruff/strictmypy; endurance-clock-smoke-01 passes720 published-control cycles with63 primary/62 process rows and nonnull coherent Mac continuous counters. endurance-clock-milestone-01 binds exactcommit/files/receipts. Tests01/02 failures retained. External clock authenticity/review and final durations/platforms remain pending. |
| 03 | Scoped context lifetime helpers, cancellation/deadline semantics and bounded overload handling in Python and Node | Partial implementation/local verification: paired scoped helpers, cancellation/deadlines and bounded lazy application concurrency; native/hostile-peer tests. Expanded queue/shutdown races and lifecycle qualification pending. |
| 04 | Opt-in rank-preserving selection and budget diagnostics with independently measured held-out benefit | Development candidate/local verification: negotiated ranked selection in native, restricted broker and local graph/view SDKs; closure/authority/order tests pass. Rust ContextRequest fields and default wire bytes restored through a separate selection envelope, retained in private view revalidation; native suite and paired ranked SDK/type/lint checks passed (ranked-compatibility-tests-02). Independent scorer/protocol 0bd1e84d passed 14 tests and lint. Exact native mandatory-closure budget preflight and paired negotiated SDK methods plus optional bounded authorized-statistics ASCII BM25 adapter locally implemented (context-sdk-0.15.0-retrieval-tools.md). budget-preflight-native-01/followup-result.json passes full core/worker tests, Clippy, build and broker-only feature matrix. budget-preflight-sdk-02/result.json passes 7 Python/7 Node candidate and 5 Python/5 Node published-control checks plus TS/Ruff/mypy, with stable relevant SDK closure. Candidate worker25e0eb3566aa73f001cd106d0616cae11e28a449e684903f5687406417ae9670. Earlier published-control expectation failure retained; unknown capability socket closure remains Transport/unknown without retry. Native and restricted-broker authorized ranked dispositions implemented as separate schema, with paired SDK observation: actual selected/covered/budget/missing-dependency/candidate-limit decisions, suppressed unknown/denied IDs, whole-scope revalidation and exact same-text citation coalescing at block ceiling. ranked-dispositions-native-03/followup-result.json passes full core/worker suites, Clippy/build/broker-only matrix with stable sources; prior native02 source change retained unqualified. ranked-dispositions-sdk-03/result.json passes 7 Python/7 Node candidate and 5 Python/5 Node published-control checks plus TS/Ruff/mypy with stable SDK closure, candidate workeraf0cd89faf0c573ff5b81f57ed7c5d7521cf8b7f43b42f88bab7da8f00c62795. Revoked-auth fixture error retained before corrected Transport/not-dispatched assertions. Atomic complete-readable-scope revision-bound ranked admission and paired negotiated SDK methods/manifest contract now locally implemented. ranked-revisions-native-01/followup-result.json passes full 70 core/26 worker(+1ignored helper), Clippy/build/broker-only matrix with stable sources; ranked-revisions-sdk-01/result.json passes 7 Python/7 Node candidate,5 Python/5 Node published-control checks plus TS/Ruff/mypy, stable SDK closure and worker 3ffd069fd35086bee55ed0d638af652856637299c39b0775c57f64af3755882a. Missing/extra/private source sets fail uniformly; stale revisions/epochs conflict before ticket retention, current mappings succeed; no automatic retry or assumed index-byte truth. Standalone graph and scoped-view budget/ranked observations now locally implemented with paired pre-dispatch feature guards. ranked-local-parity-native-01/followup-result.json passes full 70 core/26 worker(+1ignoredhelper), Clippy/build/broker-only matrix with stable sources; ranked-local-parity-sdk-01/result.json passes 7 Python/7 Node candidate,6 Python/6 Node published-control checks plus TS/Ruff/mypy. Exact minimum/scoped privacy/unselected-source invalidation and published worker refusal verified. Worker 2e56acca88ebe38eb238025ca5407839d0525d2eb1be660401517e593f9c7645. Ranked preparation now streams one closure at a time with unchanged root-bound meaning; ranked-streaming-reference-01/comparison-result.json proves32 exact snapshot/render/stats/explanation differential cases against immutable pre-streaming development worker (budgets, block caps, excerpts, scope, closure bounds and legacy). ranked-streaming-native-01/followup-result.json full source-bound suites/lint/build/matrix and ranked-streaming-sdk-01/result.json 9 Python/9 Node candidate,6 each publishedcontrol plus TS/Ruff/mypy pass, worker db36985c39359f60a2d89ebf76be0779cccab5f9d397166627aafbf47a5d9555. This bounds prepared closure retention structurally, without claiming measured RSS/performance or diagnosing original Node growth. Independently authored held-out evaluation, matched retrieval-cost measurements and exact-distribution compatibility pending. |
| 05 | Incremental durable storage, explicit migration and verified backup/restore tooling | Partial implementation/local verification: opt-in document-row SQLite schema 3 supersedes unreleased schema-2 source images (explicit rejection; historical evidence retained). 100-document/1% delta writes one document row, unchanged bytes preserved; delta unwind boundaries, corruption and fresh recovery tests pass. Full native suite, broker-only check/build and synthetic wire/CAS/recovery checks retained (document-rows-tests-01). Read-only protected backup/restore/checkpoint migration verified separately (storage-maintenance-tests-01). Row phase accounting now exposes additive unattributed_us (total minus non-overlapping encode/hash/statements/commit), with optional historical SDK field; logical payload remains distinct from physical writes. ranked-streaming-native-01 full native checks and ranked-streaming-sdk-01 paired row/rank regressions pass with stable source binding. Windows adapter unexecuted. Matched 5k/10k workload, physical-write/latency, process-kill/pressure/platform and exact-artifact gates remain mandatory. Independent matched-cohort reducer670547c9 locally verified: durable-evidence-tests-03 passes20 units/Ruff/strictmypy; durable-evidence-cli-03 retains full10,000-bootstrap synthetic full/missing/unavailable-byte controls; durable-evidence-milestone-01 binds exactcommit/threefiles/receipts. Both median paired ratios and treatment-median ratios are required; synthetic observations establish no native benefit. Development paired producer now runs fresh Python/Node hosts, actual replace-source versus document-delta ACKs/concurrent reads, exact native full text/citations/provenance/revisions and fresh recovery/retargeted old-grant/old-ticket refusal. durable-producer-tests-02 passes32 combined reducer/producer units plus lint/types/syntax with stable sources. Final frozen100-document smoke04 retains304 primary ACKs/1152 reads across eight fresh actors; all four pairs match intent/evidence at every update and all recoveries match final evidence/refusal witnesses. Guide context-sdk-0.15.0-durable-producer.md. Baseline logical bytes/native phases remain null; phase labels lack actual maintenance/storage-pressure witnesses, simultaneous RSS/physical writes/independent full-state and archive-install proof pending. Independent closed-store decoder eede8605 now passes38 units/Ruff/strictmypy (store-state-tests-03) and all eight retained smoke04 schema1/schema3 stores against separate fixture+38-intent expectations (store-state-native-03), with stable canonical bytes, journal chains, documents, revisions and provenance. store-state-milestone-01 binds commit/files/receipts. Empty canonical rollback journals are hashed; nonempty journals/WAL/SHM/live owners are refused. Initial empty-journal and decimal-revision/atime failures retained. Edge-bearing replay271d9e40 locally verifies14-operation directed-edge/provenance/withdrawal/no-op fixture across4paired native conditions,8closed independent decodes,4fresh graceful recoveries and4specific current-limit refusals. store-graph-harness-tests-02 passes7units/lint/types/syntax; store-graph-native-02 and audit-01 verify every after-version,12closed actor groups and unchanged store/journal bytes after refusal; milestone binds exactcommit/files/receipts. Resealed fixture expectations are not publisher-authenticated. Finite freshness, authenticated expectation, historical baseline write accounting and physical/fault/isolated cohort gates remain pending; final store sizes never establish write benefits. Every producer cohort is deliberately incomplete and all numeric/release gates false. Smoke01 admission failures, tests01 type failure and earlier diagnostic attempts retained. Finite-cap checkpoint c4481077 locally verifies20 Python/Node checkpoint/rows controlled cases: live fresh-epoch compiled evidence, zero/elapsed stored caps actual Stale, future source/relation captures startup Stale, expired admission Stale/version0,40closed independent state decodes and24closed actor families. store-freshness-tests-05 passes14units/lint/strictmypy/Node syntax; native-01, audit-01 and milestone bind registered resealed fixtures and exact bytes. Real permanentgraph pure-read expiry audit remains non-mutating. Authenticated clocks/publisher expectations, final archives/platforms/fsync/performance/endurance remain pending; no durability/release claim. |
| 06 | Revision-checked source deltas, reconciliation receipts and ingestion/freshness recipes | Partial implementation/local verification: host-only source_delta.v1 with exact CAS, named upserts/deletes, ownership/provenance/limits, unchanged index preservation and atomic durable commit semantics (3bcdb673). Native equivalence/rejection/no-op/metadata and actual wire/CAS/fresh recovery checks pass (document-rows-tests-01). Paired negotiated SDK helpers verified: 13 Python/11 Node candidate checks plus one each against published 0.14 refusal, compilation/types/lint pass (source-delta-sdk-tests-01). Host-only source_delta_receipts.v1 now binds normalized intent/preconditions and domain-separated nonce/key/digest; atomic bounded durable proofs survive lost acknowledgement and same-codec recovery, with explicit admitted/unknown status, expiry and pressure eviction. Native normalization, monotonic-clock, four owned-process kill boundaries and strict lint pass (source-receipts-native-03/followup-result.json); paired 19 Python/15 Node candidate checks and 7 Python/5 Node published-control checks plus types/lint pass (source-receipts-sdk-02/result.json). Paired bounded explicit-input Markdown/code/strict JSONL preparation and host-only provenance/digest/parser manifests plus wall-freshness helpers now locally implemented; exact native partition/compiled citations, record authority/duplicate rejection, UTF-8/count bounds and freshness boundaries pass candidate/control checks (ingestion-helpers-tests-03/result.json, stable relevant source closure; guide context-sdk-0.15.0-ingestion.md). Clean-install recipe/application integration, platform/power-loss/performance and final qualification pending. Finite-cap checkpoint c4481077 locally verifies20 Python/Node checkpoint/rows controlled cases: live fresh-epoch compiled evidence, zero/elapsed stored caps actual Stale, future source/relation captures startup Stale, expired admission Stale/version0,40closed independent state decodes and24closed actor families. store-freshness-tests-05 passes14units/lint/strictmypy/Node syntax; native-01, audit-01 and milestone bind registered resealed fixtures and exact bytes. Real permanentgraph pure-read expiry audit remains non-mutating. Authenticated clocks/publisher expectations, final archives/platforms/fsync/performance/endurance remain pending; no durability/release claim. |
| 07 | Bounded content-free diagnostics, doctor improvements and optional OpenTelemetry adapter | Partial implementation/local verification (e057a8b7): fixed-size lifecycle/admission/timing diagnostics; paired bounded terminal-event buffers and explicit off-call OpenTelemetry Meter bridge (context-sdk-0.15.0-telemetry.md). 33 Python/28 Node telemetry checks, 69 Python/37 Node broker regressions and types/lint pass (telemetry-tests-03/result.json, regressions.json). Single-flight isolated transport, watchdog and fixed resource profile locally verified (650a8935): 47 Python/41 Node plus types/lint, stable source binding and actual SDK factories (telemetry-isolation-tests-04/result.json); API delivery uncertainty and cleanup retry retained. Native fixed-cardinality aggregate transport reservation/current/peak/denial, queue and retention snapshots plus paired negotiated SDK methods and non-spawning read-only doctor locally implemented (context-sdk-0.15.0-pressure-diagnostics.md). pressure-native-tests-03 passes full core/worker regressions, strict lint, build and broker-only feature check; memory receipt lookup now uses the same admission-time monotonic cap as durable lookup. pressure-sdk-tests-02 passes 22 Python/18 Node candidate checks, 3 Python/3 Node published-control checks, compilation, broker/CLI lint/types and stable relevant source closure. Candidate worker077106ec6095106373856bbfe64fada80158158951753fa4822603f76d11482e; earlier feature/type/test failures retained honestly. Capture-fault accounting locally verified in c202df05: bounded buffers count known drops and open a permanent capture circuit; separate client diagnostics preserve uncertain hook retention and suppression without reclassifying acknowledgements. telemetry-capture-tests-03/result.json passes 58 Python/50 Node, TS/Ruff/mypy with stable closure and native proposal ACK/pending-state checks. Less-than-5-percent overhead and final platform/artifact/endurance qualification pending. |
| 08 | Modular PROV-O/Turtle and documented JSON interoperability with authorization/redaction tests | Partial implementation/local verification (00373335): modular paired adapters, strict untrusted PROV-JSON profile, authorized citations/explicit host lineage, shared vectors, independent parser/readback and authority/redaction checks. 34 Python/33 Node tests plus lint/types pass (prov-adapters-tests-01). Final clean-installed distribution/platform qualification pending. |
| 09 | Three working reference applications, paired SDK examples and independent task evaluation | Partial source implementation/local verification (7794c67f): paired document-assistant, issue-memory and three-broker/six-agent coordinator sources with isolated fixture/oracle, launchers and guide. reference-apps-tests-07 passes 3 Python/3 Node runtime tests, TS/Ruff/mypy and 5 oracle unit checks; reference-apps-tests-08 validates all six raw runtime/app journals with separate stdlib oracle, stable source/emitted JS. Offline exact wheel/tgz qualifier implemented in 5bcea86e: installed-sdk-harness-tests-02 passes 16 units, Ruff/strict mypy/Node syntax; installed-sdk-qualification-04 passes all six outside-checkout installed app journeys and independent fixture oracle, telemetry process/Worker cleanup, native tamper/refusal/restoration and 58 Python/327 Node archive-file byte checks. installed-sdk-qualification-milestone-01 binds commit and five source hashes to receipts (context-sdk-0.15.0-installed-qualification.md). Frozen c202df05 SDK/ea8f worker retain development 0.14 metadata, not current/final 0.15 bytes; attempt02 probe failure retained. Final installed-artifact CI, independent tokenizer/held-out benefits, platform qualification and five unfamiliar-developer trials pending. |
| 10 | Compatibility, version negotiation, upgrade documentation and exact distribution qualification | Baseline inventory underway: signed published archives differ from original soak installs in native metadata. Exact installation and post-tag source inventory retained. Offline archive/installed-file/worker/version/tamper closure qualifier and development source-stable installed receipts now available (5bcea86e; installed-sdk-harness-tests-02, installed-sdk-qualification-04, installed-sdk-qualification-milestone-01). These bind frozen c202df05 SDK/ea8f worker with 0.14 metadata and explicitly release_qualified false. Final current-candidate version/capability/feature/platform/distribution qualification pending. |

## First implementation sequence

1. Read `~/.hol-support/SAFETY.md`, applicable repository instructions and the
   complete release plan. Inspect current source, tools and tests without modifying
   other worktrees or historic evidence.
2. Inventory differences between published 0.14.0 and the branch base. Record the
   exact artifacts, interpreters and native binaries used by each new comparison.
3. Establish a bounded Node memory reproduction, add diagnostic timing/resource
   measurements, and distinguish SDK, runtime, allocator and harness hypotheses.
4. Implement lifecycle/cleanup improvements supported by that diagnosis, with
   Python/Node parity and meaningful failure-path tests.
5. Freeze the retrieval evaluation and profile durable update phases. Develop the
   opt-in ranking policy and choose the incremental storage design from evidence.
6. Complete all remaining work packages in dependency order, updating this record
   after coherent implementation milestones.
7. Freeze candidate runtime bytes, then run the complete qualification matrix and
   endurance studies. Preserve failures and rerun affected gates after changes.

## Required outcomes and constraints

All release-plan acceptance requirements apply. In particular:

- Preserve scope enforcement, exact citations/token budgets, source CAS, explicit
  expiry/revocation, fresh recovery epochs and uncertain mutation outcomes.
- Preserve legacy selector behavior by default. Negotiate new capabilities and
  reject unsupported combinations rather than silently weakening behavior.
- Do not claim a confirmed Node leak or a fix until diagnostic evidence supports
  the cause. Do not obtain a memory pass through periodic process replacement,
  forced garbage collection or omitted observations.
- Register workload, limits, statistical units and final held-out evaluation
  before candidate scoring. Baseline feasibility work cannot be used to tune
  against exposed final labels or erase failed candidate gates.
- Deliver the proposed substantive benefits: bounded long-running operation,
  at least ten percentage points of held-out retrieval-recall improvement at
  the defined budget, and at least 2x lower median durable acknowledgement with
  80% fewer application bytes written in the specified small-update fixtures.
  These remain targets until measured. Retain all associated tradeoff and safety
  gates from the full plan.
- Require full 72-hour uninterrupted studies and separate 24-hour recovery
  studies on the declared profiles. An elapsed-time requirement cannot be
  replaced by a shorter smoke run or pooled interrupted intervals.
- Keep external connectors, SSO, workflow scheduling and action authorization
  outside core CIGAR as specified in the plan. Honey remains optional.
- Preserve the original 0.14.0 release artifacts, evidence and all other projects.
  Keep synthetic data and local deterministic fixtures as the default.
- Use meaningful scoped checks during implementation; reserve isolated hosts for
  final performance and endurance. Do not compete with an active benchmark or
  soak on the same machine. Retain source/runtime hashes and raw evidence.
- Reversible implementation, local tooling, tests and branch-local commits are
  authorized by this goal. This request does not itself authorize live model
  spending, access to company data, billable cloud provisioning, merging main,
  or registry publication. Prepare concrete results before any external approval
  is needed, and continue independent work while an external gate is pending.

P2/deferred items are explicitly outside the mandatory release scope. Do not
expand that scope or drop a P0/P1 deliverable merely to simplify completion.

## Completion criteria

The goal is achieved only when all required implementation and qualification are
complete for the exact candidate; benefits are substantiated, compatibility and
migration checks pass, examples work from clean distributions, and the release
evidence index explains all claims and limitations. The branch must contain
reviewable changes and a clear release handoff. A draft PR may be prepared when
appropriate; merge/publication remains a separate action.

Record external infrastructure or evaluation dependencies explicitly. Pending
required platform, endurance or independent evaluation evidence means the goal
is still incomplete, even when local implementation passes. Keep the active
goal's status accurate across turns and compactions.

## Execution log

- Initialized the release branch from current upstream main and copied the full
  release plan with working references. No 0.15.0 runtime change or new
  qualification result is claimed by this initialization.
- First development milestone: Node actor samples RSS, V8 heap, external and
  ArrayBuffer bytes plus active resource counts and harness-retained objects.
  `benchmarks/node_memory.py` runs bounded diagnostics with explicit input hashes,
  no forced GC/profiling/replacement and streaming observations. The five-second
  `node-memory-cycle-smoke-01` run is a harness check only, not memory evidence.
- Added paired scoped context helpers and restricted-client per-call cancellation
  and deadlines. Cleanup preserves an application failure; unsuccessful cleanup
  is counted without retaining ticket/content. Python uses bounded polling for
  optional cancellation, without monitor threads; Node removes abort listeners.
  Dispatch uncertainty remains explicit and no retry is introduced.
- `baseline-inventory-01/inventory.json` retains a failed exact-file comparison:
  original soak installation native metadata differs from signed published
  archives. Published wheel SHA-256 `67db05c6cef91de2e6ce2f4049ac0a049af1c51720dec62b8be0aebc516e273f`
  and npm archive SHA-256 `1bf08c9e31e3f3841583a5ef34a2702e92182b4e02deb70c589e6869245a1ab7`
  are the new compatibility controls. Fresh extraction is the next action.
- Fresh signed-archive extraction `published-baseline-01` and
  `baseline-inventory-02` now match all 55 Python and 172 Node archive files.
  `lifecycle-tests-01` retains exact commands and raw output: 51 Python and 26
  Node broker tests passed against that worker, with TypeScript compile, Python
  lint/mypy and resource sampler verification. See the
  [development contract](context-sdk-0.15.0-lifecycle-development.md).
- Root independently implemented process-journal qualification reduction in
  96eb7fb2; see [its contract](context-sdk-0.15.0-endurance-evidence.md).
  Its 12 passing synthetic tests do not qualify a broker or an endurance run.
- This host has unrelated active VM/image-building work. Acceptance performance
  and endurance are reserved for dedicated hosts; only correctness tests and
  explicitly labeled low-cadence diagnostic harness checks have run here.
- Second SDK milestone: bounded lazy ordered map helpers retain/admit at most
  1–128 tasks and never retry; failure stops input consumption and drains started
  tasks. `lifecycle-tests-02` retains 53 Python and 28 Node passing correctness
  tests plus typed/lint checks. The original Node executable still matches the
  soak-registered SHA-256 exactly; no runtime upgrade is being confounded with
  the SDK diagnostic candidate.
- Native storage phase diagnostics compile with/without persistence; paired
  memory/durable SDK checks passed. Existing native persistence regression tests
  passed (9 parent tests; one intentionally ignored crash child invoked by its
  parent). `storage-phases-debug-01` records five updates after two warmups at
  100/1,000 documents. Full capture/encoding/hash cost grew with retained corpus;
  mutation remained similar. See the [row-store design rationale](../proposals/context-sdk-0.15.0-storage-design.md);
  the comparative spike and release storage gates remain pending.
- Memory harness now verifies its explicit host SDK import and binds complete
  source closures. Reconfiguration reuses the same host-authorized grant and
  checks outcomes, avoiding grant churn as a confounder. The original smoke's
  incomplete host identity remains attached to that prior diagnostic record.
- Root's optional PROV adapters committed as 00373335, with 34 Python/33 Node
  tests, independent parser/readback and types/lint passed. See the
  [PROV mapping contract](context-sdk-0.15.0-prov.md). These are local checks
  against the published worker, not new-distribution qualification.
- Source-row storage development milestone: explicit `InitRows` and
  `storage.sqlite-rows.v1`, protected SQLite schema 2 and atomic source/relation/
  receipt updates. Legacy options/store stay unchanged. `storage-rows-tests-01`
  retains full native and paired broker regression logs; row codec tests retain
  independent per-row expiry and epoch bounds, stale lineage and dangling owners.
  Unwind boundary injections establish transaction behavior, not process-kill or
  power-loss guarantees. Offline recovery tooling and document-granular updates
  remain required before qualification.
- `storage-layout-spike-01` independently replays bounded keyed-row and
  four-entry delta-log layouts using a clearly labeled synthetic stand-in codec.
  `storage-rows-debug-01` records native 100/1,000-document phase observations;
  affected-source serialization stays small in this small-source fixture, while
  sync retains material fixed cost. Neither study is a passed release speed,
  physical-write or full 1% update gate.

- Receipt reconciliation local milestone: source-receipts-native-03 binds normalized intent, bounded receipt persistence, monotonic lifetime, journal pressure and actual owner kills at four commit boundaries. source-receipts-sdk-02 binds paired APIs and hostile-proof refusal against candidate worker ea8f263cd84176d3fadca0f8e3d887626af1c9acb309154950db53ac70da06f0. Earlier compile/lint failures and receipts remain retained. These establish local correctness only; unknown outcomes never trigger mutation retries or revision-based success inference.

- Explicit-input ingestion helper receipt ingestion-helpers-tests-03 passes seven paired test/types/lint commands with stable non-example SDK closure and candidate/published worker hashes. Prior receipt02 passed checks but detected independently edited unimported reference-app example; retained as source-unstable. No filesystem/network acquisition or authorization is implicit in preparation.

- Pressure/doctor local milestone binds native reservation denials/high-water/release, aggregate read-only queue/retention privacy and closed host-only wire authority. pressure-native-tests-03 retains full 66 core tests, worker26 passing/1 intentionally ignored crash helper (its parent executes kills), strict lint, worker build and broker-only feature check. pressure-sdk-tests-02 passes nine source-stable checks including non-spawning doctor and unknown-response semantics. Counters describe logical quota accounting rather than heap/RSS; overhead/platform/endurance/final-byte qualification remains mandatory.

- Durable producer checkpoint retains closed seeded development plans, frozen actors and content-free failure dispositions; actual own synthetic text/citations are retained for independent replay. Published baseline bytes are never estimated from database size or substituted with a post-tag worker. Required matched acceptance/performance, maintenance/pressure/state/physical-write/platform and final-byte gates remain incomplete.

- Node retention comparison checkpoint: node-memory-comparison-tests-01 binds six passing units/lint/types and frozen comparison plan SHA256 2b4a6223a2fdfa2154e47fe4760dd9d6fdc46c338ed4f45fef600d543deae239/result SHA256 1a60caf3e9df0576f32a87a954e116e8022f77bcb85ce0d1a3671ed113f9b306. Common hot-loop reservation is an observation; no leak cause, long-term bound or release gate is declared achieved.

- Natural-GC Node diagnostic checkpoint: comparison02 authoritative session63463 exit0; all six treatments pass complete journal audit with stable inputs. Plan/result hashes and natural-GC interpretation are retained in the Node retention guide. No forced GC/heap flags/snapshots, source fix, historical root cause, long-term bound or release gate is inferred.

- Same-process cooldown diagnostic retains exact registered phase/call timings and complete no-resumed-traffic/GC/resource/hash replay. Both SDKs reclaim RSS naturally in this synthetic workload. Historical growth cause, memory bounds and final artifact/endurance/platform qualification remain unresolved; no guessed production fix.

- Storage correctness checkpoint9c782f21 corrects the declared SQLite profile to EXTRA/fullfsync on, preserving prior FULL-labeled artifacts under explicit erratum. store-journal-tests-04 passes55 checks; native01 verifies four actual three-record rolling journals seq15/anchor12→16/anchor13 with closed-state/recovery/refusal witnesses. This is pruning correctness, not timed maintenance or physical reclamation.
- Capacity checkpoint343ffaef:29 source-bound checks and8 native checkpoint/page-bound cases preserve lastACK after Transport/dispatched:null and recover with fresh epochs. Page-bound ACK counts17 reference/11 current at24×4096bytes describe capacity only; checkpoint ACK1 each. Sixteen families gone and independent before/after decode receipts retained. Posthoc audit01 KeyError corrected in02; no separately copied beforeDB bytes. Actual disk pressure, physical durability, matched latency/write accounting and final qualification remain pending.
- VM cooldown checkpoint: plan36f2ad258fe933fcba0f25eeb3634905d1a2341597be1503ec7fda464b0992cc/result24401f1768545a307c6318c8d27ea01d2f288eb5aaf66bdeefbfddf856b83cb8; all primary/OS/raw-stderr projections pass. No OS-category attribution or historical cause claim.

- Storage checkpoint40df9357 fixes demonstrated journal-anchor rewind when increasing retained journal bounds: verified anchor remains monotonic and updates only after committed transaction in both codecs. nativeanchor-tests02 passes70core/26worker(twoignored),Clippy/build/broker-only with stable sources; offline dependency-index miss01 retained. maintenance-native02 validates4restores/2migrations/6freshowners/16strictrefusals and fullstate equality/original preservation; all4native01 JournalSequence failures retained. SDK-free postaudit01 redecodes14stores (16duringstudy),36familiesgone. Activation uses fixed candidate fbaa worker for BOTH codecs (signed SDK for checkpoint), not signed-native success. FiniteTTL/grants/crash/powerloss/performance/all-platform/final archive gates remain pending.
