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
| 01 | Diagnose Node RSS growth; correct demonstrated retention problems and qualify bounded operation | Pending |
| 02 | Separate 72-hour uninterrupted and 24-hour recovery studies; Linux/macOS endurance and explicit Windows/platform coverage | Pending |
| 03 | Scoped context lifetime helpers, cancellation/deadline semantics and bounded overload handling in Python and Node | Pending |
| 04 | Opt-in rank-preserving selection and budget diagnostics with independently measured held-out benefit | Pending |
| 05 | Incremental durable storage, explicit migration and verified backup/restore tooling | Pending |
| 06 | Revision-checked source deltas, reconciliation receipts and ingestion/freshness recipes | Pending |
| 07 | Bounded content-free diagnostics, doctor improvements and optional OpenTelemetry adapter | Pending |
| 08 | Modular PROV-O/Turtle and documented JSON interoperability with authorization/redaction tests | Pending |
| 09 | Three working reference applications, paired SDK examples and independent task evaluation | Pending |
| 10 | Compatibility, version negotiation, upgrade documentation and exact distribution qualification | Pending |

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
