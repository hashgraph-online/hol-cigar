# CIGAR 0.15.0 Context SDK

## Distribution scope and limitations

The December 29, 2026 decision limits 0.15.0 qualification to the installed
Context SDK distribution. Assembly requires two matching builds of all eleven
archives, seven platforms at both runtime settings, installed permission and
provenance checks, three example workflows, coverage, legacy compatibility,
dependency inventories and an advisory check. The generated measurements at
the end of the assembled notes identify the tested source and configurations.
Check the signed manifest and public readback before relying on a published
artifact. A branch build alone is unsigned.

The release defers twelve additional studies or independent reviews. The
manifest lists them under `qualification_scope.deferred_feature_checks`.
They remain unverified. In particular, the release makes no claim of

- sustained 72-hour operation, a memory plateau, the separate 24-hour
  recovery schedule, Windows sustained load and storage faults, or an
  independent audit of clocks and process lifetimes
- faster calls or lower memory use than 0.14.0, fairness under overload,
  cheaper durable writes, complete acknowledged recovery, or telemetry
  overhead below 5% during normal operation and exporter outages
- better retrieval or task outcomes on unseen data, independent study
  registration, or complete independent replay of API authority, source
  changes and withdrawal across the proposed workload matrix.

Verify permissions, backups and recovery against your workload before
deployment. The earlier unfamiliar-developer trial exception remains separate.

## Runtime support

SDK and native core source identities are 0.15.0. Darwin ARM64 development packages with a 0.15.0
worker pass offline installation, six reference-app journeys and four maintenance
cases; see [installed development evidence](context-sdk-0.15.0-installed-development.md).
Those development measurements used earlier builds. The signed 0.14.2 source
supplies the exact ordinary tokenizer, aggregate selection limits and atomic
owner-bound ticket consumption in this candidate. The SDK runtime contract is
Python 3.14 and Node ESM >=24.22.1 <25. See the [comparison findings and CHECK-001 evidence](context-sdk-0.15.0-comparison-reconciliation.md).

CIGAR remains an Apache-2.0 local context graph and scoped broker. Python and
Node clients expose context compilation, citations and durable graph workflows.
Employee identity, connector permissions and external action approval remain
the responsibility of the application or deployment using CIGAR. Honey is
optional.

## Offline installation from the distribution archives

Start in an empty consumer directory, outside the source checkout. Stage the
target's 0.15.0 wheel, a compatible protobuf wheel, `hol-org-cigar-0.15.0.tgz`
and `bufbuild-protobuf-2.12.1.tgz` in `archives/`. Use the hashes for your
target from the CI comparison and the dependency inventory for your runtime.
The wheel includes the worker for its platform. The full npm archive includes
the workers for all declared platforms.

Use CPython 3.14 on macOS or Linux.

```sh
python3.14 -m venv .venv
.venv/bin/python -m pip install --no-index --only-binary=:all: --find-links=archives hol-cigar==0.15.0
.venv/bin/cigar-context doctor --json
```

On Windows x64, run these commands in PowerShell with CPython 3.14 installed.

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --no-index --only-binary=:all: --find-links=archives hol-cigar==0.15.0
.\.venv\Scripts\cigar-context.exe doctor --json
```

Use Node 24.22.1 or a supported later 24.x patch.

```sh
npm install --offline --ignore-scripts --no-audit --no-fund ./archives/bufbuild-protobuf-2.12.1.tgz ./archives/hol-org-cigar-0.15.0.tgz
./node_modules/.bin/cigar-context doctor --json
```

In PowerShell, run the same npm install command with `npm.cmd` and invoke
`.\node_modules\.bin\cigar-context.cmd doctor --json`.

Each doctor report should return `status: ready` and `compile_verified: true`.
The CI workflow defines seven targets and two runtime cohorts. Check that its
receipts identify the same commit, Git tree, source archive and SDK contract
as the packages being installed.

## Observed macOS ARM64 limits

The two installation recipes ran in empty consumer directories with network access
denied on CPython 3.14.0 and 3.14.7 with Node 24.22.1. Each doctor compiled a
24-token snapshot. In the 172-case offline workload, 155 requests produced
snapshots of 0–204 rendered tokens and 17 returned expected refusals. The wheel,
source install and Node package each matched the native oracle on every case, for
516 comparisons per runtime cohort. These figures describe the fixture workload
on the single-target development packages built from
[`22b4c273`](https://github.com/hashgraph-online/hol-cigar/commit/22b4c2738f28672d7b86765ebb300731340e27bd).

After all 14 offline cells pass, CI writes `context-verified-package-evidence` with the source-bound comparison,
the platform/runtime matrix, CycloneDX and SPDX inventories, the independently parsed PROV
results, and these notes with observed token ranges for the fixture workload.

## Changes in 0.15.0

The SDK adds the following capabilities.

- Opt-in rank-preserving context selection, dependency-aware budget preflight
  and authorized selection diagnostics. Legacy selection remains the default.
  See [retrieval tools](context-sdk-0.15.0-retrieval-tools.md).
- Opt-in incremental row storage, explicit migration, bounded backup/restore
  and store verification commands. Restored stores receive fresh authority
  epochs; callers must regrant access. See [store CLI](context-sdk-0.15.0-store-cli.md)
  and [restore authority](context-sdk-0.15.0-restore-authority.md).
- Revision-checked source deltas and reconciliation receipts for incremental
  ingestion. See [source deltas](context-sdk-0.15.0-source-deltas.md).
- Paired client lifecycle helpers, cancellation/deadline handling, bounded
  request encoding and explicit unknown outcomes after uncertain writes.
  See [lifecycle races](context-sdk-0.15.0-lifecycle-races.md) and
  [request encoding](context-sdk-0.15.0-request-encoding.md).
- Content-free diagnostics and optional telemetry adapters. See
  [telemetry](context-sdk-0.15.0-telemetry.md).
- Modular PROV-O/Turtle serialization and a documented PROV-JSON profile,
  preserving the caller's authorization scope. See
  [PROV adapters](context-sdk-0.15.0-prov.md).
- Paired document-assistant, issue-memory and three-broker/six-agent examples.
  See [reference applications](context-sdk-0.15.0-reference-apps.md).

The [execution tracker](context-sdk-0.15.0-execution.md) records development
checks. The [release plan](../proposals/context-sdk-0.15.0-release-plan.md)
keeps the original study targets and the separate distribution decision.
