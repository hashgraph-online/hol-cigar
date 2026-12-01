# CIGAR 0.15.0 candidate release notes

Status: unreleased development candidate. Local SDK and native core source
identities are 0.15.0. Fresh Darwin ARM64 development packages with a 0.15.0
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

The candidate adds the following capabilities:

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

Local source and development-package checks are recorded in the
[execution tracker](context-sdk-0.15.0-execution.md). Current evidence does not
establish the planned memory bound, retrieval gain, durable-update performance
gain, final seven-target artifact qualification, or required uninterrupted and
recovery endurance. The unfamiliar-developer trial is waived by the maintainer
for this release; automated clean-install application checks remain required.

Before shipping, freeze the 0.15.0 package/native/runtime identities and verify
the complete [release plan](../proposals/context-sdk-0.15.0-release-plan.md)
against those exact bytes. Replace this candidate status with the independently
verified measurements and supported-platform matrix only after those gates
pass. Preserve signed 0.14.0 controls and every failed qualification attempt.
