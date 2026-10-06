# Offline store command development contract

Python and Node add the separate `cigar-store` entry point for explicit
`verify`, `backup`, `restore` and `migrate-to-rows` operations. The packaged
[broker guide](../../sdk/LOCAL_BROKER_GUIDE.md#offline-store-maintenance-015-development-candidate)
contains complete operator commands, activation and reconciliation instructions.
Existing `cigar-context doctor` and `demo` behavior remains unchanged.

The wrapper uses the existing trusted-worker resolver and native maintenance
protocol. It validates operation-specific arguments before launch, sends one
bounded UTF-8 request without a shell, filters the worker environment, and retains
at most 64 KiB of stdout. Stderr has the same acceptance bound and is never echoed.
The total worker deadline includes process startup; it is followed by at most
one second of cleanup. Success requires process completion and the exact native
schema, format, digest, boolean dispositions and activation policy. Duplicate
members, trailing output, numeric booleans and substituted formats fail closed.

Known native refusals preserve `source_modified: false` while still requiring
output reconciliation. A post-launch timeout, malformed response, failed exit or
output overflow retains uncertainty: source modification is unproven and an
output may exist. No failure causes a retry, output removal or automatic
activation. Cleanup status is explicit. Bundled bytes are checked on each launch;
an explicit worker override remains trusted host input. This does not sandbox a
host-selected hostile executable or its descendants.

## Source-bound evidence

`store-cli-tests-03` passes 28 Python and 13 Node schema/fault tests, Ruff, strict
Mypy and complete TypeScript compilation. Each runtime explicitly skips its two
native controls in this static/fault phase; these skips do not establish native
qualification. Fault markers confirm that timeout and transport fixtures reached
their intended action, rather than counting interpreter startup as a triggered
fault. Known-failure dispatch counters prove one invocation. The synthetic
environment marker is absent in the worker.

`store-cli-native-harness-01` freezes all 58 Python package files, all 85
TypeScript source files, emitted Node code and exact Python test source. It uses
the explicit fixed development worker
`fbaa3e1768dd843e305c1c50b9a079c7af21f1a0a29ba08989a2fa2614b9744d`.
`store-cli-native-01` passes all four actual runtime/format controls with zero
skips on macOS ARM64. Both runtimes verify, back up and restore each format;
both also migrate the checkpoint backup into rows. Python additionally checks
that an active owner prevents backup and creates no destination.

Each fixture applies an actual checked source delta and a no-op commit under a
three-record journal limit. Same-format restoration returns the identical
historical admitted receipt while current source authority has a fresh epoch.
The old checked intent is refused with `Conflict`. Migration returns `unknown`
for the absent proof and also refuses the old intent; nothing retries it.
Complete source provenance/version and original/backup database bytes are checked.

`store-cli-native-audit-02` independently decodes all 14 closed original, backup,
restored and migrated databases, including exact Unicode/CRLF text and line 11,
version 2, full provenance, relationships, complete journal chains and root hashes.
All permanent evidence matches
`6dbbee29a0160573851a443869822948783fec745f099130dccf75f274638e75`.
It verifies eight retained-proof identity comparisons, four actual pruned source
journals, four monotonic restored anchors, and two migrations without old proof.
Restores grow the retained suffix from sequence 4/anchor 1/three records to
sequence 5/anchor 1/four records under the larger default allowance.

Evidence lives in the external development directory. Native result SHA-256:
`1c66ff2f2e638907e157cdc7aa267c6ebc8c60f00942b356fbb34da1f0c0259c`.
Independent audit result SHA-256:
`5f21c268dfa3dedce29d7eae92d36489fb63d4a50dbe4056b59756e06c4751c5`.
Failed static attempts 01/02 remain retained: test formatting, an overly short
fault-fixture startup deadline, conflicting compiler flags, and Node fixtures
printing inspected objects instead of JSON. Audit attempt 01 failed before
reading a database because its save helper import was wrong; it is also retained.
These failures are not passed controls.

This is source/emitted-code correctness evidence. It does not qualify installed
final wheels or npm archives, all platforms, storage fault/power-loss durability,
authenticated manifests, performance benefits or endurance. Required final
artifact and release gates remain open; release/durability/performance flags are
false. Development version metadata remains 0.14 until the final 0.15 freeze.
