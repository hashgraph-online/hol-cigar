# Client lifecycle race development evidence

## Current installed 0.15.0 verification

The current unsigned Darwin ARM64 packages, with bundled worker SHA256
`78dfab1197e245f1cc4b5f049abd51968800ccbddf9249aee183de3117117fd2`,
pass all nine Python and eight Node lifecycle cases, plus 20 Python and 17 Node
capability-admission cases and the Node package-origin check. Four actual
bundled-worker known-outcome cases preserve decoded success/refusal across host
shutdown. The complete maintained test bodies remain unchanged; other declared
cases use synthetic peers and explicit private instrumentation.

Actual result: `mac-current-installed-lifecycle-root01/result.json` on
BlackThread_4, SHA256
`4deef917e7340e88128f66cd73fad26b97a864a420b7b618b49ec3fe6f5f216d`.
Separate Root review `mac-current-installed-lifecycle-root-review01.json`,
SHA256 `260bbb9040296777276f9359feec35ea1e3c652f116c2686f8f1a38a488b59c6`,
joins all 5,356 input/output/log pins and five command terminals. All original
bounds remain. These tests establish the covered installed behavior on this
platform; full lifecycle/overload, platform and endurance release gates remain.

## Earlier implementation evidence

This checkpoint fixes SDK shutdown and authentication-boundary races. It is
source-level correctness evidence on Darwin ARM64 with development 0.14.0
metadata, Python 3.14 and Node 24. It does not qualify final 0.15 distributions,
other platforms, resource overhead or endurance. The previously qualified b6
installed archives contain the older SDK runtime and remain immutable.

## Transfer and shutdown behavior

Both host transports retain the public `Closed` error code while carrying a
private transfer witness into the broker facade. A call closed before its I/O
owner starts transfer reports `dispatched:false`. Once a write attempt is
permitted, concurrent close reports `dispatched:null`: closing a worker does not
prove that its mutation was rolled back. No operation is automatically retried.
Node synchronous `stdin.write` failure likewise reports `Transport/null` after
the attempted write rather than treating an ordinary thrown error as proof of no
dispatch.

Python synchronizes transfer permission and close using a short state lock,
without holding that lock during buffered I/O. Close wakes an admitted response
waiter instead of leaving it blocked until the request deadline. An already
queued completed reply wins over close. Independently tested decoded native
success and `Conflict/true` also survive shutdown before the public caller sees
them. Subsequent calls report `Closed/false`. Existing tuple-shaped jobs, fork
guards and retryable process cleanup remain compatible.

Restricted clients check cancellation and the remaining total deadline after
authentication, before marking command transfer started. Abort or expiry at that
boundary therefore reports `Cancelled/false` or `Timeout/false`, with zero
command-frame write attempts and a released admission slot. Existing hostile-peer
tests cover stalled authentication, cancellation after dispatch and lost replies;
these uncertain outcomes remain unknown rather than evidence of no mutation.

Scoped helpers continue forwarding compile options while using their own bounded,
uncancelled ticket-cleanup deadline. Cleanup failure is counted separately and
does not replace the original application exception. The new tests specifically
cancel during the body and check cleanup options and exception identity.

The host queue policies are unchanged: Python's timeout includes acquiring its
serialization lock; Node starts a host-call timer when queued work becomes the
active transfer. Restricted clients retain their existing total-call deadlines
and bounded admission. This checkpoint does not claim identical host queue timing
policies or grant new cancellation authority.

## Retained baseline and final checks

Evidence is under `CIGAR/releases/cigar-0.15.0-development`:

| Study | Actual result and scope |
| --- | --- |
| `client-lifecycle-baseline-source-01` | Four exact cd49 Git bodies captured after initial edits, before baseline execution; not described as a pre-mutation capture. |
| `client-lifecycle-baseline-probes-01` | Failed as expected. Three Python cases fail: a pre-transfer waiter remains blocked, active close returns the older `Transport/null`, and expired authentication reports `Timeout/null`. A public Node broker sends one independently observed `replace_source` frame, then incorrectly reports `Closed/false` on close. Baseline TS compilation succeeds. |
| `client-lifecycle-source-checks-01` | Seven Python and six Node synthetic cases, strict mypy and full TS compilation pass; Ruff fails eight style/unused-variable diagnostics. The initial Python authentication tests placed the send assertion inside the raises block, so that assertion was skipped. Final tests move it outside and use a mocked monotonic clock for expiry. This attempt remains failed. |
| `client-lifecycle-source-checks-02` | All seven commands pass: Ruff check/format, seven Python and six Node synthetic cases, strict mypy, full external TS compilation, and the same public Node frame probe retargeted only to current emitted code. The probe reports `Closed/null`, one frame and no retry. All 209 input bindings remain stable. |
| `client-lifecycle-native-regressions-01` | The unchanged standalone stalled-worker fixture compiles with Rust 1.92. Selected existing and new SDK/root checks pass: 96 Python and 44 Node tests, zero skips. All three commands exit zero, both test stderr logs are empty and all 580 source/tool/emitted/worker input bindings remain stable. |
| `client-lifecycle-root-audit-01` | Independent read-only replay passes: four original Git bodies, 109 baseline, 209 current and 580 native input bindings; 13 exact command/log records; 96/44 test counts; the public one-frame/no-retry transition from false to unknown. No test rerun. |

The real-worker checks use immutable candidate worker
`fbaa3e1768dd843e305c1c50b9a079c7af21f1a0a29ba08989a2fa2614b9744d`.
Only the unchanged standalone stalled-worker fixture is compiled; the production
native source and binary are unchanged. The actual native runner session 94785
terminates with exit zero. Child PIDs, exact argv, raw stdout/stderr, exits and log
hashes are retained in the result; `execution-observer.json` binds the returned
tool session. Synthetic process barriers prove transfer classification, not
whether a real mutation committed. The independent native checks preserve known
decoded outcomes. Neither mechanism establishes physical rollback or durability.

Final receipt SHA-256 values:

- Baseline failed result: `0267f8a7e8d286b6115f14b4cd72c69e2e3402b95a5611a7e1c75eb9afcfa473`.
- Initial failed check result: `0da7c7c8d51ffc5bc34648821bb4ae2ea4f14533270e8cce827349fd6f23330d`.
- Current source checks: `14f1546ad8d3bac2adca0ed34f00d0ad490f4aa9521ef5d0540c68e23e323f5f`.
- Native regressions: `61b9043dd692b07d64fc4644685f0811eab3108d81e2d5459fab61e347e45bd7`.
- Independent audit: `6e706ad9a6a671061d5fd7468bbf4a248c3877a0bfe4e0ddaa788e8e3d07066c`.

Updated installed-artifact replay, final supported-platform compatibility,
overhead, uninterrupted/recovery endurance and every other mandatory release-plan
gate remain pending. These source changes do not transfer prior b6 archive
qualification to new bytes, explain historical Node RSS growth, or waive any of
the ten work packages.
