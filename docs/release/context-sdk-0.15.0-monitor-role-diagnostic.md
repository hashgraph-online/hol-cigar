# Original monitor work gate and recorded replay

Current shared checks05 passes all 186 ordinary cases, including all eight monitor
cases, on the explicitly pinned native ARM64 Node 24.19.0 runtime. Original
`47ebee/session90260` ended `04cdfd`, exit 0. ROOT audit `48a1f6`, SHA256
`3eb6235bc7279bde7efa28defc42ed2649fb0437d57bb88ebcd22af9e89f78c7`, verifies
1,670 inputs, eight original terminals/logs, 43 fixture pairs, 18 raw verifier
streams, five postmortems and 166 witnessed PIDs absent. The original admission
and cleanup bounds remain. See [actor guide](context-sdk-0.15.0-actor-role-diagnostic.md)
for runtime/body provenance and separate pre-work disposal semantics. The failed
checks04 below remains retained; its verdict is not rewritten by this new run.
Full acceptance, nested launchers and release qualification remain pending.

Development status: proposal01, correction04 and postmortem08 are applied. All
eight monitor cases pass in checks04. The full 183-case run remains FAILED:
180 passed, with one failure and two errors caused by three actor admission
deadlines before the intended actor work. Original `938655/session13886` ended
`2aaca7`, exit 1. Independent ROOT audit `846237` verifies 1,665 input bindings,
eight original command terminals/logs, 43 original fixture cases, 16 raw verifier
streams, five postmortem receipts and 150 witnessed PIDs absent. Audit SHA256:
`b097b55b50c1b643524a03283ff2375bde6b60b53766f6f9573a79881a9366ec`.
Its monitor-only pass leaves the overall failed verdict intact. Full acceptance
remains unavailable.

Preserve checks01 (739 typing errors in seven legacy test-only helpers), checks02
(180/181 passed; ordinary monitor JSON rejected by signed parser), checks03
(181/183 passed; two monitor admissions refused before intended work), and
unexecuted correction proposals02/03/05/06/07. Checks02/03 failure audits preserve
all source pins and original terminals; neither is a qualification pass. The first
checks04 partial auditor also failed because it looked for a success-only producer
field. Its corrected reader uses the separately retained ordinary test result;
runtime and test bytes are unchanged.

The release-study controller supports a closed
`cigar.signed-resource-diagnostic.v1` registration through
`run_execution(..., resource_gate=RootOwnedActorGateLedger)`. ROOT supplies the
registration, issuer/runtime pins, five independently admitted prerequisite pins
and persistent case/role/ordinal/nonce ledger. Each attempted role stays consumed
across issuer windows. New role-window records use v2; archived actor-only v1
records retain their original replay rules.

The actual `ResourceClient` launches its original Python monitor with
`--signed-monitor`, then observes and authorizes that original child under one
five-second startup deadline. The monitor imports its trusted program and waits
for the exact release byte plus EOF before collecting identities, creating its
sample journal or publishing readiness. ROOT retains the actual issuer/verifier
observations and proof before releasing input. The caller checks the same deadline
before release and after readiness. Harmless test prerequisites are synthetic
interface fixtures; real host, volume, isolation and archive-origin admissions
remain required for acceptance.

Original startup failure and unexpected post-start close failure both retain
failure outcomes. The controller always attempts cleanup of its reserved original
monitor handle, waits under the existing separate five-second cleanup limit,
disposes streams and records any cleanup error. A completed cleanup does not turn
failed work into success. Full-study actor children still use their existing
guardian ownership paths.

A separate bounded postmortem records the original cause, actual elapsed
timestamps, newly created issuer window, sticky attempted-role count and original
issuer cleanup. Existing verifier failures retain their exact bounded stdout,
stderr and receipt pins in private files. This diagnostic phase has its own
five-second write bound and cannot renew admission, publish a replacement role
proof or release input. A replay denied before a new issuer window records a null
window, preserving the distinction from a prior successful invocation.

Independent reduction joins the ROOT-bound ledger, original monitor and ROOT
parent identities, registered command, config, readiness, cleanup/terminal and
verification-before-input chronology. A separate immutable Node capsule verifies
the archived signature at the retained original verification time. Signed records
keep their closed canonical decoder. Ordinary config/result JSON uses a separate
bounded decoder after the same private-file ownership/mode, file identity, body
hash, pin and original-deadline checks. Duplicate keys and nonfinite constants are
rejected. The signed decoder still refuses ordinary role-key records.

Eight cases cover admitted work and independent signature replay, actual crypto
rejection before monitor work, sticky cross-window replay, actual post-admission
exit 1, withheld expired input, malformed release, unexpected close with original
reaping, and the ordinary/signed parser boundary with pinned-file tampering.

Next integration requires a ROOT-owned admission transport. Python/Node protocol
launchers, native broker initialization and compactor release already have useful
input gates, but the full-case call sites run inside actors. Actor requests may
identify candidate children; ROOT must independently validate their original
parent, registered role/ordinal/argv/runtime and prerequisites. Authority, signing
keys and the enrollment ledger stay with ROOT. All eight roles per registered 256
case, actual prerequisites and complete numerical/platform/endurance/final artifact
qualification remain required. Diagnostic reductions retain all acceptance flags
as false and report their missing roles.
