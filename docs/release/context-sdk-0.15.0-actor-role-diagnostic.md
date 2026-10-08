# Connected original actor diagnostic

Current shared regression: checks05 passes all 186 ordinary HOST cases, including
the actor, monitor and three new pre-work disposal cases. Original
`47ebee/session90260` ended `04cdfd`, exit 0. ROOT audit `48a1f6` verifies 1,670
input bindings, eight original terminals/logs, 43 original fixture pairs, 18 raw
verifier streams and 166 witnessed PIDs absent. Audit SHA256:
`3eb6235bc7279bde7efa28defc42ed2649fb0437d57bb88ebcd22af9e89f78c7`.
Exact plan SHA256:
`1ab4a2119c5f659838045390a0391d8e5955119a1cf7288d6e439d208c8d1f42`.
Strict typing still covers all 28 runtime imports plus four checked helpers.

This check uses an explicitly pinned ARM64 Node 24.19.0 runtime: 121,306,800 bytes,
SHA256 `be9d3ef06b5e767a6f8e55a20a0ea1fc656bb494d0ceed94c1363c119a87a481`.
It is byte-for-byte the ARM64 slice of the existing 244,989,616-byte universal
runtime, at offset 123,682,816; it adds no runtime code. The preparation retains
source/tool/helper hashes, the original lipo/version terminals and the exact
slice proof in `node-arm64-runtime-01`. The original universal executable is
unchanged. This is a runtime variant, not a fix to or qualification of that
universal runtime. Strict code-signature verification of the original runtime
failed; body identity and synthetic diagnostics do not establish publisher trust.
No Node binary is added to the source repository or SDK distributions.

Actual timing diagnostic02 failed before input with `ValueError:InventoryDeadline`
after 5.012 seconds. Its 118 full-file hash calls used 4.497 seconds wall and
4.490 seconds of the calling thread's CPU. Diagnostic03 on the same source with
the native slice completed work and cleanup in 3.267 seconds; 125 hash calls used
2.785 seconds wall and 2.781 seconds of thread CPU. All fresh full-byte, path,
inode, birth and argv checks and the original five-second admission/cleanup
limits remain. ROOT timing audit `cd09dc`, SHA256
`f61ed070147508622443463362a2fcb4ecfb9d19df49110ffe5d73d50229ac7a`, verifies
1,665 original inputs, both original receipts and 11 witnessed PIDs absent.
Inclusive stage times overlap; do not sum them. These single diagnostics do not
establish the cause of historical failures or satisfy performance release gates.

The optional `pre_work_disposal` receipt describes physical disposal only after
a failed opt-in admission, with no input release and no IO thread start ever
attempted. It records original reserved-group signaling/reaping and closed pipes
and output files. Unread pipe output remains unqualified. Existing `complete`
and `cleanup_complete` remain false for these failed cases. Actual refusal and
malformed-proof tests exercise this separate receipt; an opt-in `Thread.start`
failure proves an attempted start cannot qualify it, even when zero thread
identities were observed. The old partial-thread and ungated failure contracts
are unchanged. Proposal03 was applied after exact guards (`9b06f4`); proposals01
and02 remain unexecuted. No prior failed receipt was rewritten.

All acceptance flags remain false. ROOT-authenticated nested protocol/native/
compactor transport and independently admitted prerequisites, the full 256-case
study, numerical, platform, endurance and final artifact qualification are still
required. The checkpoints below retain historical source scope and failures.

Development status: proposal 03 was applied, then correction 05 (04 remains
unexecuted). The actual controller and reducer diagnostic branches are connected;
full acceptance is disabled. Strict typing of the actual 32-source import closure
and four Node syntax checks pass. Fresh checks05 passed all 138 ordinary cases
with zero failures, errors, skips or unraisable errors. Original
`c62e56/session16282` ended `26efe1`, exit 0. Independent ROOT audit `5f1e5a`
verifies 1,653 input bindings, eight original terminals/logs, 35 fixture cases,
14 retained raw verifier streams, work-release chronology and 114 witnessed PIDs
absent. Audit SHA256 is
`33b7ce523254272bb5599e0fbdf4f02a6ffc5a5418c4a54ac861aaa6e5bbe858`.
This qualifies local diagnostic correctness, not full-study or release acceptance.

The later shared monitor integration checks04 ran 183 cases and remains FAILED
because three actor admission cases reached their original five-second bound
before intended work. Its original cleanup verdicts remain false. See the current
[handoff](context-sdk-0.15.0-bot-handoff.md) and
[monitor guide](context-sdk-0.15.0-monitor-role-diagnostic.md) for exact source scope
and retained evidence. The earlier 138-case pass is a historical source checkpoint;
it did not qualify that later failed regression. The current 186-case pass above
uses a separately pinned native runtime; it preserves checks04's failed verdict.

Checks01–04 remain failed and retained: typing errors, fixture serialization
errors and admission deadlines were separately observed. The unchanged runtime
passed an isolated timing diagnostic with a 3.684-second admission before checks05.
Its measured executable hashing costs do not establish the cause of earlier
timeouts. No timeout extension, executable hash cache or retry was added.
The first checks05 auditor also remains failed: its same-line test-output
assumption rejected two interleaved ownership diagnostics. The corrected reader
validated the same original logs and source bytes.

The explicit `run_execution(..., actor_gate=RootOwnedActorGateLedger)` route consumes a closed `cigar.signed-actor-diagnostic.v1` registration. It uses the real existing `run_actor` guardian and original actor handle. The payload writer is held until the guardian birth is read/validated and ROOT's signed live role proof is retained. Bootstrap code has already started; this is an input/work-release gate, not a claim that process execution is suspended. The harmless fixture actors do no work until receiving that input.

The optional gate leaves the default launcher unchanged. A single original five-second work-release deadline is passed through source hashing, lineage, issuer setup/enrollment/issuance, independent prerequisite verification and immutable-capsule verification. Inventory's integer timeout contract stays unchanged: the separate original_deadline parameter carries the tighter bound. If any stage fails or expires, the payload is never sent; the original guardian cleanup runs. No fallback, retry, respawn, gate extension or inferred successful work occurs.

Controller-owned ActorGateLedger consumes case/actor/ordinal and nonce before opening each separately scoped issuer window and never resets these across windows. The issuer's key is in memory, ROOT owns the enrollment pipes, the issuer exits/reaps before input release, and its original observation/terminal remains in the retained public record. Every record joins registration, policy/public SPKI pins, actual request/signature, live verifier original receipt, verification clocks and prerequisite records. The ledger has an ordered previous-record SHA chain; ROOT supplies its independently bound snapshot to reduction, separately from actor result fields. A failed window remains failed.

`reduce_controller` has a distinct diagnostic branch. It reloads the ROOT-pinned ledger and actual ownership, reconstructs uniqueness/chain, joins original actor/guardian/issuer/verifier identities and original verification-before-work-release chronology, rechecks independently pinned prerequisite bodies/evidence, and invokes a separate immutable Node recorded-signature capsule. That capsule verifies the real signature at the independently retained original verification time. It does not assert an expired provider is currently alive or reuse an observation-only boolean as acceptance. Current OS/runtime trust assumptions and ROOT-owned immutable source assumptions still apply. The archived proof is not a signature over the system clock, loaded machine image, physical isolation or publisher authenticity.

The diagnostic result and reduction explicitly keep acceptance_authenticated, numeric_acceptance and release_qualified false and report seven missing role categories plus the incomplete256-case study. Existing study profiles still use their old unavailable defaults, numerical rules, source/runtime admission,300s actor,60/30 compactor and5s readiness/control/gap bounds. No SDK or native work is added by this proposal.

Five meaningful HOST cases exercise real controller/guardian/actor/issuer/verifier/reducer execution: admitted input produces a work marker and independently verified archived proof; a corrupted real signature prevents input/work; a second original window for the same case/role is refused; archived signature tampering is rejected by independent crypto; and missing ROOT prerequisites/default profile remain unavailable. Fixture independent-admission records are explicitly synthetic interface fixtures, not factual host or publisher admission.

Two further boundary cases cover expired publication before file creation and a
delayed original input writer that must not release work after the admission
deadline. The gate deadline begins before spawning, is passed through executable
hashing, lineage, inventory, issuer and verifier operations, and is checked again
before the writer's first write. Synchronous OS calls are not universally
preemptible; an elapsed deadline cannot be renewed or authorize input. Cleanup
has its separate original five-second bound. Guardian errors remain explicit
failure records under the existing ownership API; the diagnostic controller
returns `completed: false`. Tests capture the actual original verifier failure
without replacing cryptographic verification. Recorded tamper tests separately
bind the changed ownership result so earlier missing-pin checks cannot substitute
for signature rejection.

Remaining actual acceptance integration is concrete: apply this gate pattern to ResourceClient's original monitor, Python/Node protocol launchers, controller's three native owner launches and both owned compactor launches, then extend the reducer's full matrix path to reconstruct all eight roles for every registered256 case with public policy/key/signature/terminal and independent prerequisite evidence. Those original handles must be enrolled when observed, not guessed beforehand. Complete source/runtime/artifact inventory manifests and real independently admitted host/volume/isolation and baseline-publisher/candidate-origin evidence remain mandatory. The actor-only route cannot satisfy or waive these gates.
