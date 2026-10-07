# CIGAR 0.15.0 development handoff

Updated October 6, 2026, PDT (October 7 UTC), after the maintainer authorized finishing the in-progress feature, making local commits, and stopping at a coherent checkpoint. **The safe stdio compactor repair is committed and locally verified. Development is paused again; CIGAR 0.15.0 remains incomplete. Resume only on an explicit maintainer instruction.**

The implementation executor, `/root/cigar_015_execution` (GPT-6.1 Sol), completed its finite task and reported no live owned handles. Its last original probe runner terminated successfully. No ongoing build, test, study or cloud operation is being left for the next bot. ROOT completed independent raw audits and committed the feature; this handoff and tracker form the final documentation checkpoint. No full-release gate was waived.

## Start here after an explicit resume

1. Read `/Users/construct/.hol-support/SAFETY.md` before shell, Git or filesystem actions, and applicable AGENTS.md instructions. Inspect actual branch, HEAD, status and goal state. Preserve historical evidence and other worktrees.
2. Read [the complete release plan](../proposals/context-sdk-0.15.0-release-plan.md), [execution tracker](context-sdk-0.15.0-execution.md) and [durable producer guide](context-sdk-0.15.0-durable-producer.md). This handoff describes the latest stopping point; historical tracker entries describe the state at their recorded dates.
3. Verify feature commit `3a369a83f8d49979d0e32fa2961574d2190917b4` and the documentation commit containing this file. The completed feature has no intentionally uncommitted implementation draft. Confirm the clean-tree disposition in the final pause inventory rather than assuming later user edits are disposable.
4. Rehash the evidence inventories and source/worker bindings below. Every failed or unexecuted window retains its original disposition. Never overwrite a result, restart an expired handle, translate historical evidence into the new protocol or claim a final release pass from this checkpoint.
5. Revalidate host capacity before new execution. Continue with a fresh, bounded development integration plan for the complete native compact-copy/activation/fresh-Resume/restore workflow, then the remaining independently reviewed numerical, platform, endurance, usability and final-artifact gates. Use GPT-6.1 Sol for implementation as requested by the maintainer.

## Repository and committed state

- Worktree: `/Users/construct/Documents/projects/cigar-project/CIGAR/hol-cigar-0.15.0`.
- Branch: `release/0.15.0`; repository: `https://github.com/hashgraph-online/hol-cigar`.
- Latest feature commit: `3a369a83f8d49979d0e32fa2961574d2190917b4`, `fix(benchmarks): qualify safe stdio compactor protocol`.
- Feature parent: `6785e9c87e663045df83c148f84a103a2c9eeb7a`; branch base: upstream main `fa2f4690cfb573d1a6cab6ec9544b18599e22baa`.
- Final HEAD is the documentation commit containing this handoff and the corresponding tracker update; inspect `git log -2` for its exact hash. A handoff cannot embed its own containing commit hash without changing that hash.
- Evidence root: `/Users/construct/Documents/projects/cigar-project/CIGAR/releases/cigar-0.15.0-development`, outside the source worktree.
- Context package metadata and recent installed development SDK distributions remain **0.14.0**; workspace package version remains **0.9.4**. Neither the source branch nor the new private debug worker is a released 0.15.0 distribution. Final version/source/artifact freeze is still required.
- Previous local work includes lifecycle/deadline/cancellation and bounded request encoding; opt-in ranked retrieval and source revision admission; incremental row storage and migration/backup/restore; reconciliation/freshness; diagnostics/OTEL; PROV adapters; installed development apps/CLI qualification; and prospective endurance/durable/retrieval/task evidence tooling. Exact receipts and limitations are in the tracker.
- This resumed task changed CIGAR only. HUMIDOR, CEDAR, Honey, pilot folders, signed 0.14 distributions and historical worktrees were preserved.

## Complete release scope and remaining gates


| Package | Implemented/local evidence | Still required for release |
| --- | --- | --- |
| 01 Node memory | Retrospective original-soak replay, GC/cooldown/allocator/resource diagnostics, paired bounded encoding corrections and real-worker regressions. | Explain the original six-client 367.03→863.92 MiB/24h observation with evidence; targeted correction if warranted; qualify long-term bounds. The encoder fix does not establish the historical cause. No forced GC, hidden restart or scheduled replacement to obtain a pass. |
| 02 Endurance/platform | Frozen producer/reducer, process identity/resource and monotonic/continuous-clock witnesses; short original-control checks. | Separate uninterrupted 72h and recovery 24h studies on macOS ARM64 and Linux x86-64, 14 roles/12 clients, 23 recovery kills and recovery ≤30s. Windows ≥24h and fault matrix; installed checks on all seven native targets. After 2h warmup, per-process hourly-median RSS slope ≤0.25 MiB/h; last 2h ≤max(5%,16 MiB) over first post-warmup window; aggregate <2 GiB; gaps ≤5s. No pooling interrupted runs. |
| 03 Client lifecycle | Python/Node scoped lifetime, deadline/cancel/close race fixes, bounded queues/lazy concurrency; development installed checks. | Fairness, overhead, supported platforms and final distributions. Preserve known completion/refusal versus undispatched cancellation versus unknown post-dispatch outcome. Existing defaults stay compatible. |
| 04 Retrieval | Negotiated rank-preserving policy, exact budget preflight/dispositions, revision checks, optional authorized ASCII BM25; independent scorer and label-blind producer. | Independently reviewed, deduplicated, adequately powered three-domain unseen study at 512/2048/4096 tokens. At 2048, macro recall +10 percentage points over exact released 0.14 control, lower CI >0; each-domain flat-control precision/recall no worse than −2pp; contradiction/unanswerable, budget/citation/authority gates. Exposed historical labels are not held out. |
| 05 Durable storage | Opt-in row/delta store, migration/backup/restore, logical-write and actual compact-copy tooling; locally qualified stdio repair described below. | Full 256 paired 5k/10k small-source cohorts, ≥2x median ACK improvement and ≥80% fewer mean committed application BLOB bytes; real storage pressure and complete state/restore/compaction. Read p99 and final restore ≤20% regression; 34 MiB/full-state paths; independent physical/platform/final artifact checks. Source mocks do not meet these gates. |
| 06 Ingestion/freshness | Revision-checked source deltas, reconciliation receipts and checked ingestion recipes; local fault cases. | Real pressure, authenticated clock/physical/platform/performance and final package qualification. Lost ACKs retain uncertainty; never automatic mutation retry. |
| 07 Observability | Content-free bounded diagnostics/doctor and optional OTEL; paired local checks (58 Python/50 Node in earlier milestone). | <5% overhead, exporter outage behavior, cardinality/redaction, platforms and exact final artifacts. |
| 08 PROV | Modular PROV-O/Turtle and documented JSON adapters; paired installed development cases and independent reader corpora. | Final 0.15 packages/platforms and current guides. PROV/evidence never confers employee or effect authorization. |
| 09 Applications/evaluation | Six fresh installed development apps; original retrieval producer, independent ordinary token counter, independent task evaluator and deterministic structured-task bridge. | Actual installed-consumer retrieval/tasks/counters; independent recipes/targets/splits/dedup/power review; user benefit and semantic claims/cost/latency as applicable; five genuinely unfamiliar developers, ≥4 completing within15min. Synthetic fixtures cannot replace these people or held-out outcomes. |
| 10 Compatibility/distribution | Negotiation and compatibility tests, store CLI, dev installed archive/body qualifier and builder; latest historical worker/SDK apps verified. | Final 0.15 source/version freeze; all seven native platforms, two byte-identical independent builds per target, SBOM/licenses/advisories, signed manifest and authorized publication/readback. Changes since any dev artifact require superseding artifacts. |

The three headline benefits remain required: bounded long-running operation, better measured retrieval and lower durable update cost. Employee SSO/OAuth, upstream connector permission discovery, cloud IAM, workflow scheduling and external-action authorization are application/infrastructure responsibilities and deferred P2 core scope. Honey stays optional; Apache-2.0 stays intact. Local evidence never proves enterprise cloud readiness.

## Completed feature: safe stdio compactor protocol

The previous private native observer attempted arbitrary inherited-FD adoption through unsafe code, contrary to the unchanged workspace policy. Native compilation also exposed unsupported rusqlite `u64` extraction and an unused maintenance connection proxy. The repair compiles under the original `unsafe_code = forbid`, warnings-deny and missing-docs-deny policies.

Native implementation:

- `crates/cigar-context/src/worker.rs`: private Linux/macOS commands `--broker-compact-capabilities-stdio-v2` and `--broker-compact-copy-stdio-v2`, both requiring operand `owned-stdio-release-byte.v2`. Historical `--broker-compact-capabilities-gated` / `--broker-compact-copy-gated` flags refuse before input or storage. Ordinary broker, maintenance, ungated capabilities and ungated copy commands retain their semantics.
- One owned stdin reader persists across phases and retains buffered bytes. Preflight input is exactly an empty newline. Copy input is one newline-terminated JSON body of at most 65,536 bytes, with a 65,537-byte framed bound and a 65,538-byte detection bound. The newline is removed before ordinary compact-frame handling.
- Initial input has a ten-second admission deadline. The reader waits for main's continuation signal during independently bounded compaction. After complete result newline and stdout flush, main signals continuation and requires exactly byte `0x01` followed by EOF within ten seconds. The release clock does not run during compaction. Main failure/process exit bounds a blocked reader.
- `maintenance/compact.rs`: query SQLite statistics as `i64`, then checked conversion to `u64`; negative values fail integrity checks.
- `maintenance.rs`: remove only the unused `FileOwner::connection` proxy; preserve owner/raw declaration and drop order and lock lifetime. Correct the test caller's migration spelling to the existing `migrate_to_rows` enum. Restrict the unchanged `file_hash` helper to `#[cfg(all(test, unix))]`, matching every caller.

The live schedule is `compact-copy-maintenance-resume.v4`, execution registration/result v5 and analysis rules v3 with explicit stdio-v2 completion. Historical compact schedulev3/executionv4/rulesv2 retain their exact hashes and read-only replay meaning. Base checkpoint schedulev2/executionv3 behavior remains unchanged. Crossed profiles, flags or operands refuse; old FD live execution is unavailable.

Python and Node invokers register the original owned child before sending the request, keep stdin open through the result and actual live PID/birth/executable/RSS sample, record closing, then send byte1+EOF and join the original terminal. Python's single writer has explicit stop/wake cleanup. Node uses three original stdio endpoints. Source records, helper acknowledgement, command/worker/framed-input hashes, original terminal and reduction joins use the new version consistently. Partial streams, transport/cleanup failure and post-operation output uncertainty remain explicit; there is no retry, implicit activation or rollback inference.

Affected benchmark implementation is in `durable_acceptance_{actor,compaction,controller,phases,protocol,reduce,resources,rules}` and `durable_update_snapshot`. Regression sources are `test_compact_stdio_contract.py`, `test_compact_stdio_native.py`, the updated compaction integration/replay tests, and probe helpers `compact_stdio_native_probe.mjs` / `compact_stdio_probe_observer.py`. The exact 20 committed paths and bodies are in the feature checkpoint inventory, including the producer guide. The native suite requires an explicit preregistered `CIGAR_STDIO_PROBE_CONFIG`; ordinary discovery skips it without that configuration, while the registered runner requires all eight methods and zero skips.

## Verified local milestone and limits

| Evidence | Actual verified outcome | Limit |
| --- | --- | --- |
| Native04 + native05 | Twelve distinct maintenance parent methods passed across retained windows, including all seven compact-copy methods and real separately launched owner-exclusion helpers. Native05 corrects the one failed native04 migration fixture. | This is combined, source-correspondence-checked local evidence; native04 itself remains failed. Not a full final/platform suite. |
| Native07 | Strict offline locked single-job ordinary worker build passed after the test-helper cfg correction; all 13,615 inputs and 6,622 source/frozen pairs stayed stable. | Private debug Darwin artifact; no final 0.15 or supported-platform qualification. |
| Stdio source02 | All 36 selected methods, zero skips; scoped Ruff, strict typing of eight production modules, Node syntax and three Rust formatting checks passed. All 7,504 inputs and 49 pairs stable. Includes old and new full SQL replay fixtures for both runtimes/codecs. | Synthetic native/process histories and benign Node contract processes; source checks alone do not establish native execution. |
| Native probe01 | All eight methods, zero skips, with 21 original native worker attempts, four Node probe processes and eight separately labelled OS-observer helpers. Both invokers succeed at preflight and both SQLite codecs. Four successful copies pass independently replayed typed-cell/receipt/manifest/page proofs. | Synthetic SQL and local Darwin protocol correctness. No SDK loading, output activation, full controller cohort, fresh Resume or restore workflow. |
| Direct probe faults/bounds | Legacy/mixed/empty/oversized/unterminated and nonempty preflight refuse. Malformed JSON and exactly 65,536-byte bodies reach the ordinary native refusal frame. Wrong/extra/empty post-copy release fails with three real outputs preserved and sources unchanged. Injected observation faults clean original workers without release. | Post-copy failure retains unactivated output uncertainty; successful proof bytes do not establish a successful gate or rollback. Injected faults are labelled synthetic. |
| Real deadlines | Initial timeout 10.033339s; completion timeout 10.062571s. Original terminals nonzero, complete bounded stream readers and no reader errors. | Timing describes these local runs; no performance, HWM RSS, physical-write or endurance claim. |

The normal executable is:

```text
/Users/construct/Documents/projects/cigar-project/CIGAR/releases/cigar-0.15.0-development/compact-copy-native-correctness-07/target/debug/cigar-context-worker
SHA256 7b6ddde3dc556276d19fee25493de6b8049f03f694f5524697994e0f8611e738
25743144 bytes
```

Use an ordinary bound worker for native CLI execution. A `cargo test --no-run` libtest harness is not that CLI. Installed development worker `fbaa3e1768dd843e305c1c50b9a079c7af21f1a0a29ba08989a2fa2614b9744d` /25,209,480B and signed 0.14 artifacts remain unchanged. Do not replace them with the new debug output or attribute their older SDK qualification to newer worker bytes.

## Evidence index for the next bot

All windows are under the evidence root. Each plan, runner, raw logs, original terminal and audit must be read together. Exact hashes below locate the current milestone; the inventories retain complete bindings.

| Window | Principal bindings |
| --- | --- |
| `compact-copy-native-correctness-07` | Plan `86b32fec48f37cca7d9dd2fdb992f140ed193ba92349dab2f7cb25f73c47bf75`; result `da6ff8ac0afb65fac056893198b096c37cea3da121e274b5ba45bfc6580dd2a5`; root audit `f290f43bef517d2f6a112832f6e95a2b01d6eaddcf4e7914527b7e6bce9895c8`. Original session31652 terminal6b311f, exit0; CargoPID58754 return0. |
| `compact-copy-stdio-source-checks-02` | Plan `944d472a838653167998b2c1cba6b606dfa65b5b7e97003caba5f4b4db5df7be`; result `ff55950bfda0323d3b4c01476455750538a553cf09570561050931b4f622a826`; root audit `c8a70f4037c5a1da672ee5180833924763e5586cd752c68d02a205ee9d947573`; exact-attempt supplement `c3c19399e3a1d31b8de298a046a1c8ada682cb324504d24fbda6d7837999bbfc`. Original session52153 terminal699891, exit0. |
| `compact-copy-stdio-native-probes-01` | Plan `3a962cdb8920944079cfb944a0524772b7e4c44dfeea205573243e675c7f81f4`; prereview `4012139818b7a0146974c25f8814b7075105432306788abcb9f1981ada8d2d71`; result `57c730fa4172e15fbd4f29589a3aa83cf9600c1b487c2faed01a0db29f29c336`; root audit `c4cad0752fcc0e2bb7ab81719f0a5b3327fef697a3cb88fd24a096db18172d04` /50,552B. Original session72998 terminalc75f81, exit0. |
| `compact-stdio-feature-checkpoint-01` | `precommit.json` `b0617f7b8ef0a868828de9dd15c8b4b94a8fbc19a322ae382f1d4e3209cca02f`; exact source snapshots, staged patch/review and `postcommit.json` `1372294d45770f2be8d17bcd535831a6552927fd153e0b1b62a07e4559bac3d6`. All 20 HEAD bodies match the reviewed snapshot; staging emptied. |
| `operator-pause-handoff-stdio-checkpoint-01` | Final documentation/source inventory, clean Git disposition and raw evidence bindings are recorded after the documentation commit. Its `source-inventory.json` is the final pause checkpoint, not another test verdict. |
| `operator-pause-handoff-20261006-193342-pdt` | Earlier stop snapshot preserved unchanged; inventory `0d500a47f97fee28653e516e3ab69a87850cbdfb2c1b3f2c2333c3926723286c`. It describes the then-uncommitted thirteen-path draft and native04 failure, superseded as current state by this handoff. |

Native probe ROOT audit rehashed all 6,363 inputs/39pairs, original command/cwd/deadline/log bindings, 21 observation records, eight helper terminals, release chronology and four closed-copy proofs. It reran only the read-only independent verifier, creating no new worker run. A first ROOT audit incorrectly compared access time in full file stat and stopped (`bb2360`); the correction checks stable device/inode/mode/size/mtime/ctime and retains that read failure in the successful audit. No original probe was rerun. Source02's exact-attempt supplement separately verifies every registered command and complete/error-free bounded reader.

## Retained failures and unexecuted windows

- Native01 failed before Cargo because Darwin rejected finite RLIMIT_DATA. The separate resource probe tried 16/8/4/2GiB DATA caps and found them unsupported. **No enforced RSS cap is claimed.**
- Native02 failed compilation on three forbidden unsafe diagnostics and unsupported `u64:FromSql`; zero native tests. Native03 cleared these and failed on the unused FileOwner proxy. Their raw results/audits remain unchanged.
- Native04 strict test compilation passed. Maintenance reported 11passed/1failed/1ignored helper; all seven compact tests passed. Its failed owner-exclusion parent supplied `migrate-to-rows` instead of the existing enum's `migrate_to_rows`. The ordinary worker build was not attempted. Original session17126 terminatedd56f66 exit1 before a stop signal was needed. No unrelated process was signalled.
- Native05 strict test compilation and the corrected parent test passed, including actual independent child probes. Its ordinary build failed under warnings-deny on `file_hash` unused outside tests. Result `5042a352df38a3cbcac20ea520b4370bd550361fe5d2dcc5355decdf25bebf84`; root audit `ca46927db1faaf88da1092923807c92672b01d946261e78d93d8bd7f3ede342f`. Source correspondence justifies carrying the other eleven parent passes; no failed window was relabelled.
- Native06 was frozen and **never executed**: ROOT review caught a runner that could leave `passed=true` after a failed artifact check. Native07 checks artifact identity before setting pass and resets pass on exceptions.
- Stdio source01 was frozen and **never executed** before adding the explicit new-profile full SQL replay method. Source02 is the passing successor.
- Formatter-preparation windows record only exact scoped formatting, not tests. Older integration/replay/structured-task failures and all original soak evidence remain preserved; consult the tracker rather than discarding them.

The ignored Unix owner-probe helper is deliberately launched independently by parent tests. The twelve distinct parent passes are not a claim that an ignored helper automatically ran in normal discovery. Original child invocations are in the retained logs.

## Earlier committed benchmark checkpoints


| Commit | Deliverable and honest evidence scope |
| --- | --- |
| `a283b9c9` | Label-blind frozen retrieval producer, original Python/Node histories and external counter/export joins. Twelve source tests,72mock cells/144mock countercallbacks and one benign real Node caller. No actual SDK/native/BPE/held-out/performance qualification. |
| `dad6d6a0` | Independent ordinary o200k token counter, exact pinned OpenAI tiktoken0.12 wheel/vocabulary and published token-ID reference cases. Eight units plus14real extension children; lint/type followup preserved. Not full Unicode/native parity or final platform qualification. |
| `4e9cb0cd` | Independent task evaluator: full type-sensitive states, complete four-treatment/three-budget/paired-runtime matrix, status denominators and domain-macro resampling. Fifteen units/lint/types. Synthetic targets, no real held-out task benefit. |
| `6785e9c8` | Deterministic label-blind structured-task bridge replays original retrieval/control/counter/source proofs and produces evaluator-compatible attempts/outputs with provenance. Ten source regression methods/lint/types. No actual SDK/native/counter/model/cloud/user study in those fixtures. |

Bridge source04 plan `1a740160a7114c5b08737fcdbf551104016acded6b4c71283bf242770ac60355`; original session22760 terminal9fec16 exit0; result `ca77e78c4e6f181a3733d71cd0327096197d071f649e20c1a38c898e0c1f684e`; root audit `6e775fe5db52220d7b97ef319bfe4985cc95c0441ca6989d071ca35b54e72d67`. All1,202inputs/10pairs verified,10methods/zero skips plusRuff/strictmypy. Source01/02/03 failures remain retained (fixture layout, wrong helper import, typing). The committed checkpoint froze five bodies and35raw artifacts; postcommit audit confirmed clean exactHEAD at that time. The stdio repair below is the later committed checkpoint.

Bridge CLI and schema details are in the retrieval protocol and reference-app guide; do not substitute targets/scorer outputs for producer execution. Recipes and access bind before original run/export destinations exist. Actual independent recipes/targets/study review, exact current installed SDK/worker and raw token evidence still remain required.

## Tooling and execution admission

- Framework Python: `/Library/Frameworks/Python.framework/Versions/3.14/bin/python3.14`, SHA256 `81c87d90892fe12428ee3b78a675c57c62d6c479236fb359ad5b2d7f07c38b2c`,135,696B. SDK venv resolves to it. Use exact registered `-I -B` entrypoints and verified module origins.
- Node: `/usr/local/bin/node`24.19.0, SHA256 `1f08f0e5b8d9a0136c6219f4cea4d3b4fb8ffa4d96e0ff64869ce0dda6dd6a35`,244,989,616B.
- Rust1.92 exact binaries: `/Users/construct/.rustup/toolchains/1.92.0-aarch64-apple-darwin/bin/{cargo,rustc,rustdoc,rustfmt}`. Native correctness used offline locked Cargo, one job and fresh private CARGO_HOME/TARGET/TMP. Existing dependency/runtime source closures are frozen in plans; no implicit download or package installation.
- At admission the host had512GiB RAM/32cores and about61GiB free, with unrelated long-lived VM/QEMU workloads. Bounded offline local correctness was admitted; final performance, real-pressure and endurance studies were not admitted on this busy host. Recheck actual capacity and process identities after resume. Do not attribute unrelated VMs to a CIGAR soak or signal them.
- Logs are bounded, original subprocess handles remain owned through observation/cleanup, and output destinations are exclusively created. Darwin's unsupported finite DATA caps do not become an RSS-bound claim. Point RSS observations do not establish HWM or whole-runtime memory bounds.
- Isolated macOS/Linux/Windows runners, external review of origin/clock/artifacts/studies and genuinely unfamiliar developers remain unresolved dependencies. The dedicated-runner question was unanswered. Silence is not authorization; do not fabricate people, contacts, host authenticity or elapsed-duration evidence.
- Authorized local work covers implementation, tests and branch-local commits after resume. Live model spending, company-data access, cloud provisioning, remote push, merging main and registry publication need their own authorization after concrete preparation. No such actions occurred in this milestone.

## Next concrete work after resume

1. Verify the committed sources and inventories, paused goal and clean stopping state. Preserve user edits if the state has changed. Revalidate local host admission and pinned tools.
2. Prepare a new bounded development integration plan against matched current SDK and ordinary worker bytes. Exercise original close/source snapshot → real native preflight/copy → independent closed proof and original rechecks → explicit activation → fresh Resume/authority retirement → backup/restore. Preserve all uncertain outcomes. The current probe did not execute this whole workflow.
3. Produce superseding development artifacts where needed; historical installed315617 SDK/fbaa worker receipts cannot qualify the new worker. Keep development metadata/evidence explicitly separate from final0.15.
4. Prepare actual installed-consumer retrieval/task/token-counter runs with independently reviewed recipes, targets, splits, deduplication and adequate power. Frozen structured-task bridge/counter/scorer correctness is not evidence of user benefit or unseen labels.
5. Complete all ten package gates. Keep the full registered256-case durable matrix, numerical/tradeoff/resource/physical gates and supported-platform checks intact. Do not weaken them to admit a small development smoke.
6. On appropriately admitted dedicated hosts, run separate full72h uninterrupted and24h recovery studies, Windows coverage and all seven target checks. Requalify final source/version/artifact bytes, two independent reproducible builds per target, license/advisory/SBOM and signed manifest before preparing separately authorized publication/readback.

The immediate feature is finished; the release goal is paused and incomplete. Resume requires the maintainer's instruction. No timer, continuation or agent should restart development from this document alone.
