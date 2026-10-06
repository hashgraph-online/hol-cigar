# Node retention development comparison

The original 0.14 recovery journal contains OS RSS observations, without V8,
external-buffer or active-resource counters. The independently retained
`node-soak-retrospective-01` replay preserves its input hashes and all 86,400
cycles. Its six Node actors show post-warmup hourly-median RSS slopes of
2.699–3.205 MiB/hour. These descriptive observations do not establish a JavaScript
leak, authenticate historical OS process births, alter the original release
verdict or qualify a 72-hour uninterrupted run.

`benchmarks/node_memory_compare.py` freezes a development comparison before
execution. It copies the current Python host SDK, local Node module closures
plus package identity, an explicit native worker, and the complete diagnostic
harness/imported helper/fixture closure into a new evidence directory. Node
native package assets are excluded from this module comparison: both SDKs use
the same explicitly frozen worker. This is not archive-install or distribution
qualification. Original signed archives and extracted control files remain
unchanged.

The seeded plan contains six fresh process treatments: published-control and
current Node SDK modules, each under idle, compile/forget and reconfiguration.
Within each treatment the Node executable, worker, Python host SDK, fixture,
grant, duration and sleep interval stay fixed. `reconnect` reconfigures a new
client using the same authorized grant before compile/forget; each individual
RPC already creates its own authenticated socket. It does not mint grants or
exercise native recovery. Processes are never replaced inside a treatment.

The default diagnostic lasts 120 seconds per treatment, with a registered
10 ms sleep between iterations. This accelerated call count is deliberately
different from the original endurance cadence. Each iteration also sends one
content-free resource request over the private actor channel. Actual sample and
successful cycle counts differ with SDK latency; comparison cannot silently
treat them as equal exposure. Idle still performs the resource/stdio work, while
cycle adds compile/forget and reconfiguration additionally creates a new client
and fixture map. There is one process per condition, with no independent-sample
confidence interval or acceptance inference.

Observations retain RSS, V8 heap used/total/physical bytes, external and
ArrayBuffer bytes, V8 malloced memory, active resource counts and harness-retained
ticket/context/rendered-byte counts. ArrayBuffers are included in external bytes
and must not be summed with them. The projection reports natural extrema and
early/late-quarter medians, actual cycles and observed heap decreases. A heap
decrease alone is not an authenticated GC event. No forced GC, heap profiler,
snapshot, private-handle inspection or context history is introduced.

Initial static lifecycle review found no obvious expanding owner in the normal
cycle path. The actor's cycle returns a transient result and forgets its ticket;
its retained ticket/context maps are unused and checked as zero by the projection.
The streaming command generator consumes its pending frame prefix. Published
and current clients clear their per-call deadline timer and destroy the socket
in `finally`; read-wait listeners are removed when that wait settles. The
no-op error handler remains attached to a destroyed socket, without an identified
external reference keeping it alive. Current client diagnostics retain one
content-free last-call record and telemetry is disabled in these treatments.
These are source observations, not proof that all runtime/native buffers or
failure paths are bounded.

Read the raw resource curves together: growing RSS with a bounded or recovering
heap/external trace differs from growing live heap, and rising active resources
differs from stable socket/timer counts. Allocator high-water retention, native
socket/HMAC/buffer allocation, runtime behavior, actor instrumentation and
application exposure remain hypotheses until discriminating evidence exists.
No API or allocator change is justified merely by a short RSS slope.

Failures, missing treatments, raw stderr and each primary run remain retained;
there is no automatic retry. Plans and terminal receipts bind SDK/harness/worker
bytes. `root_cause_confirmed` and `release_qualified` remain false in the generic
diagnostic output. A bounded development comparison on this contended host does
not prove the required long-running limit. Dedicated final-artifact 72-hour
uninterrupted and separate 24-hour recovery/platform studies, with meaningful
process-memory windows and independently verified resource/cadence/authority
evidence, remain mandatory.

`node-memory-comparison-01` completed all six registered 120-second primary
treatments with stable selected inputs. Late-quarter medians are descriptive:

| SDK modules | Treatment | Compile/forget cycles | RSS MiB | V8 reserved heap MiB |
| --- | --- | ---: | ---: | ---: |
| Current | Cycle | 6,591 | 101.39 | 43.28 |
| Published 0.14 | Reconfigure then cycle | 6,562 | 101.19 | 43.28 |
| Published 0.14 | Idle | 0 | 62.86 | 8.28 |
| Current | Idle | 0 | 62.83 | 8.28 |
| Published 0.14 | Cycle | 6,816 | 100.58 | 43.28 |
| Current | Reconfigure then cycle | 6,758 | 101.66 | 43.28 |

All conditions sampled two `PipeWrap` resources and zero retained harness
tickets/contexts/text. Active conditions' external-byte maxima were about
3.8–3.9 MiB; idle external bytes stayed near 2.4 MiB. Frequent observed heap
decreases did not prevent reserved heap/RSS high-water movement. The idle
controls also increased RSS by about 10 MiB despite a smaller reserved V8 heap,
so accelerated sampling/stdio exposure contributes to the diagnostic itself.
The common active-condition reservation movement is a discriminating observation
against immediately blaming the new SDK or client reconfiguration. One cohort
per condition, differing actual call counts and short exposure cannot establish
the original 24-hour cause or a long-running plateau. Public heap-space and
natural-GC event counters are the next diagnostic, with their observation
overhead and asynchronous notification lag registered separately.

The optional `--natural-gc` diagnostic uses public PerformanceObserver GC notifications and V8 heap-space statistics. It retains fixed aggregate counters and one last-major notification snapshot, never requests GC or changes heap flags. The asynchronous snapshot is not the exact GC boundary; notification lag is reported. A batch above 4096 entries closes capture, while Node-owned observer queue bounds remain unproven. Observer overhead and added sampling allocations are separate confounds. Comparison 01 remains immutable; follow-on plans explicitly bind this option and module bytes.

The frozen natural-GC follow-on comparison 02 completed all six 120-second conditions: 47,489 samples and 26,412 successful compile/forget cycles across six unchanged PIDs. Inputs stayed stable. Complete journal audit (`node-memory-comparison-02/audit.py` and `audit-result.json`) checks every row, counter, space, harness map, resource inventory and recorded hash. All active conditions reported three natural major GCs; idle controls reported none. No forced GC, overflow, closed observer, retained harness maps or active-resource growth occurred.

| SDK | Mode | Cycles | Late RSS MiB | Late reserved heap MiB | Final young-space MiB | Major GC |
|---|---|---:|---:|---:|---:|---:|
| Current | compile/forget | 6,768 | 100.25 | 43.03 | 32 | 3 |
| Published | reconfigure | 6,737 | 100.91 | 42.53 | 32 | 3 |
| Published | idle sampler | 0 | 63.48 | 11.53 | 4 | 0 |
| Current | idle sampler | 0 | 64.19 | 11.78 | 4 | 0 |
| Published | compile/forget | 6,467 | 103.20 | 43.28 | 32 | 3 |
| Current | reconfigure | 6,440 | 103.27 | 42.78 | 32 | 3 |

Across the twelve observed major-GC notifications, used heap was 6.45–6.66 MiB and used old space 4.02–4.12 MiB despite RSS increasing across notifications. Callback lag was 0.037–0.100 ms; these remain asynchronous notification snapshots. The measured nursery reservation grows from 4 to 32 MiB in every active condition, accounting for much of the reserved-heap difference. That observation neither accounts for all RSS nor proves the cause of the historical hourly slope. External maxima remain 3.62–3.66 MiB in active conditions; arrayBuffers remains included in external. Actual median sampling intervals differ: 17.4–18.1 ms active versus 11.0–11.1 ms idle, with maximum observed gaps up to 75.0 ms. One cohort per condition, sampling allocations, observer overhead, different call exposures and the contended host limit inference. No SDK retention fix or memory bound is justified by this study alone. The next discriminator is same-process active-to-idle cooldown with registered traffic cessation and natural observations.

Comparison 02 plan SHA-256: `4bd2b01aca95223bb3912c67e537bfeef7410d00474fa38e4d647dce32baf8ee`; result: `da84def04e4c00a283276bd0c16ef55624e9c54f1e67ea6f60774c5d6e12d9c0`. Source-bound sampler receipt `node-natural-gc-tests-02/result.json` passes three Node and seven projection tests, lint, strict types and actor syntax. Initial receipt 01 predates the final fail-closed projection checks; the subsequent type-narrowing failure and correction are disclosed in receipt 02. Comparison 01 remains unchanged.

Cooldown discriminator preregistration: signed/current SDK cycle-only conditions on the same bound worker/runtime/host SDK, seed 1502, 300 seconds each with an active boundary at 120 seconds and fixed 0.025-second sleep throughout. Each Node process remains intact through 180 seconds of sampler-only cooldown. Observation rows retain actual successful-cycle totals and last dispatch/completion times; new admissions stop at the monotonic boundary, while any already-admitted call may finish afterward. Projection refuses cycle-counter regressions/jumps, resumed traffic after cooldown, inconsistent phase labels and dispatch after the registered boundary. This cadence differs from comparison 02; the initial reservation must be measured, and sampling itself remains allocating activity. No forced GC, heap flags, snapshots, process replacement or mutation retries. If no major GC occurs in cooldown, absence cannot be interpreted as retained-heap stability at a GC boundary. All outcomes and observer limitations remain mandatory, with release qualification false.

Cooldown 01 completed both registered 300-second conditions (authoritative session 13638 exit 0): 20,544 samples, 7,125 actual successful cycles, stable frozen inputs and unchanged process identities. Full-row audit checks the monotonic boundary, every cycle interval/counter/phase, unchanged traffic during cooldown, GC counters, heap spaces, resource inventories and journal hashes. Candidate last cycle completed at119.973 seconds (3,544 total); published last cycle at119.986 seconds (3,581).

| SDK | Nursery at cooldown start → finish MiB | Reserved heap at start → finish MiB | RSS at start → finish MiB | Major-GC count at start → finish |
|---|---:|---:|---:|---:|
| Current | 32 → 2 | 43.28 → 9.78 | 100.64 → 74.05 | 2 → 3 |
| Published | 32 → 1 | 42.78 → 9.03 | 87.78 → 73.50 | 2 → 3 |

Both processes initially retained high RSS after reserved heap shrank; subsequently RSS fell naturally during the complete cooldown. Late-window RSS medians are74.06MiB and73.50MiB. Major-notification used heap6.47–6.60MiB and old-space4.01–4.11MiB remain small; callback lag0.080–0.102ms remains an asynchronous observation caveat. The fixed0.025-second sleep produced actual median sample intervals26.9/28.2ms and maximum gaps52.8/54.8ms. Single cohorts and unequal cycle counts support no SDK regression conclusion or long-term bound. These observations demonstrate transient reservation/reclamation in this synthetic workload, not the cause of historical24h growth; no production SDK change is justified yet. A separately registered read-only own-process aggregate VM-category study is the next discriminator.

Cooldown plan SHA-256 `6a33c4467963704c22407f5909a1acf3acc72647e79399574c4251d468a12968`; result `00efefce6a864c3b427afc54167324c4619bca30f5a975800797188593ee9080`. `node-memory-cooldown-01/audit.py` and `audit-result.json` retain complete projection checks. `node-cooldown-tests-01/result.json` passes nine projection and three sampler tests, lint, strict types and Python compilation; initial missing phases type annotation failure is disclosed. All prior comparison studies remain immutable.

Aggregate VM discriminator preregistration: optional `--vm-summary` uses only `/usr/bin/vmmap -summary <owned Node PID>` at initial, first post-active and final cooldown points, with no region detail, stack logging or corpse fork. Same two SDK cycle conditions, seed1502, 300 seconds/120 active/fixed0.025-second sleep as cooldown01. First run a separate 10-second/3-active integration smoke; retain failures without retrying or overwriting it. The OS helper has a three-second deadline and256KiB output cap and may be killed only as an owned newly spawned helper. The Node actor remains intact. Resource PID must match its owned Popen PID, and `/bin/ps -o lstart=` birth witness must agree before and after capture. Utility bytes, public PID/header, sample point and monotonic interval, raw aggregate-output hash and byte count are retained. OS birth observations are not independently authenticated. VM category labels and footprint are descriptive OS accounting, distinct from Node RSS and V8 fields. Helper execution pauses controller admission/sampling and can perturb the target; report all gaps. Mach permission refusals, changed identities/tools, timeouts and incomplete point sets remain explicit incomplete VM evidence separately from successful SDK calls. No secret stores, process environments, memory contents, stacks, SDK changes, forced GC or performance qualification.

Evidence limitation: the inherited Consumer suppressed actor stderr in comparison01/02 and cooldown01; primary API/resource outcomes are retained, but unexpected child diagnostics may be absent. New diagnostic runs explicitly retain and hash an actor stderr file with a1MiB observed-budget circuit; the legacy Consumer default is unchanged. There is no retrospective claim that suppressed actor warnings were absent.

VM smoke01 completes both10-second integration conditions with stable frozen inputs and all six PID/birth-bound aggregate snapshots. Actual helper durations1.2–2.0 seconds visibly perturb admission/sampling;22/32 completed cycles cannot support a performance comparison. Actor stderr is retained. Raw macOS `TOTAL resident` includes shared mapped-library accounting and is not Node RSS or uniquely owned memory; physical footprint is also a separate metric. Keep displayed VM sizes/labels as reported, without assigning unnamed tags to V8 or summing them into RSS. The next registered300-second pair remains development-only, with every capture outcome retained.

VM cooldown01 completed both registered 300-second conditions (session63336 exit0):19,552 samples and6,372 cycles, with stable frozen inputs, unchanged actors and all six own-PID/birth/utility-bound captures. Full-row audit checks primary counters, phases, GC/spaces/resources, exact capture points, monotonic intervals, raw output hashes and aggregate tables. Both retained actor stderr files are empty. This observation applies only to this study; earlier discarded stderr remains unavailable.

| SDK | Cycles | Nursery hot → final MiB | RSS hot → final MiB | OS malloc allocated initial → final | OS malloc resident initial → final | Final reported fragmentation |
| --- | ---: | ---: | ---: | --- | --- | --- |
| Current | 2,833 | 16 → 1 | 84.78 → 70.95 | 2460K → 2359K | 6032K → 16.3M | 6361K / 73% |
| Published | 3,539 | 32 → 1 | 92.80 → 74.42 | 2445K → 2419K | 6176K → 18.3M | 6109K / 72% |

Malloc allocated size returns near or below its initial display while zone resident size and fragmentation remain elevated. These are rounded OS category displays, separate from Node RSS and V8 fields. They neither identify allocation ownership nor establish a leak or the historical hourly-growth cause. Unnamed memory tags remain unassigned. Helper durations0.57–1.54seconds pause admission/sampling; unequal cycle exposure, different nursery frontiers, observer allocations, one cohort and host contention prevent SDK performance or causal conclusions. No production retention patch is justified yet. The next proposed discriminator compares two public revalidation RPCs against compile/forget, explicitly tracking and releasing the control ticket; that experiment has not run.

Plan SHA-256 `36f2ad258fe933fcba0f25eeb3634905d1a2341597be1503ec7fda464b0992cc`; result `24401f1768545a307c6318c8d27ea01d2f288eb5aaf66bdeefbfddf856b83cb8`. Complete replay is retained in `node-vm-cooldown-01/audit.py` and `audit-result.json`. `node-vm-tests-02/result.json` passes32 sampler/projection/VM/legacy-load checks, lint, strict types and Python compilation with stable sources. Historical cause, bounded operation and all final duration/platform/artifact gates remain pending.

Public transport-control preregistration: compare cycle and transport modes for signed/current SDKs on the same immutable db369 worker, Node runtime and frozen VM-study SDK closures, seed1503. Integration smoke uses10seconds/3active, fixed0.025second sleep and natural GC; subsequent diagnostic uses300seconds/120active if smoke validates. Each transport cycle performs two public revalidate RPCs against one checked, explicitly retained context/ticket, versus compile/forget's two public RPCs. Setup compiles once and retains both maps before sampling; active duration includes setup latency. At the boundary, one forget call must acknowledge before cooldown evidence is recorded; an unknown release stops the condition, preserves maps and content-free outcome, and never triggers retry. First revalidation failure prevents the second call. No ticket/grant material enters journals. Known rendered-byte count and exactly one ticket/context must hold during active sampling, zero during cooldown. Ticket lifetime's300-second default exceeds the bounded120-second admission window. Setup allocations, differing reply sizes and call cadence, GC observer activity and one cohort remain confounds. Initial observations include the retained control and are not an allocation-free baseline. No VM helper is enabled for this discriminator. All outcomes are retained; no SDK/native fixes, heap flags, forced GC or release qualification.

Transport smoke01 passes all four conditions and full closed control/resource replay (1,224samples/242cycles). Source-bound `node-transport-tests-01/result.json` retains four actual-actor/injected-public-client tests and30 Python projection/VM/load checks plus lint/strict types. Lost release acknowledgement preserves known harness retention and unknown dispatch; a failed first revalidation prevents the second without retry. Default idle/cycle/reconnect registrations remain unchanged.

Transport comparison01 completed all four300-second conditions (session25426 exit0),34,873samples/10,269two-RPC pairs. Frozen inputs remained stable; full GC/space/counter/phase/cycle replay and separate control/journal/stderr/hash audit pass. All four unchanged actors observe nursery4→16→1MiB and three natural major GCs. Notification used heap6.27–6.63MiB/old space4.006–4.117MiB remains an asynchronous snapshot. No forced GC, observer pressure, retained maps after acknowledged release or resumed cooldown traffic occurs; all retained actor stderr files are empty.

| SDK | Treatment | Pairs | Late RSS MiB | Late reserved heap MiB |
| --- | --- | ---: | ---: | ---: |
| Published | public revalidation | 2,040 | 73.69 | 9.78 |
| Current | compile/forget | 2,751 | 70.86 | 9.78 |
| Published | compile/forget | 3,465 | 60.59 | 9.03 |
| Current | public revalidation | 2,013 | 73.88 | 9.53 |

Public revalidation alone reproduces nursery growth and RSS movement followed by reclamation; compilation is not required for this behavior in the synthetic workload. This does not identify which common allocation path causes the historical growth. Two public RPCs do not equalize payload size or allocations. Actual median sample intervals29.4–32.0ms and maximum gaps90.7–243.1ms, unequal pairs, one cohort, initial retained control, sampling/observer overhead and host contention preclude a causal, SDK-regression or long-term-bound claim. No production patch is justified. A future discriminator should isolate sampler cadence while matching public RPC exposure; it remains unrun.

Plan SHA-256 `e7e0257675885f5e322ec877c98668fce247f0d82ad18440e9e3e5b874b98a0b`; result `3e30d2aa1accdd800cbd7e5d07b2034fab369ec604059b61fc8126a0bd1191d9`. `node-transport-comparison-01/audit.py`, `audit-result.json`, `control-audit.py` and `control-audit-result.json` retain both complete checks. All historical studies remain unchanged; final artifacts, platforms, historical diagnosis and mandatory72h/24h qualification remain pending.

Sampling-cadence preregistration: exactly two candidate-only cycle conditions on the same immutable db369 worker, runtime and VM-study SDK closures; seed1504 randomizes dense0.025s versus sparse1s resource sampling. Both admit at most one compile/forget pair per monotonic1s slot for120active/300total seconds. Missed slots are counted, never replayed; sample wake targets the next future grid slot, without catch-up bursts. Integration smoke first uses3active/10total seconds. Default earlier schedules and SDK variant matrix remain unchanged. Decision requires both complete identical slot sets0..119 and zero misses, equal SDK/worker/runtime/harness bytes, and hot endpoints within120..121.5seconds. Dense-minus-sparse >=16MiB in matched hot reserved heap/nursery or median RSS over the same final wall-quarter is the preregistered diagnostic threshold; otherwise stop multiplying sampler-cadence cohorts and move to the concrete request-encoding bound. Missing controls or unequal exposure are uninterpretable. This threshold is not a statistical test or release gate. Different observation counts and sparse peak aliasing remain confounds; use matched post-active endpoints, not peak maxima. No VM helper, forced GC, heap flags, snapshots, production fix or historical-cause claim.

Sampling smoke01's two native conditions completed identical three-slot schedules, but the outer evidence adapter expected scalar worker/runtime hash fields instead of the registered nested fields. Both KeyError outcomes and the uninterpretable result are preserved; they were not relabeled as a passing integration. After correcting the adapter and testing the actual retained plan contract, `node-sampling-tests-02/result.json` passes39Python/fourNode checks plus lint/strict types with stable sources. Smoke02 completes408samples/sixpairs; full closed slot/GC/space/phase/map/resource/stderr/hash replay passes, identical slots0..2 and zero misses, equal execution closures and empty actor stderr. Its plan SHA-256 is `54bccb34f6f146fa74b19ecd70f3debc5825f0618ef06490b285d19c2b9b8588`, result `9fd74c24a804e1b39ffa1cb8b2df309560e3c24b2e7dedafcfc2063b6517ea64`. The three-second exposure is integration evidence only; the registered longer-pair outcome follows below.

Sampling comparison01 completed both300-second conditions (session53414 exit0),12,298 samples/240 compile-forget pairs. Both admit exactly slots0..119 with zero misses; full row/GC/space/phase/map/resource/stderr/hash replay and execution-closure comparison pass. Dense/sparse sample counts are11,997/301; minor GC301/27, major GC0/0. Both matched post-active endpoints report1MiB nursery, reserved heap9.78/9.03MiB and final-wall-quarter RSS64.77/63.53MiB. Dense-minus-sparse differences are0.75MiB hot reserved heap,0nursery and1.23MiB late RSS, below the preregistered16MiB threshold. The decision is `not_observed_at_threshold`; one pair and no major GC establish neither a post-major-GC bound nor historical causality. No more sampler-cadence cohorts are planned. The next concrete implementation addresses source-supported full-input serialization before the frame limit, independently of the historical small-workload diagnosis.

Plan SHA-256 `6664e3acadc9091cf355d2f792e978ac30a44debb194e275f8dd4a5d49c1422f`; result `c6c78a688b98bdad2a34bef32e7346d45d4c7e7bfe169555361361576f2c788b`. `node-sampling-comparison-01/audit.py` and `audit-result.json` bind every retained journal and checked field. Raw actor stderr is empty in both. All required final-duration/platform/artifact/quality/performance gates remain pending.
