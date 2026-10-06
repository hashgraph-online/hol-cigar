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
