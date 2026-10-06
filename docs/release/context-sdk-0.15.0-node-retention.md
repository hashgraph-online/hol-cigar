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
