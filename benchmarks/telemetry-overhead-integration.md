# Telemetry overhead integration tools

These versioned benchmark tools prepare and execute the original mixed twelve-slot SQLite workload. Even slots use Python, odd slots Node; each retains two warmups, a 3000 ms measurement window, one lane, 10000 cycles and 5000 ms SDK call limits. Compile timing includes context and rendering-hash checks. The historical private Python result hook is omitted in every treatment; absolute performance is not interchangeable with historical runs.

The independent numerical reducer remains separate. Raw actor samples retain its exact schema; monotonic intervals, provider aggregates, process observations and lifecycle evidence are separate pinned sidecars. Nanosecond clocks use canonical uint64 decimal strings. Clock domains are not assumed interchangeable. Actual blocked-consumer overlap uses the actor-local observation of an immutable callback receipt followed by a successful whole native call and ready/inflight diagnostics. Watchdog deadlines are observed bounds, never an invented exact arm time.

## Commands

From the benchmark directory, `python telemetry_overhead.py prepare CONFIG NEW_PLAN` freezes generic configured paths and source/input pins. `python telemetry_overhead.py feasibility PLAN` runs only the original twelve-actor disabled cohort. `python telemetry_overhead.py run PLAN HOST_ADMISSION_SHA FEASIBILITY_ADMISSION_SHA` requires separately authenticated receipts bound to the already frozen plan digest. The plan stores admission paths, avoiding a circular hash. Root must independently admit artifacts, runtimes, providers, host reservation and feasibility before comparison. No shipped default admits a study.

The run controller owns one canonical new-session cell at a time. Cell children inherit its process group. Do not wrap the full run controller in a collector that assumes all its children remain in its own group. The maintained owner preserves canonical shared_failure, group_disposition and collect bodies. The prospective bounds are 60 seconds per cohort, 1800 seconds per study and one immutable fixed five-second first-failure cleanup cutoff. SDK cleanup remains externally bounded, including its own internal locks and cleanup allowance. Success restores the same original study deadline; failure adopts the original cohort winner without renewal. Expired cutoffs prohibit late publication.

Study output is limited to 8 GiB, temporary storage to 4 GiB and 20000 entries, with 200 GiB external and 64 GiB explicitly configured main-volume floors. Actor raw output is at most 16 MiB; interval receipts 4 MiB; private IPC frames 1 MiB. Provider snapshots retain only bounded latest real aggregates, finite keys and the exact explicit three-field resource. Provider errors latch irreversibly. Warmup flush and an actual aggregate snapshot precede gate arming. Healthy final aggregates and outage blocked/timeout evidence have different scopes. No network exporter or resource detector is introduced.

Python provider dependencies resolve from an explicitly pinned provider root only inside the exporter process; disabled base consumers do not import OTEL. Node uses a real provider with explicit resourceFromAttributes and a bounded custom exporter, not an accumulating InMemoryMetricExporter. Generated factory and control paths contain synthetic study controls only.

RSS observation currently supports Darwin only. It retains birth joins, missing and changed processes, sampler identity and sampling completeness; missing PID is never zero RSS. Python exporter processes and discovered resource trackers are disclosed. An empty owned group is not a universal descendant census or proof that arbitrary separate-session grandchildren were reaped. Node's stable-FD JSON read validates the opened file; it can observe an older complete atomic aggregate snapshot and does not claim a fresh lexical post-read inode join. Python mutable snapshot reads allow only three whole-read retries.

## Maintained structural contracts

Run `python -m unittest -v test_telemetry_overhead` and `node --test test_telemetry_overhead.mjs`. These use structural fakes and synthetic files, not real SDK/provider/native performance. POSIX benchmark discovery and the Node structural-contract invocation are included in the repository CI workflow. Ruff uses sdk/python/pyproject.toml. The canonical owner is excluded from formatting to preserve its reviewed authority bodies.

Source preparation, structural tests, numerical results, provider/lifecycle verification, host admission, measured overhead acceptance and release qualification are separate. Preparation and structural results alone never qualify a study or release; retain actual provider, context, resource and lifecycle receipts separately. Full independent receipts and the registered paired whole-block numerical decision remain required.

## Development validation

The initial integration source passed16 Python and8 Node structural contracts plus Ruff.
The first standalone-import Ruff failure and subsequent immutable-snapshot
propagation failure remain retained; neither was removed or relabeled.

The current Darwin ARM64 installed development packages also passed one original
disabled baseline: twelve actors,9643 compile/forget cycles, exact independently
authored rendering digests, original latency/progress/fairness/skew gates and
twenty complete owned-group RSS snapshots. All twelve actor acquisition births
join their successful terminals. Native graceful close returned normally and
the outer owner observed its group empty; no separate native-returncode receipt
or global descendant census is claimed. This is feasibility, with no reserved
host or enabled treatment measurement. See the execution tracker for raw pins.

Documentation changed after that run. Its retained exact preimages preserve
provenance; generate and authenticate a fresh catalog/plan before further
execution. Healthy/outage new-factory verification, dedicated-host admission,
complete paired comparison and independent full replay remain required.

## Native terminal receipts and current development limit

The coordinator retains the original SDK-owned worker Popen, pipe and I/O-thread
references before observation can fail. A successful cell now also requires
native_terminal.validated: graceful close returned normally, actual integer
returncode 0, original stdin/stdout closed, optional stderr closed, original I/O
thread no longer alive, and public cleanup_complete. Clean preclose PID/birth,
group and executable identity must match acquisition. The fixture does not add
a competing wait/poll/join or infer a native code from an empty parent group.
Failure preserves actual available observations and the original cutoff/error.

Python contracts now pass 28 methods, including four native-terminal and three
bounded failure-witness methods; all 21 original method bodies remain unchanged.
The cell witness retains fixed phase/slot and at most sixteen file-role/line
frames, without exception messages or context data. The original cutoff is
latched and armed before witness IO, and witness publication precedes canonical
failure notification. Earlier unreadable or expired ledgers permit no late IO.

Enabled healthy native feasibility currently fails at the first Node warmup
barrier. The parent receives actor-failed; the underlying Node exception is still
unknown. The retained Node aggregate contains valid native warmup metrics, but
there are no completed timed samples or successful cell/native terminal receipt.
Two actual native cleanup receipts retain disposal/kill errors. Later read-only
empty-group observations do not turn those receipts into successful cleanup.
Outage has not run. Separate prior synthetic real-provider checks passed all six
cases; see [their scoped result](telemetry-overhead-provider-check.md).

The pending Node snapshot/inline-diagnostic correction must be reviewed and
tested before another native attempt. Documentation changed after the retained
attempts, so freeze a fresh exact catalog/plan rather than reuse historical
descriptors. Dedicated-host admission, all eight paired blocks and independent
complete replay remain required for the less-than-five-percent overhead gate.
