# Telemetry overhead integration tools

These versioned benchmark tools prepare and execute the original mixed twelve-slot SQLite workload. Even slots use Python, odd slots Node; each retains two warmups, a 3000 ms measurement window, one lane, 10000 cycles and 5000 ms SDK call limits. Compile timing includes context and rendering-hash checks. The historical private Python result hook is omitted in every treatment; absolute performance is not interchangeable with historical runs.

The independent numerical reducer remains separate. Raw actor samples retain its exact schema; monotonic intervals, provider aggregates, process observations and lifecycle evidence are separate pinned sidecars. Nanosecond clocks use canonical uint64 decimal strings. Clock domains are not assumed interchangeable. Actual blocked-consumer overlap uses the actor-local observation of an immutable callback receipt followed by a successful whole native call and ready/inflight diagnostics. Watchdog deadlines are observed bounds, never an invented exact arm time.

## Commands

For the installed 0.15.0 candidate, follow the
[qualification runbook](../docs/release/context-sdk-0.15.0-windows-telemetry.md).
`telemetry_candidate.py` verifies the closed seed-17 registration, independently
rendered references and archive membership before creating the plan.
`telemetry_overhead.py functional PLAN` runs only healthy and outage diagnostics.
Actors wait for the exporter to close its blocked-callback record before
reading it. The SDK watchdog keeps its original deadline.

`telemetry_installed_replay.py` checks the pinned inputs, process identities,
meter attributes, event counts, complete blocked-call intervals and terminals
without importing the SDK or provider. Only `--kind study` accepts the paired
manifest and invokes the 48-comparison reducer. `qualification_replay.py`
also checks Windows endurance and storage under the same candidate digest.

From the benchmark directory, `python telemetry_overhead.py prepare CONFIG NEW_PLAN` freezes generic configured paths and source/input pins. `python telemetry_overhead.py feasibility PLAN` runs only the original twelve-actor disabled cohort. `python telemetry_overhead.py run PLAN HOST_ADMISSION_SHA FEASIBILITY_ADMISSION_SHA` requires separately authenticated receipts bound to the already frozen plan digest. The plan stores admission paths, avoiding a circular hash. Root must independently admit artifacts, runtimes, providers, host reservation and feasibility before comparison. No shipped default admits a study.

The run controller owns one canonical new-session cell at a time. Cell children inherit its process group. Do not wrap the full run controller in a collector that assumes all its children remain in its own group. The maintained owner preserves canonical shared_failure, group_disposition and collect bodies. The prospective bounds are 60 seconds per cohort, 1800 seconds per study and one immutable fixed five-second first-failure cleanup cutoff. SDK cleanup remains externally bounded, including its own internal locks and cleanup allowance. Success restores the same original study deadline; failure adopts the original cohort winner without renewal. Expired cutoffs prohibit late publication.

Study output is limited to 8 GiB, temporary storage to 4 GiB and 20000 entries, with 200 GiB external and 64 GiB explicitly configured main-volume floors. Actor raw output is at most 16 MiB; interval receipts 4 MiB; private IPC frames 1 MiB. Provider snapshots retain only bounded latest real aggregates, finite keys and the exact explicit three-field resource. Provider errors latch irreversibly. Warmup flush and an actual aggregate snapshot precede gate arming. Healthy final aggregates and outage blocked/timeout evidence have different scopes. No network exporter or resource detector is introduced.

Python provider dependencies resolve from an explicitly pinned provider root only inside the exporter process; disabled base consumers do not import OTEL. Node uses a real provider with explicit resourceFromAttributes and a bounded custom exporter, not an accumulating InMemoryMetricExporter. Generated factory and control paths contain synthetic study controls only.

RSS observation currently supports Darwin only. It retains birth joins, missing and changed processes, sampler identity and sampling completeness; missing PID is never zero RSS. Python exporter processes and discovered resource trackers are disclosed. An empty owned group is not a universal descendant census or proof that arbitrary separate-session grandchildren were reaped. Node and Python aggregate reads permit at most three whole-read retries only for explicitly mutable snapshot identity drift. Node joins initial lexical/opened FD/post-read FD/final lexical identities, validates opened type and size, and closes every FD. Immutable inputs refuse identity drift immediately.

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
or global descendant census is claimed. This historical disabled run is feasibility, with no reserved
host or enabled treatment measurement at that point. See the execution tracker for raw pins.

Documentation changed after that run. Its retained exact preimages preserve
provenance; generate and authenticate a fresh catalog/plan before further
execution. Later healthy/outage functionality is documented below. Dedicated-host admission,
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

Python contracts now pass 30 methods, including four native-terminal, three
bounded failure-witness and two closed actor-failure contracts; all original
28 method bodies are preserved. Node passes 13 cases, preserving all original
eight callback bodies and adding five snapshot/diagnostic regressions.
The cell witness retains fixed phase/slot and at most sixteen file-role/line
frames, without exception messages or context data. The original cutoff is
latched and armed before witness IO, and witness publication precedes canonical
failure notification. Earlier unreadable or expired ledgers permit no late IO.

Enabled healthy and outage native feasibility now pass on the installed Darwin
ARM64 development packages. Independent replay verifies all twelve actor
terminals, actual native graceful exit 0, closed pipes/stopped SDK I/O thread,
raw numerical/context-digest parity and timed-phase resource completeness.
Healthy completed 9812 compile/forget cycles; outage completed 9870 and proves
all twelve actors completed native operations during an actual blocked callback,
then retained timeout/unknown under the original 5000ms watchdog. Metric replay
verifies exact resources, histogram counts and complete observed-event accounting,
including dropped/queued/unknown outage events. Setup retains incomplete discovery
samples; declared timed-phase sampling includes synchronized-start waiting.

Earlier native setup failures and their cleanup errors remain retained; the
underlying historical Node exception remains unknown. The deterministic snapshot
race regressions establish a separate defect. Prepare-root05 passed all five
commands but its wrapper failed a TAP-only post-command parser against Node's
spec output; independent review admits those completed command receipts without
relabeling the wrapper or rerunning passing tests. See the execution tracker
for exact raw/result/review pins and the scoped prior synthetic-provider checks
in [their result](telemetry-overhead-provider-check.md).

Node failure diagnostics carry at most eight enum file-role/line claims inside
the existing actor-failed frame. JavaScript rendered stack claims are not
authenticated code-object evidence. Parent validation rejects arbitrary fields
and forwards the bounded claim before the same canonical failure notification;
the existing fixed cutoff is already latched and armed.

Documentation changed after the runs, with exact preimages retained. Freeze
fresh descriptors before new execution. Dedicated-host admission, a fresh matching
disabled baseline, all eight paired blocks and independent complete replay remain
required for the less-than-five-percent overhead gate. These functional cells
do not qualify a release or satisfy the separate endurance/platform gates.
