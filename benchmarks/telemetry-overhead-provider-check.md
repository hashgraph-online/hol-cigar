# Optional real-provider factory contracts

These opt-in commands verify the maintained application meter factories against the installed SDK and separately installed optional providers. They are not ordinary test discovery targets and add no base-consumer dependency. They do not run a context worker, model, native workload or timing comparison. Synthetic content-free buffer observations deliberately use operation `compile`; that name does not claim a compile occurred.

Each runtime command executes all three cases in fresh exclusive directories:

1. **Healthy:** public buffer/isolated consumer, actual real-provider aggregate, exact explicit three-field SDK resource, finite public attributes, complete warmup flush and causal aggregate acknowledgment, then another event and final aggregate before cleanup.
2. **Outage:** establish the same valid warmup aggregate and no-flight boundary, create the factory's exact arm file, submit one synthetic event, retain the actual blocked-callback receipt, then require the SDK's configured 5000 ms watchdog timeout and cleanup. This is not native-call overlap evidence. Child timestamps stay in their own clock domain.
3. **Provider publication failure:** after a valid warmup aggregate, exclusively create the exact owned `aggregate.json.pending` fixture. The real periodic exporter must retain `provider-failed.json`; a subsequent event must trip the factory's irreversible failure latch and public SDK meter circuit. After observing that real failure, the checker makes an exclusive retained hardlink of its exact injected fixture, verifies both identities/body and link count two, then clears only the known injected source name. The final retained inode has link count one and its bytes are never discarded. A subsequent synthetic event must still trip the irreversible meter latch even though the injection is gone; the failure receipt and last valid aggregate remain unchanged. This closed private sole-writer protocol does not claim protection against malicious same-UID concurrent path substitution. This deliberately tests publication failure, not a privacy violation.

No SDK implementation, watchdog, provider version or public wire protocol is patched. Python uses the maintained coordinator's `factory_file` and both runtimes import the maintained factory bodies. No default resources/detectors or external exporters are introduced. Full actual module origins and explicit aggregate resources are retained. Each snapshot is bounded and latest-only; the check retains only finitely many case receipts.

## Inputs and ownership

Root supplies absolute source, installed SDK, provider and exclusive output roots. Python SDK root means the `cigar_sdk` directory; Node SDK root means the package directory containing `dist`. Python provider root is the pinned verification kit; Node provider root contains its `node_modules` and package.json.

Python command:

```
PYTHON -I -B telemetry_overhead_provider_check.py SOURCE SDK PROVIDER OUTPUT ROOT_START_NS ROOT_END_NS ROOT_FIRST_FAILURE_LEDGER
```

The Python command shares the original Root 30-second work end and canonical first-winner ledger. Its only failure cleanup allowance is the existing fixed five seconds. The Root canonical owner remains authoritative over all children and all SDK-internal cleanup paths. No new allowance is granted per case. The complete command, including SDK/provider/runtime initialization after dispatch, must fit the original owner budget.

Node command: `NODE telemetry_overhead_provider_check.mjs SOURCE SDK PROVIDER OUTPUT`. The caller must supply the original canonical 30-second owner as sole hard authority; the standalone command cannot prove that external ownership. Root's separate owner result supplies that proof. A supplementary 20-second cooperative guard starts at Node code entry; it is not equivalent to the Root deadline and performs no cross-clock conversion. All three cases and the unchanged 5000 ms watchdog fit within that one guard. On the first unexpected error Node attempts only bounded fixed-class/local-clock failure-marker retention, writes a fixed stderr line, and exits immediately: no await cleanup, no inner five seconds. If the cooperative end is exhausted the marker may be unavailable; the actual nonzero terminal and Root's original owner evidence remain authoritative. Root observes failure in its own clock and owns the single original fixed-five-second group cleanup. This functional tool does not qualify Node/Root deadline equivalence; the full study actor's causal ready binding is separate.

The prospective outer limits are 180 seconds aggregate, 30 seconds per command, one immutable fixed five-second first-failure cleanup, 256 MiB stage, 4 GiB temporary, 200 GiB external free and 64 GiB main-volume free. Root authenticates all source/runtime/provider/archive pins before and after and captures bounded stdout/stderr and original owner terminals. Missing receipts or incomplete cleanup remain failures/unknown, never synthesized success.

Python captures the original exporter PID/birth while live and retains a read-only reference to its multiprocessing `_popen` before SDK `Process.close()`. Its returncode is inspected only after SDK-owned close; the checker never waits on or monkeypatches it. The pinned SDK cleanup terminates a live exporter even on healthy close, then joins and may kill if necessary; an observed integer 0/-SIGTERM/-SIGKILL is retained and checked against that actual implementation contract. A healthy preclose public ready state, valid final aggregate and same live birth are separate assertions. Root source01 incorrectly required healthy returncode zero; its failed attempt remains retained. That later incorrect assertion is not identified as the earlier ValueError cause: source01 did not retain that source point. Source02 retains bounded fixed step/file-role/frame-line diagnostics after the original cutoff has latched and armed, before canonical ledger notification, without raw exception text. Later PID absence/reuse/unknown observation is distinct from that wait result. An actual resource tracker is disclosed where observed, without stop/reset or reaping authority. Node records the factory's actual Worker thread ID and shared actor PID; public cleanup_complete is not an invented Worker exit code. Empty process groups are not a universal descendant census.

All source/runtime/provider/cell/measurement admissions remain separate. A successful functional check does not establish full enabled-study feasibility, dedicated-host admission, overhead below five percent, or release qualification. Optional providers are required only for these explicit opt-in commands.

## Source02 failure evidence correction

The failed source01 attempt remains immutable: its original ValueError point was not retained, the first healthy aggregate was valid, and a later healthy-close returncode was -SIGTERM. These facts do not establish that returncode caused the earlier exception. No Node case was attempted.

Source02 retains at most sixteen traceback file-role/line frames and a fixed source-step label, without exception messages, arguments, locals or arbitrary paths. The original Budget first-failure callback runs only after its original cutoff is latched and armed. It first adopts or refuses an earlier canonical ledger, then writes an exclusive bounded 4096-byte source witness before publishing a new canonical ledger that notifies the Root monitor. An expired/unreadable earlier winner permits no late diagnostic IO. This ordering does not guarantee persistence through arbitrary hard termination; unavailable witnesses remain unknown.

## Verified development result and remaining qualification

The corrected Root03 run passes21 Python contracts and all six actual
real-provider cases against installed DarwinARM64 development packages:
Python3.14.7/provider1.44.0 and Node24.19.0/provider2.11.0. The16 original Python
method ASTs are unchanged; five additional deterministic filesystem regressions
exercise replacements before open, during read, after finalfstat, all-three-attempt
exhaustion/FD closure, and immediate invalid leaf/JSON refusal.

The first attempt's error point remains unknown. The second source witness
locates an initial lstat/open-fstat mismatch in an explicitly mutable aggregate
read. The reader now checks regular/size bounds at every boundary and retries
only identity drift for that role, up to the same three full attempts. Immutable
sources remain immediate failures. Open uses O_NOFOLLOW plus O_NONBLOCK so a FIFO
substitution can be refused without waiting for a writer. Both actual failures
and their raw/source receipts remain retained.

Each healthy aggregate advances counters/histogram counts and sums1to2; outage
reports recorded1/unknown1/timeout; a cleared publication fault still reports
recorded1/partial1/meter in both runtimes. Python's three actual exporter
returncodes are-15 under SDK-owned cleanup. All five original canonical command
owners return0 with streams closed, no retained owner/cleanup error, and observed
empty own groups. This is not universal descendant-reaping or Node thread-exit
authority. No context worker is invoked. Native overlap, enabled full-study
feasibility, dedicated-host admission, complete eight-block comparison and
less-than5% overhead qualification remain pending.

Raw Root03 result SHA256:
`95fa376ee39757d9a8485c573c4a78130f5b90704093cf0f597c864f4487ea58`.
Independent stdlib replay checks9690 distinct pins, including9620 original
inputs, and all metric/resource/origin/ownership receipts; its SHA256 is
`c0ee795bbef4fd7ba26873aab0127367ae09669385caa68bfb95117b7c78a100`.
The result is scoped to these development inputs. Historical descriptors must
not execute against later changed source/documentation paths; prepare fresh
manifests and admissions before further work.
