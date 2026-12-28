# Endurance clock witnesses and paired journal replay

Package 02 records a suspend-aware clock on all three producer platforms.
The [observer and replay](../../benchmarks/endurance_clock_evidence.py) use the
standard library and OS clock APIs without importing CIGAR or trusting the
producer's success flags. This is a consistency check of submitted evidence.
It does not authenticate the host, clock readings or artifact provenance and
never sets `host_suspend_audit_qualified` or `release_qualified` to true.

## Producer registration

New frozen plans register `host_clock` with schema `cigar.host-clock.v2`, the
continuous clock source, timebase numerator/denominator, and the monotonic
clock implementation. macOS uses `mach_continuous_time` from libSystem, converted
to integer nanoseconds with `mach_timebase_info`. Linux uses `CLOCK_BOOTTIME`.
Windows x64 brackets the wall clock and
[QueryInterruptTimePrecise](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryinterrupttimeprecise)
with [QueryUnbiasedInterruptTimePrecise](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryunbiasedinterrupttimeprecise).
The first includes sleep and the second excludes it. Both use 100-nanosecond
ticks. Missing or inconsistent sources fail the study.

Each primary event records `monotonic_ns`, `wall_time_ns`, `boot_time_ns`, and
`monotonic_end_ns`. The monotonic readings bracket the wall and continuous clock
reads. Initial offsets between continuous and monotonic clocks are permitted:
the replay compares offset intervals rather than assuming identical epochs or
simultaneous reads. It allows one microsecond for conversion/clock resolution.
Observed brackets supply the remaining uncertainty, and their maximum span is
reported. A bracket longer than the existing five-second unexplained-gap limit
fails. An unavailable witness retains the original API row and an error class
before failing; it cannot become a successful observation.

Historical journals with three-field clocks and null macOS boot counters remain
unchanged. They cannot satisfy this new clock contract. Freeze a new producer
and study after this change; do not retrofit witnesses into an old run.

## Independent replay

The replay streams both newline-terminated journals, checks contiguous sequence
numbers, rejects duplicate keys, nonfinite values and truncated or oversized
records, and checks input hashes before and after analysis. It reconstructs the
process journal's exact event projection from primary events, including the
0.5-second sample rule after maintenance. Missing, additional or changed events,
different event times, or disagreeing worker/client PIDs fail. OS birth and RSS
qualification remain the separate process reducer's responsibility.

All continuous-minus-monotonic offset intervals must intersect. A disjoint
interval rejects the witnesses as suspension or inconsistency; it does not
attribute a cause from submitted numbers alone. Reported elapsed time must share
a consistent monotonic origin. The already registered five-second unexplained
gap bounds the unobserved delay between collecting elapsed time and appending an
event. Maintenance and completion also need monotonic duration witnesses.
Accelerating elapsed fields in both journals cannot substitute for elapsed host
time. Separate process replay still checks full duration, cadence, scheduling,
identities and memory bounds.

Wall-clock reversals and the largest adjacent wall-minus-monotonic offset change
are retained for review. NTP corrections can change wall time without suspension;
the replay does not silently equate a wall-clock step with sleep. Independent
operator review of clock source configuration, host sleep/power logs, wall-clock
adjustments, trusted timing, and dedicated-host conditions remains required.
Forged but internally consistent witnesses cannot be detected by this reducer.

```sh
python3.14 -I benchmarks/endurance_clock_evidence.py \
  --directory /absolute/frozen-study \
  --output /absolute/new-clock-review.json
```

Output creation is exclusive. Failure retains a failing receipt and exits 1.
Exit 0 means submitted clocks and paired event projection are consistent. It
does not qualify elapsed-time execution, authority, recovery or a release.
The producer runs this replay after closing both journals, also for diagnostics,
and retains its result while leaving external clock auditing explicitly pending.

The tests include synthetic suspension jumps, accelerated elapsed time, wall
corrections, non-simultaneous readings, failed witness retention, missing or
changed paired events, PID disagreements, malformed inputs and input drift.
Actual local clock API sampling is a functionality check; simulated duration
records do not demonstrate a 72-hour or 24-hour CIGAR run.
