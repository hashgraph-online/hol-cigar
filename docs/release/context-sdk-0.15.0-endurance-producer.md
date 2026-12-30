# Frozen endurance producer

Development implementation for package 02. The new
[producer](../../benchmarks/broker_endurance.py) connects the retained twelve-agent
workload to the independent [process reducer](../../benchmarks/endurance_evidence.py).
It supports macOS ARM64, Linux x86-64 and a Windows x64 producer path awaiting
native qualification. The [Windows runbook](context-sdk-0.15.0-windows-telemetry.md)
describes candidate verification, the separate fault matrix and combined replay.

The harness reuses the legacy workload and adds installed-package identity
checks when given a distribution descriptor. Select `uninterrupted`, `recovery`
or `windows-mixed`. Results always set `release_qualified=false`. Independent
API, host, platform and release review remain separate requirements.

## Freeze before execution

Use the final clean-installed wheel/npm packages and native build receipt. The
Python path names the installed `cigar_sdk` directory. The Node path names the
installed package root containing `dist`, `native` and `package.json`.

```sh
python3 benchmarks/broker_endurance.py freeze \
  --directory /absolute/new-uninterrupted-run \
  --worker /absolute/trusted/cigar-context-worker \
  --native-build /absolute/qualified/native-build.json \
  --python-sdk /absolute/installed/cigar_sdk \
  --node-package /absolute/installed/node_modules/@hol-org/cigar \
  --python-archive /absolute/release/candidate.whl \
  --node-archive /absolute/release/candidate.tgz \
  --node /absolute/trusted/node \
  --sdk-commit FULL_40_CHARACTER_SOURCE_COMMIT \
  --study uninterrupted --purpose acceptance --dedicated-host
```

Replace the illustrative paths and commit before executing this command. The
operator's `--dedicated-host` declaration requires retained environment evidence
and review; the harness cannot prove isolation from a Boolean. Omit it for shared
host diagnostics. No cloud resources, model calls or company data are used.

An acceptance uninterrupted profile is exactly 72 hours. A recovery profile is
exactly 24 hours with 23 scheduled worker replacements. The Windows mixed profile
requires Windows x64, a candidate descriptor and 24 hours without replacement.
Acceptance also requires a dedicated host declaration. Maintenance periods remain
fixed: mutation 60 seconds, proposals 300, revocation 600 and renewal 120. Use
`--storage-mode sqlite-checkpoint.v1` (default) or `--storage-mode sqlite-rows.v1`
to register the storage implementation. The rows profile requires compatible
SDK/worker bytes and fails without fallback on an unsupported combination. Worker
replacement exists only in the recovery profile. Shortening acceptance fails
before creating the run directory. For a bounded harness check use
`--purpose diagnostic --seconds 60`; its incomplete elapsed time cannot be
converted into acceptance evidence.

Freeze checks every installed package member against its archive and rejects
missing, changed or unarchived files, unsafe archive paths and symlinks. The
explicit worker must occur byte-identically in both distributions and match a
successful clean native build receipt. Acceptance also requires the SDK and
native source commits to match. The source commit is a declared registration
identity; the independent release audit still has to verify source-to-artifact
provenance. This producer does not verify publisher signatures or hermetic builds.

The new directory receives retained archives, worker, native build receipt,
execution SDK modules, workload and harness bytes, release plan, and two frozen
plans. Per-file hashes bind execution inputs; `memory-plan.json` binds all eight
required memory-study artifact identities. The Node execution closure is its
archived `dist` content plus an explicit local ESM marker; the Python closure
excludes cached bytecode and bundled native copies, using the separately bound
worker. Third-party dependency installation, startup customization and environment
qualification remain part of the independent clean-install/runtime audit.

## Run the frozen harness

```sh
/absolute/frozen/python /absolute/new-uninterrupted-run/harness/broker_endurance.py \
  run --directory /absolute/new-uninterrupted-run
```

Use the same Python 3.14 interpreter and supported Node 24.x executable as freeze
(at least 24.10). Both executable
hashes are rechecked, as are frozen SDK, worker, harness and fixture inputs.
By default execution uses copied modules and the explicit worker. With
`--candidate`, the host and actors use the original installed modules and
bundled Python worker. They check module paths and entry digests. The producer
checks the installed packages against the archives before and after execution
and retains a copy of the distribution descriptor. A changed input fails
validation, including the actual loaded locations and bytes of every imported
harness helper. A source-tree invocation cannot substitute current helper code
for the registered copies. Both journals use exclusive creation, so interrupted runs cannot
resume or replace an earlier transcript.

`observations.jsonl` retains twelve-client cycles, content-free timings, rendered
digests, host maintenance assertions and sampled RSS. Failed operation replies
are retained before validation. `process-observations.jsonl` is a separate bounded
stream consumed by the independent reducer. It records fourteen roles: host,
worker, six Python actors and six Node actors. It pairs start/sample/maintenance/
completion rows with the primary journal and skips sub-0.5-second duplicate RSS
samples after maintenance. Each journal is limited to 2 GiB; process rows are
limited to 64 KiB. Evidence storage must accommodate both journals, frozen inputs
and the SQLite store.

Primary rows now retain bracketed monotonic, wall and suspend-aware clock
witnesses. macOS uses `mach_continuous_time`, Linux uses `CLOCK_BOOTTIME` and
Windows uses precise interrupt time. The frozen plan binds the source/timebase and
the [independent clock replay](context-sdk-0.15.0-endurance-clocks.md) rejects
inconsistent offsets, reported elapsed time and paired journal projection.
Independent review of suspension and clock corrections is still required;
`independent_host_clock_audit_pending=true` makes this remaining gate explicit.
A consistent submitted journal alone does not authenticate the clock witnesses.

The Windows sampler hashes the PID and creation time from
[GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes).
It checks liveness before and after reading the working set through
[GetProcessMemoryInfo](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getprocessmemoryinfo)
on the same handle. The macOS sampler uses `proc_pidinfo` process-start timestamps and resident bytes.
The Linux sampler hashes kernel boot identity, PID and `/proc/PID/stat` start
ticks, then reads `VmRSS`. It checks the start identity before and after RSS
collection, refusing a sample if the process disappears or changes. A birth ID
comes from the OS, rather than PID alone. Process names, owners, environment and
command lines are not emitted. OS samples are sequential observations, not
simultaneous allocation snapshots or exact memory peaks.

The application host and actors remain alive while the existing workload checks
renewal, revocation, changes and proposals. Recovery constructs a new worker and
fresh grants; old source authority, contexts, staging and reviews cannot revive.
Unexpected process replacement or a missing observation is rejected by the
independent reducer. A recovery pass does not demonstrate a worker memory plateau.

## Interpret results

After cleanup, a complete primary transcript is replayed using the retained
operation checker and independent clock/projection checker. A full-duration run
is also replayed with the independent
process reducer. Short diagnostics retain their process stream but do not run a
full-duration reduction, and report `process_memory=null`,
`memory_and_cadence_qualified=false` and `short_diagnostic=true`.

The result binds both raw journals and the frozen plan. Failures retain an
`incomplete` result, exception class and content-free frame locations. An
acceptance process-memory failure exits unsuccessfully. Passing the authored
primary assertions does not establish an independent authority oracle; the
combined result explicitly leaves API/authority and platform qualification
pending. Preserve every failed directory and preregister a new run after changes.

Development checks exercise actual local process births, disappearance and
sampling races, archive/path bindings, quota/no-resume behavior and paired role
mapping. Synthetic full-duration reducer fixtures remain validator tests; they
are not elapsed CIGAR runs. The bounded twelve-client diagnostic is a harness
integration check using published 0.14.0 controls, not candidate endurance evidence.

Before acceptance, complete the independent operation replay and environment/
dependency inventory, freeze final distribution bytes, and reserve dedicated
macOS and Linux hosts. Execute each uninterrupted and recovery study separately.
Windows sustained tests and all seven installed native target checks remain
mandatory for the declared platform coverage.

## Optional mixed-client Node resource diagnostics

During freeze, add `--purpose diagnostic --seconds 60
--resource-sample-seconds 10` to the explicit artifact command above. The
sampling interval is an integer from1 through300 seconds. Acceptance refuses
this option; omitting it preserves the original workload configuration. Use a
fresh destination for each separately registered SDK/runtime control.

The frozen harness includes `mixed_memory_resources.py` and
`node_sdk_resources.mjs`. Six existing Node actors are sampled after a normal
cycle under one shared five-second deadline, without worker or actor replacement.
There is no catch-up burst for missed sampling slots. All normal maintenance
periods and progress checks still apply; sampling adds diagnostic overhead.
No forced GC, private SDK handles or profiler is enabled.

An exclusive `node-resource-observations.jsonl` stream records numeric process,
heap/external/ArrayBuffer and active-resource measurements, actual harness
retention counts and available public SDK lifecycle counters. Each actor reply
is limited to64KiB and the journal to2GiB. ArrayBuffers is included in external;
never sum those fields. Missing SDK counters remain null and unavailable.
Socket/listener/timer ownership remains unobserved; aggregate process resource
counts cannot establish SDK ownership.

Malformed replies retain only byte count, SHA-256, failure class and actor PID.
Other requested replies drain within the original deadline before rejection;
timeout or process loss aborts without retry. Independent replay validates the
closed numeric schema, original actor ordering/PIDs, shared deadline, sequence,
sampling gaps, first/final coverage and journal digest. Result metadata binds
this stream and explicitly sets its `release_qualified=false`.
These diagnostics do not establish plateau, causality, original-runtime
compatibility or any endurance gate. Preregister and review real artifact/runtime
controls before executing them.
