# Windows endurance and installed telemetry qualification

**Open as of 2026-12-16.** The available host was a shared macOS ARM64 machine.
The [diagnostic record](context-sdk-0.15.0-windows-telemetry-diagnostic.json)
identifies the installed inputs, original attempts and independent review.
The Windows run, Windows fault matrix and dedicated paired study have no results.

## Pin the candidate

Use one independently resolved distribution descriptor for both hosts. The
candidate for [PR 52](https://github.com/hashgraph-online/hol-cigar/pull/52)
was `f478ccce26f6a1e4c56caef2328a35e83e1d3211`. The first and second hosted
builds agreed on all 11 archive lengths and digests. The descriptor below
belongs to the first hosted build. Its hashes are historical. For a new
candidate, independently compare both hosted builds, retain the agreed commit
and descriptor digest, then set `$Commit` and `$Descriptor` to those reviewed
values before running the commands below. A new candidate requires fresh evidence.

| Input | SHA-256 |
| --- | --- |
| `candidate.json` | `b5e7e6ebc42ad5db17361abe4bc88903d2756d9a421d1823d243f5b3dd1fad4f` |
| Windows x64 wheel | `e95e7d569e85a11d45a5055f75cd41484222f3de05fef5af616a3d4c8daa5186` |
| Windows x64 worker | `82c01cee911c0044ba0cf7bccdb8a1263e06900ac76e2dd824263d415577c1e6` |
| macOS ARM64 wheel | `fcf261fdec6c9c1b2400ea3df9e38c1133f3d79b8f1881b2a39b1614d97c8fb1` |
| macOS ARM64 worker | `050e7386b04af3111b6ab1199418a7d5c08dfc83733b599a982cc65f5cf01341` |
| Shared npm tarball | `0095eeea878325a6f87028151807201a413c684d2552041912a49e3cd594a076` |

On each host follow the [offline install procedure](context-sdk-0.15.0-installed-qualification.md)
with `kind=candidate`, the matching hosted wheel, shared npm archive, Python
3.14 and Node 24.10 or later within 24.x. Keep `plan.json`, `result.json`,
all dependencies, probes, installed files and logs. Require `passed=true`.
Use a clean harness checkout with identical file bytes on the reviewer and
producer hosts. All output roots below must be new. Preserve failed attempts.

## Windows x64

Reserve a dedicated machine with sleep disabled for the entire study. Retain
reservation, OS, CPU, virtualization, power, clock, volume and competing-work
evidence. The host declaration alone cannot demonstrate isolation. Run from
the repository root in PowerShell. Set `$Dist` to the absolute hosted
distribution directory and `$Root` to an existing external evidence directory
containing `installed` from the offline install. Use short local paths.

```powershell
$ErrorActionPreference = "Stop"
if ($Commit -cnotmatch '^[0-9a-f]{40}$' -or $Descriptor -cnotmatch '^[0-9a-f]{64}$') {
    throw "Set the independently reviewed commit and descriptor digest first"
}
$Candidate = "$Dist\candidate.json"
if ((Get-FileHash $Candidate).Hash -ne $Descriptor) { throw "Unexpected candidate" }
$Install = Get-Content -Raw "$Root\installed\result.json" | ConvertFrom-Json
$Inputs = Get-Content -Raw "$Root\installed\plan.json" | ConvertFrom-Json
if (!$Install.passed -or $Inputs.source_commit -ne $Commit -or $Inputs.platform -ne "win32-x64") {
    throw "Check the installed Windows candidate"
}
$Python = "$Root\installed\python\Scripts\python.exe"
$Day = "$Root\windows-mixed"
$Freeze = @(
    "--directory", $Day, "--candidate", $Candidate, "--sdk-commit", $Commit,
    "--native-build", "$Dist\workers\win32-x64\build.json",
    "--worker", $Install.probes.python.worker_path,
    "--python-sdk", $Install.probes.python.package_root,
    "--node-package", $Install.probes.node.package_root,
    "--python-archive", $Inputs.wheel.path, "--node-archive", $Inputs.npm.path,
    "--node", $Inputs.node.path, "--study", "windows-mixed", "--purpose", "acceptance",
    "--storage-mode", "sqlite-checkpoint.v1", "--dedicated-host"
)
& $Python -I -B benchmarks/broker_endurance.py freeze @Freeze
if ($LASTEXITCODE) { throw "Freeze failed" }
$PlanHash = (Get-FileHash "$Day\plan.json").Hash.ToLowerInvariant()
```

Retain the printed plan digest independently before starting. Use the installed
Python interpreter to run the frozen script. Allow the full 86,400 seconds
plus setup, shutdown and reduction time. A smoke run uses its own directory,
`--purpose diagnostic --seconds 605` and no dedicated declaration on a shared
host. It cannot contribute elapsed time to acceptance.

```powershell
& $Python -I -B "$Day\harness\broker_endurance.py" run --directory $Day
if ($LASTEXITCODE) { throw "Preserve the failed run" }
```

Expect six Python actors, six Node actors, one host and one worker, stable
process identities, one-second cadence, 1,439 mutations, 287 proposal rounds,
143 revocations and 719 renewals. There are no scheduled restarts. Enforce
the existing [memory and cadence limits](context-sdk-0.15.0-endurance-evidence.md)
including the worker plateau. Keep both journals and the entire frozen tree.

### Separate storage faults

Only run after the cadence study has stopped. **The disk-full case deliberately
exhausts the free space on the designated drive.** Have the operator mount
a local fixed, disposable 8–256 MiB NTFS volume on a separate drive letter.
It must contain only an empty `CIGAR-DISPOSABLE-VOLUME` marker and optional
Windows system metadata. Use a fresh volume for each attempt. Set `$Scratch`
to its absolute drive root. Keep the distribution, tools, system, installed
runtimes, logs and evidence elsewhere. The harness neither creates volumes
nor changes quotas. It releases its own temporary fill file before reopening.

```powershell
$FaultArgs = @(
    "--candidate", $Candidate, "--candidate-sha256", $Descriptor, "--commit", $Commit,
    "--endurance", $Day, "--plan-sha256", $PlanHash, "--output", "$Root\faults",
    "--pressure-volume", $Scratch
)
& $Python -I -B benchmarks/installed_storage_faults.py @FaultArgs
if ($LASTEXITCODE) { throw "Preserve the failed fault matrix" }
```

Keep the separate fault plan hash, all inputs, damaged copies, quarantined
migration destination and restored stores. Both SQLite modes test worker loss
after acknowledgment and before commit, stale authority, malformed and truncated
state, wrong domain, denied writes, capacity exhaustion, recovery, backup and
restore. Checkpoint migration also requires interruption before acknowledgment
and verified migration to a fresh destination. This does not simulate power loss.
The Node probe reopens Python maintenance results. The independent decoder
compares committed state with the fixture and checks recorded database digests.

## Registered telemetry study

Use a **separately reserved macOS ARM64 host** for the current process-group
observer. Keep at least 200 GiB free on the evidence volume and 64 GiB on the
main volume. Preserve the [registered protocol](../proposals/context-sdk-0.15.0-telemetry-overhead-protocol.md).
Use absolute paths. Set `INSTALL` to the installed output, `DIST` to the same
distribution, `COMMIT` to the resolved commit, `VOLUME` to the reserved evidence
parent and `REG` to a new plan directory. `ORDER` identifies the archived
`telemetry-overhead-order-reference-root01.json` and independent render
reference. `PROVIDERS` identifies `telemetry-overhead-current-inputs-root04.json`
with its verified Python 1.44.0 and JavaScript 2.11.0 provider trees. Resolve
those catalogs on the host before freezing. Only provider files from the old
catalog are used. The SDKs and runtimes come from the new installation.

```sh
PY="$INSTALL/python/bin/python"
"$PY" -I -B benchmarks/telemetry_candidate.py \
  --installed "$INSTALL" --candidate "$DIST/candidate.json" --commit "$COMMIT" \
  --order "$ORDER" --providers "$PROVIDERS" --volume "$VOLUME" --output "$REG"
"$PY" -I -B benchmarks/telemetry_overhead.py feasibility "$REG/plan.json"
```

Record the printed plan hash as `TELEMETRY_SHA`. Review the disabled baseline
with the SDK-free command below. An optional `functional` run and replay use
their own roots and cannot enter the paired estimates. Do not compare disparate
diagnostic timings. A previous run's plan, baseline or reservation cannot be reused.

```sh
python3.14 -I -B benchmarks/telemetry_installed_replay.py \
  --kind feasibility --plan "$REG/plan.json" --plan-sha256 "$TELEMETRY_SHA" \
  --candidate "$DIST/candidate.json" --candidate-sha256 "$DESCRIPTOR" \
  --commit "$COMMIT" --output "$REG/feasibility-review.json"
```

Obtain authenticated `host-admission.json` and `baseline-review.json` under
`REG` with the same `plan_sha256`. The `cigar.telemetry-overhead.dedicated-host.v1`
receipt requires a reservation valid past the 30-minute budget, no suspension
or competing benchmark, hardware and power receipts and disclosed virtualization.
The `cigar.telemetry-overhead.baseline-review.v1` receipt requires an independent
passing baseline-only review. The replay output does not issue either admission.
Use their independently verified SHA-256 values in the original order.

```sh
"$PY" -I -B benchmarks/telemetry_overhead.py run "$REG/plan.json" "$HOST_SHA" "$BASELINE_SHA"
```

The study requires eight seed-17 blocks of disabled, healthy and outage cells.
Each of the 24 cells uses new processes and a fresh store. Retain all 288 actor
records, owner receipts, metrics, callback intervals and failed attempts. A
strictly sub-5% median paired ratio increase is required separately for both
enabled modes, twelve slots and two operations. The reducer reports 48
comparisons and 10,000 shared block bootstrap draws. Do not pool the slots.

## Combined independent replay

Keep the original telemetry input and output paths available. On the reviewer
host, use a byte-preserving copy of the Windows run and fault directories,
including empty directories. Supply independently retained hashes of all three
plans and the distribution descriptor. Use an isolated Python without SDK or
provider imports. A changed input, missing cell, new process birth mid-cell,
missing outage overlap or incomplete Windows matrix fails review.

```sh
python3.14 -I -B benchmarks/qualification_replay.py \
  --candidate "$DIST/candidate.json" --candidate-sha256 "$DESCRIPTOR" --commit "$COMMIT" \
  --endurance "$DAY" --plan-sha256 "$DAY_SHA" \
  --faults "$FAULTS" --fault-plan-sha256 "$FAULT_SHA" \
  --telemetry-plan "$REG/plan.json" --telemetry-plan-sha256 "$TELEMETRY_SHA" \
  --output "$REVIEW"
```

Only `--diagnostic` selects a short mixed run and unpaired telemetry records.
The combined verifier recomputes the submitted journals, reopens the stores
and checks the descriptor, source tree, platform archives, installed member
digests and native workers. A matching candidate and npm archive are required
across the two platforms. Audit original attempt completeness, host reservation,
physical volume, clock and source provenance separately before signing off.
`release_qualified` always remains false in this tool.
