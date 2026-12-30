# CIGAR 0.15.0 independent endurance memory evidence

Status: development evidence contract. The reducer and its synthetic negative
tests are implemented. A [frozen producer](context-sdk-0.15.0-endurance-producer.md)
now connects the twelve-client workload on macOS ARM64, Linux x86-64 and
[Windows x64](context-sdk-0.15.0-windows-telemetry.md). No
72-hour or 24-hour candidate study is claimed by this document. Platform runs,
exact-artifact checks and separate
API/authority replay remain required.

The read-only [reducer](../../benchmarks/endurance_evidence.py) checks process
identity, RSS, observation continuity and maintenance scheduling independently of
the SDK and native worker. Its narrow result cannot qualify scope enforcement,
data recovery, task outcomes or the whole release. Those checks need the primary
operation transcript and independent artifact/runtime verification.

## Register the study before execution

Use `endurance_evidence.configuration(study, purpose, platform, source_commit,
artifacts)` to produce a `cigar.endurance-memory-plan.v1` JSON object. Freeze it
before candidate scoring. All fields are required; unexpected fields fail:

- Choose `uninterrupted` (72 hours), `recovery` (24 hours) or `windows-mixed`
  (24 hours on Windows x64 without restarts) for `study`. The Windows profile
  scores all fourteen processes, including the worker.
- `purpose`: `acceptance` or `diagnostic`. Diagnostics never qualify.
- `platform`: `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, or
  `x86_64-pc-windows-msvc`. Each result applies only to the declared profile.
- `source_commit`: a full lower-case Git SHA-1.
- `artifacts`: SHA-256 values for `worker`, `python_archive`, `node_archive`,
  `python_executable`, `node_executable`, `producer`, `reducer`, and `fixture`.

The reducer checks its own bytes against the registered hash. Other artifact
hashes are registration identities; an independent installed-file verification
must establish that the producer actually executed them. Recording a hash alone
does not provide that verification. `plan_sha256` in the result hashes the plan's
canonical JSON (sorted keys and compact separators), rather than its whitespace.

The fixed limits follow the authorized release plan. There are no threshold
overrides for acceptance runs. The initial record's `dedicated_host` declaration
must be supported by retained host/environment observations and operator review;
the reducer cannot independently prove host isolation from that Boolean.

## Process observation stream

The producer writes newline-terminated JSON objects to a new journal. Every row
has a contiguous integer `sequence` beginning at zero, `kind`, and finite
monotonic `elapsed_seconds`. A run starts at zero and cannot resume or combine
an earlier journal. Each row is limited to 64 KiB; the stream is limited to 2 GiB.
Duplicate JSON keys, nonfinite values, unexpected fields and partial lines fail.

`processes` is an exact mapping of fourteen roles: `host`, `worker`,
`python-0` through `python-5`, and `node-0` through `node-5`. Each value contains
exactly `pid` (positive integer), `birth_id` (SHA-256 of the OS process start
identity), and `rss_bytes` (positive integer). The process start identity must be
obtained from the OS, independently of PID alone, to detect PID reuse. The host
is the coordinating application process, not a count of every host process.

| Kind | Additional fields | Required behavior |
| --- | --- | --- |
| `start` | `processes`, `dedicated_host`, `forced_gc` | First row, time zero; `forced_gc` must be false. |
| `sample` | `processes` | All process identities remain stable; sample cadence is between 0.5 and 5 seconds outside maintenance. |
| `maintenance-start` | `phase`, `number` | Begin the next registered event at its due time or within 30 seconds. |
| `maintenance-end` | `phase`, `number`, `processes` | Match the start and finish within 30 seconds; sample identities and RSS. |
| `complete` | None | Finish the full registered duration, within 30 seconds of its end. |
| `final-verification` | None | Final row, at most 30 seconds after completion. |

Maintenance periods are mutation every 60 seconds, proposal every 300 seconds,
revocation every 600 seconds, and renewal every 120 seconds. Only the recovery
study has worker restart every 3,600 seconds. The event at the exact duration
boundary is outside the run: a recovery study requires exactly 23 restarts.
Host/client replacement fails both profiles; any worker replacement fails
uninterrupted qualification. Recovery requires a distinct worker birth identity
for each restart. Maintenance bounds apply individually; API replay must also
check the event's actual work and outcomes.

The reducer computes each process's hourly RSS medians after the two-hour warmup,
then fits a least-squares trend over all complete post-warmup hours. For an
uninterrupted run, the slope must be at most 0.25 MiB/hour. The median of samples
in the final two hours must be no more than the larger of 5% or 16 MiB above the
median of samples in the first two hours after warmup. These windows are half-open
intervals; a sample at the exact duration boundary does not enter memory scoring.
No hourly window may be omitted. Sampled aggregate RSS must stay below 2 GiB.

Both studies require every continuously running process to pass the slope and
end-window checks. The result records this in `persistent_processes_plateau_passed`.
In recovery this covers the host and twelve clients. Worker medians span the
23 replacements, so the all-process `memory_plateau_passed` field is null and
`memory_plateau_applicable` is false. The 72-hour study measures the worker
across one lifetime. Frozen studies retain their original reducer identity.
V8 heap/external/ArrayBuffer and other resource diagnostics belong in a separately
bounded content-free journal, avoiding changes to this strict RSS contract.

## Read-only replay

After the producer closes the journal:

```sh
python3 benchmarks/endurance_evidence.py \
  --plan /absolute/study/memory-plan.json \
  --observations /absolute/study/process-observations.jsonl
```

The result binds the complete raw observation bytes with SHA-256 and reports
each process's slope and window growth, sampled aggregate peak, identities,
maintenance counts and maximum unexplained gap. A well-formed acceptance run
that fails a memory or host-isolation gate retains its failure in the JSON result
and exits with status 1. Malformed or incomplete evidence fails without generating
a passing result. Diagnostic replay may succeed as a parser check while its
`memory_and_cadence_qualified` field remains false.

Retain all original files and errors, including failed runs. Preserve a failed
gate when changing a candidate, then preregister and run a replacement study.
Hash and freeze this reducer alongside the final producer and runtime bytes.

Run the validator tests with:

```sh
cd benchmarks
python3 -m unittest test_endurance_evidence -v
```

Their full-duration records are generated synthetic validator inputs. They do
not represent elapsed-time execution or measured CIGAR memory behavior.

Local verification on October 5, 2026: all 12 validator tests passed with Python
3.14.7. The command, input/runtime hashes and complete output are retained in
[the development test receipt](../../../releases/cigar-0.15.0-development/endurance-reducer-unit-01/result.json)
and [test log](../../../releases/cigar-0.15.0-development/endurance-reducer-unit-01/unittest.log).
These workspace receipts are outside the repository and must be packaged in the
release evidence index before a public qualification handoff.
