# Assessing CIGAR 0.15.0 raw feature evidence

The release assessment tool recomputes selected dimensions from raw observations.
It supports memory/cadence, clock consistency, retrieval and incremental
durable-update metrics, reference application outputs, task outcomes and broker
journals. It also replays installed Windows and telemetry studies. It does
not qualify a release. The [December 29 scope decision](../proposals/context-sdk-0.15.0-release-plan.md#december-29-2026-decision-for-the-0150-sdk-distribution)
separates the installed SDK distribution from the full research plan.
The signing job verifies the resulting distribution before publication
and on public readback.

Run this administrative tool from a reviewed checkout with Python 3.12 or later:

```sh
python3 -I -B scripts/release/context_feature_qualification.py \
  --evidence /absolute/path/to/owned-evidence \
  --registration-sha256 <externally-bound-registration-sha256>
```

An independent operator must set capacity, time, output and process-cleanup bounds
before invoking it. Enrollment limits are input limits, not execution admission.
The command reads evidence and writes assessment JSON to stdout. Source code is
loaded from the reviewed checkout, compiled from its exact pinned bytes. Do not
run unreviewed checkout code. Use a dedicated process: loading temporarily changes
Python's module registry, and the loader refuses concurrent or reentrant loads.

## Register inputs before the study

Create `registration.json` in the evidence root. Its exact fields are:

| Field | Required content |
| --- | --- |
| `schema` | `cigar.feature-replay-registration.v1` |
| `candidate_commit` | Candidate's full 40-character Git commit |
| `sources` | Every path in the tool's `DEPENDENCIES`, plus `WINDOWS_DEPENDENCIES` for a Windows study and `TELEMETRY_DEPENDENCIES` for a telemetry study. Map each unique path to its SHA-256 |
| `files` | Evidence-relative POSIX file paths mapped to their SHA-256 |
| `identities` | Two to sixteen named artifact/commit/platform identities |
| `studies` | Zero to thirty-two registered raw studies |

Each identity has exactly `source_commit`, `platform` and `artifacts`. Artifacts
has exactly `worker`, `python_archive`, `node_archive`, `python_executable` and
`node_executable`, each referencing an enrolled file. Supported study platform
labels are `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu` and
`x86_64-pc-windows-msvc`. Labels do not establish binary ABI or runtime provenance.

Each study has exactly `id`, `cell`, `kind`, `directory`, `runtime`, `candidate`
and `control`. The last two fields name registered identities. Candidate/control
commits must differ; their worker and both SDK archive hashes must differ; they
must use the same platform. Duplicate IDs, registered cells or semantic raw cells
are rejected. Use separate Python and Node retrieval and reference application
studies. Other supported kinds use `mixed` runtime.

| Kind | Raw input and checks |
| --- | --- |
| `memory` | `memory-plan.json`, `process-observations.jsonl`; exact candidate, platform, artifact and memory-reducer identity |
| `clock` | `plan.json`, `observations.jsonl`, `process-observations.jsonl`, `memory-plan.json`; exact artifact/runtime identities and clock-to-memory plan hash, study and purpose joins |
| `retrieval` | Original `manifest.json` and every enrolled artifact; baseline/candidate worker and runtime-specific package hashes; original numerical and safety evaluator |
| `durable` | Original `plan.json`, `observations.jsonl`; candidate/reference worker and both SDK hashes; original numerical evaluator |
| `reference` | Original `fixture.json` and six outputs named `department-0.json`, `department-1.json`, `engineering-0.json`, `engineering-1.json`, `launch-0.json`, `launch-1.json`; maintained evaluator rechecks the original fixture, citations, review decisions, updates, denials and transfers |
| `task` | Original `manifest.json`, its bound plan and every referenced input, attempt and output; runtime-specific candidate/control package, worker and executable hashes; maintained task evaluator retains the complete method, budget and runtime matrix |
| `broker` | Original `plan.json` and `observations.jsonl`; maintained soak replay with registered producer sources, twelve clients and original limits; endurance plans also join `memory-plan.json` and the separate uninterrupted or recovery schedule |
| `windows` | Windows x64 mixed study in `mixed/` and matching NTFS storage fault evidence in `faults/`, including every store, plan, fixture and harness |
| `telemetry` | Darwin ARM64 feasibility and paired study, with `telemetry.json` and a self-contained `mirror/` of the original pinned files |

Register every file in each study subtree, including raw files consumed indirectly
by a reducer. Unknown summaries such as a registration-level `passed: true` are
rejected. Bind registration bytes externally; a matching hash alone does not prove
that registration preceded data collection or that investigators were independent.

### Installed Windows and telemetry inputs

Use the [installed study instructions](context-sdk-0.15.0-windows-telemetry.md).
Both studies use `mixed` runtime and the same verified builder descriptor.
The Windows directory must include `mixed/candidate.json`. Preserve empty
directories when transferring the run. The verifier replays the full 24 hours,
joins both journals to the operations and clock records, and independently
reopens both SQLite formats including recovery after disk-full. A short run
or a diagnostic using a different OS cannot meet the Windows requirement.

For telemetry, record the original absolute Darwin paths in the following
file under the registered study directory. Replace the example paths with
the original catalog and controller references.

```json
{
  "schema": "cigar.telemetry-inputs.v1",
  "candidate": "/distribution/candidate.json",
  "plan": "/registration/plan.json"
}
```

Keep a byte-preserving copy of each referenced file below `mirror/`. For
example, `/distribution/candidate.json` becomes `mirror/distribution/candidate.json`.
Copy only the enrolled files, never an entire machine or credentials. Include
the SDK members, providers, source pins, executable pins, host and baseline
admissions, journals and observations. On macOS the Python launcher and
Python.app can be distinct files. Keep both. Original paths and hashes remain
in the receipts. No code from the mirror is executed. The verifier replays
the baseline and all eight paired blocks, including every actor and the
outage checks. Each of the 48 comparisons must be strictly below 5% overhead.
Retain failed attempts and evidence of host reservation and clock custody
for separate independent audit.

## Input limits and custody

The evidence root and its ancestry must resolve without symlinks or junctions.
Relative input paths reject traversal, drive syntax and aliases. Files must be
regular, have one link and remain consistent across bounded reads. The tool checks
registration, source and evidence hashes before and after replay.

Limits are 16 MiB for registration metadata, 1 MiB for ordinary JSON metadata,
8 MiB for reference outputs and task metadata, 64 KiB for retrieval manifests,
4 MiB per executed source module, 65,536 enrolled files, 2 GiB per file and 128 TiB
total logical enrollment. These enrollment ceilings accommodate complete task
matrices; reducers retain their own smaller read and artifact limits. Each study
tree also has a finite entry limit. Actual
execution needs a separately admitted storage and time envelope. These checks do
not provide immutable descriptor-relative custody, blocking-I/O preemption, OS
lifetime proof or independent suspend auditing. Windows behavior still needs
supported-platform execution.

## Interpret the output

The aggregate schema is `cigar.feature-replay-assessment.v1`. Each study includes
the original `reducer_result`, its identity and a scope of
`independently-recomputed-partial-dimensions`. Every study and aggregate retain
`release_qualified: false`; the aggregate lists `pending_required_checks`.

A numerical pass does not prove authorized inputs, held-out independence, power,
independent counters/citations, actual artifact execution, acknowledged recovery,
API authority, telemetry overhead, PROV parsing, installed applications, final
signatures or the complete platform/endurance matrix. Those require additional
raw checks and independent review. Diagnostic clock results do not establish
host suspend custody. Synthetic fixtures exercise the verifier; they are never
actual endurance or performance studies.

Reference output replay does not authenticate an installed SDK or actual native
execution. Its PROV check covers authored cardinality, rather than independent
parsing. Task artifact joins do not authenticate the producer, target independence
or external effects. Broker replay checks the producer's authored expected/observed
consistency; it does not independently prove authority semantics or OS lifetime.
The broker comparison rejects empty expectations, unknown refusal codes,
missing fields and type mismatches. A well-formed expectation can still express
the wrong policy for a given phase.
The assessment reports these limitations explicitly. Broker replay now accepts
the separate Windows x64 mixed study. An acceptance plan must bind the worker
commit, the dedicated host declaration, the original full schedule, the frozen
observer and the other producer sources. The Windows study must also identify
an installed distribution. Use the [installed replay](context-sdk-0.15.0-windows-telemetry.md)
to check that distribution and its fault results independently.

## Assembly and independent readback

The standalone assessment remains available through
`context_distribution_release.assess_feature_evidence(directory, registration_sha256)`.
The release path uses [the distribution assessment](../../scripts/release/context_release_assessment.py)
and binds its implementation and reducers to the captured source.

The hosted `package-evidence` command runs the independent PROV parsers and
produces `feature-assessment.json` in `context-verified-package-evidence`.
For 0.15.0, assembly requires this directory under `--qualifications` alongside
the raw installations. It rebuilds the package documents from the current
source, archives, receipts and test logs. It checks both serialized formats
against the golden corpus, the named record and RDF counts, parser versions,
input digests and access tests. It requires all seven platforms at both runtime
settings, 7,224 comparisons, 84 reference journeys and 42 PROV consumers. A
missing cell, changed output, different build, or edited decision fails replay.
The three installed checks cover the exact tested bytes and the fixed examples.
The independent task study and sustained Windows operation are separate.

For an admitted raw study, pass both `--feature-evidence` and
`--registration-sha256` to `assemble` and to each `verify` invocation. Use the
same independently pinned evidence on readback. The registration must refer
to the exact candidate, matching worker, platform wheel and npm archive, and
the 0.14.0 control commit. This checks the control commit reference only.
Independent control artifact custody still requires review. The hosted workflow
does not provide a registration automatically.

Register the memory, clock and broker observations for each platform and
study together. The three replays must agree on the two transcript hashes,
record counts, maintenance and elapsed time. Uninterrupted and recovery
checks require both hosts. Diagnostics, reused transcripts and short runs
cannot qualify. Numerical retrieval or durable results still need independent
input, rights, environment and recovery checks.

The assessment still reports all 16 requirements. With registered studies,
any remaining `assembly_blockers` or failed numerical study blocks output.
Supplying only one argument or failing replay never selects a fallback.

For the **0.15.0 installed SDK distribution only**, assembly without external
studies requires the three installed checks and exactly the twelve documented
deferrals. Any new requirement blocks this path. The original assessment
retains its full-plan blockers and `release_qualified: false`. Assembly adds
the scope decision separately to the manifest and retained assessment. On
readback the verifier reconstructs that decision from the same sources and
installed logs and compares the published notes with the measured review.
Changing a scope field, omitting an installed check or substituting older
evidence fails verification.

The post-assembly requirement is signed distribution verification. Both builds
must still reproduce every archive before assembly. The retained assessment
stays unsigned and cannot assert its own signature. The tag workflow verifies
the assembled payloads, obtains signatures and uses `verify --verify-attestations`
to check every signed file against the repository, workflow, tag and exact
commit. Repeat signed verification on the public download. Only the protected
tag workflow can sign the distribution.

The hosted workflow has no registered study source yet. Support for independent
authority, host and clock custody, matched runtime comparisons, overload,
retrieval and task review, acknowledged storage recovery, withdrawal and
preregistration is still incomplete. Those checks stay open even if the
installed, endurance and numerical studies pass. Do not use a manually edited
receipt to close them.
