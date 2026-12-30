# CIGAR 0.15.0 archive-driven installed checks

`tools/installed_sdk_qualification.py` checks the submitted wheel and npm tarball
in fresh consumers outside the checkout. It accepts already built archives;
it does not build an SDK, select a worker from PATH, download a dependency, or
substitute checkout modules. Python installation uses `--no-index --no-deps`
and explicit wheels. npm installation uses `--offline --ignore-scripts`, a new
cache, and explicit dependency tarballs. The runtime environment excludes
source paths, worker overrides, cloud credentials, and application secrets.
Explicit package-config and temporary-directory paths isolate consumers without
redirecting HOME or USERPROFILE.
Offline installer settings do not constitute an OS network sandbox.

## What a passing receipt establishes

- Exact SHA-256 bindings for input archives, dependency archives, interpreter
  executables, npm entrypoint, fixture, oracle, launchers, and qualification code.
- Matching package versions and matching bundled-worker target, core version,
  protocol, and SHA-256 in both submitted archives and fresh installations.
- Default bundled-worker resolution and an observed native handshake on the
  current platform. No explicit trusted-worker override is passed.
- An installed-worker tampering check: change one byte, require
  `WorkerIntegrity` at graph construction, and restore the original byte in
  `finally`. This modifies only the new private installation, never an archive
  or existing installation. Restoration is verified before application journeys.
- Public imports for provenance, ingestion, telemetry, telemetry isolation, and
  the reference applications without optional collector or PROV dependencies.
- Actual installed Python spawned-consumer and Node Worker startup, one bounded
  telemetry observation, flush disposition, and successful cleanup, using a
  small trusted application Meter factory. This checks packaging and lifecycle;
  it is not a collector delivery or OpenTelemetry interoperability claim.
- Department handbook, engineering maintenance, and three-department launch
  workflows in both Python and Node, using the public application entrypoints.
  Every raw journal is checked by the separate SDK-free fixture oracle.
- The packaged `cigar-store` console entrypoint and npm bin declaration are
  checked before installation. The Python console script and, on POSIX, the npm
  shim are then launched from the fresh installations. No worker override or
  checkout CLI implementation is supplied.
- Four installed maintenance cases cover both SDKs and both durable codecs:
  verify, backup, restore, and checkpoint-to-rows migration. Actual journal
  pruning, preserved historical checked-delta proofs, fresh epochs, explicit
  stale-CAS refusal, and migration's `unknown` receipt disposition are checked.
  Oversized restricted-client requests fail before dispatch; the same client
  subsequently revalidates a valid ticket and releases it.
- Twenty closed-state checkpoints are independently decoded against a separate
  fixture expectation, including full Unicode/CRLF text, nondefault line number,
  every provenance field, source version, schema, roots and journal hash chains.
  Original source and backup database bytes stay unchanged.
- Every installed SDK source/data/native file matches its submitted archive.
  Installer-generated metadata and Python bytecode are inventoried separately
  from the archive comparison. The npm lock and command logs are retained.

The source commit in the plan is a **declared archive-build identity**. This
checker does not prove that binaries were built from that commit, independently
rebuild a native worker, authenticate a signature, or verify a registry object.
Those checks need separate source/build receipts and the final release process.
The interpreter hash also does not bind every interpreter shared library or
npm implementation dependency. Record the host image and toolchain receipts
when qualifying a frozen release candidate.

The checked intent in the maintenance fixture has both an old epoch and an old
source version. Its `Conflict` result does not isolate an equal-version,
epoch-only rejection. Separate authority/freshness fixtures cover other recovery
properties; these installed cases use permanent evidence and graceful closure.
They do not establish power-loss recovery, physical writes, authenticated clocks,
publisher authenticity or a performance benefit.

## Create a reviewed input plan

The closed JSON schema is `cigar.installed-sdk-plan.v1`. Every file binding has
exactly `path` and `sha256`; paths must be absolute, canonical, regular files
with no symlink aliases. Resolve an interpreter symlink to its actual executable
when constructing its binding. Archives are bounded to 512 MiB each, with
expanded inventories bounded to 1 GiB and 10,000 members. Duplicate paths,
duplicate JSON keys, archive traversal, symlink members, case collisions, and
npm install hooks are refused before installation.

Required fields:

| Field | Value |
|---|---|
| `schema` | `cigar.installed-sdk-plan.v1` |
| `kind` | `development` or `candidate`; neither implies qualification |
| `source_commit` | Full 40-character declared archive-build Git commit |
| `platform`, `target` | Native inventory ID and matching Rust target |
| `core_version`, `protocol` | Matching native identity; protocol is `cigar.context-worker.v1` |
| `python_version`, `node_version` | Exact wheel and npm package versions |
| `worker_sha256` | Exact native executable shared by the two packages on this platform |
| `python`, `node`, `npm_cli` | Pinned Python 3.14 executable, Node 24.10+ executable, npm CLI file bindings |
| `wheel`, `npm` | Submitted platform wheel and npm tarball bindings |
| `python_dependencies` | Explicit protobuf wheel binding list |
| `node_dependencies` | Explicit `@bufbuild/protobuf` tarball binding list |
| `fixture` | Binding for `sdk/fixtures/reference-apps-v1.json` |
| `oracle` | Binding for `benchmarks/reference_app_evidence.py` |
| `node_launcher` | Binding for `examples/context-reference-apps/node-demo.mjs` |

Currently the sole supported runtime dependency distribution in each list is
protobuf. A future dependency change requires reviewing and extending this
contract; it must not turn the check into a registry resolver. Acquire these
archives separately from their official registries, verify the reviewed
lockfile hashes, and retain the acquisition evidence. No dependency acquisition
occurs inside a qualification attempt.

Run with the reviewed Python executable and a new, absolute output directory
whose parent already exists outside the checkout:

```bash
python3.14 -I tools/installed_sdk_qualification.py \
  --plan /absolute/evidence/installed-plan.json \
  --output /absolute/evidence/installed-attempt-01
```

The command executes the trusted package code, npm installer, oracle, and local
native workers. It needs child-process and loopback socket access. Run it as an
unprivileged account on the platform under test. Do not supply credentials or
company data. The output is private at creation and preserved on failure; a
retry needs another directory. Logs are capped at 8 MiB and commands have
deadlines. Cleanup uses one shared five-second monotonic allowance for
signaling, reaping and pipe-reader completion; exceeding it fails the receipt.
Timeout, output overflow, cleanup errors, input drift, failed
journeys, and mismatched installed bytes fail the receipt. The runner records
OS process-group cleanup failures rather than treating them as success.
Windows descendant cleanup still needs platform-specific verification.

## Qualification limits and remaining gates

`passed: true` means this one-platform installed check passed.
`release_qualified` is **always false**, including for `kind: candidate`.
The public teaching fixtures do not demonstrate held-out retrieval benefit,
independent personnel review, model answer accuracy, or independent tokenizer
agreement. Source tests and collector interoperability tests have separate
receipts. A final release still needs the preregistered memory/latency/storage
measurements, 72-hour uninterrupted and separate 24-hour recovery studies,
held-out evaluation, unfamiliar-developer trials, Windows sustained/fault
qualification, and installed runs on all seven supported native targets.

Freeze versions and source first, build and sign final artifacts with their
source/ABI/license/SBOM receipts, then run this checker against those exact
artifacts on every supported platform. A development archive with inherited
0.14.0 metadata is not the final 0.15.0 package. No publication or registry
readback is performed by this tool.

## Development archive checkpoints

`installed-current-build-01` contains SDK commit
`af9ccfdf44febe0945230fa36bbf40297b291271` and the separately declared native build
`40df9357f908040cca4b82a750977437fb087c54`. The native SHA-256 in both archives is
`fbaa3e1768dd843e305c1c50b9a079c7af21f1a0a29ba08989a2fa2614b9744d`.
Inherited `0.14.0` metadata identifies development archives; these are not final
0.15.0 release distributions. Build/configuration/finalization failures are
retained separately in that study rather than rewritten as successful attempts.

The initial frozen qualifier in `installed-current-harness-01` passed all six
application journeys, integrity/telemetry checks and exact archive comparison of
61 Python and 362 Node files. Its receipt is
`installed-current-qualification-01/result.json`, SHA-256
`b6a09ecc6e8392a86c18f266d7495d2de2064999d668ae34eeb05989b3d97b0e`.
That initial run did not test the installed store CLI.

The extended frozen qualifier in `installed-current-harness-02` passed those
checks plus all four maintenance cases: 14 actual installed CLI commands,
six fresh restored/migrated activations and 20 independent full-store decodes.
Its receipt is `installed-current-qualification-02/result.json`, SHA-256
`744532b6526bdd37b8942650aba08c3fe39965cb7a020554f1cf214d3e938ec7`.
Both input/plan closures remained stable and both receipts set
`release_qualified: false`.

`installed-current-audit-01` independently replays the 14 currently closed
databases, checks all 62 raw command attempts, input bindings and installed-file
hashes, and confirms originals/backups remain unchanged. Every complete state
matches semantic SHA-256
`a075178977fe496c34dbb5070bedfa9f6bfdf6ce83d0de06c661b2de53f9aaad`.
Its `result.json` SHA-256 is
`9928ed44194899ecb428a4dd5c5f36f131f52fc676bd596a936c94ca242b747c`.
The six preactivation target snapshots are verified by their original decoder
receipts; their database bytes were not separately retained for postactivation
replay. This audit does not relabel the 20 original stage checks as 20 current
database replays.

`installed-maintenance-harness-tests-01` retains 18 archive, entrypoint, integrity,
environment, timeout and failure-disposition tests plus Ruff, strict mypy and
Node syntax checks. All passed with stable five-file tool/test inputs;
`result.json` SHA-256 is
`e08b7d485b9709dddfdcdc04fa0e9faf5d10e9937068a54628d13882a7563195`.

SDK deadline-boundary fix `973659468be549e0296cb43b811b99bce8a71aa5` supersedes
the SDK source in the first archive checkpoint. `installed-current-build-02`
contains that fix with the same separately declared native build and inherited
development metadata. The original failed build finalizer remains recorded;
`finalize-result-02.json` separately validates the unchanged archives, including
the exact packaged broker bytes. The reviewed plan SHA-256 is
`9fdf2bf96b49fd4f9e0e3bb8ccaee084865dbaee1c923cf025938d9d12efef61`.

The same frozen extended qualifier passed against these superseding archives in
`installed-current-qualification-03`: all six workflows, integrity/telemetry
checks, 61 Python and 362 Node archive-file comparisons, four maintenance cases,
14 installed CLI commands, six fresh activations and 20 original full-store
decodes. Its `result.json` SHA-256 is
`5d076bfa0b601212fac0c3261be1e2feeda6c4197559da18613649e0ecb919cc`.
All 62 command attempts completed successfully, and input/plan closures remained
stable. `installed-current-audit-02` checks their raw log bindings and installed
inventory, then independently replays the 14 currently closed stores. Its
`result.json` SHA-256 is
`5fced1da6698127414065ea03f55ee355b14c1efee84d76492fe5bb25dd0c204`.
The same preactivation-snapshot limitation applies to this audit.

These development receipts do not establish qualification of subsequent SDK
changes, another platform, the release's numerical gates, or final release
artifacts. Both the installed checker and independent audit continue to set
`release_qualified: false`.
