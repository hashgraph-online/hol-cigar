# CIGAR 0.15.0 archive-driven installed checks

`tools/installed_sdk_qualification.py` checks the submitted wheel and npm tarball
in fresh consumers outside the checkout. It accepts already built archives;
it does not build an SDK, select a worker from PATH, download a dependency, or
substitute checkout modules. Python installation uses `--no-index --no-deps`
and explicit wheels. npm installation uses `--offline --ignore-scripts`, a new
cache, and explicit dependency tarballs. The runtime environment excludes
source paths, worker overrides, cloud credentials, and application secrets.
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
deadlines. Timeout, output overflow, cleanup errors, input drift, failed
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
