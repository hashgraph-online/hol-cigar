# Installed Node memory diagnostic

This developer tool compares two installed Node SDKs against one installed Python host SDK and native worker using a fixed synthetic fixture. It prepares a fresh, pinned artifact inventory and runs equal numbers of compile-and-forget operations without inspector or forced garbage collection.

The supported diagnostic profile is Darwin with Node v24.19.0 and the installed Python broker's forced-SIGKILL shutdown contract. This profile does not qualify release endurance or other platforms.

## Prepare and run

Use a Python interpreter compatible with the installed Python SDK. All artifact and output paths must be absolute, canonical and free of symlinks; the output directory must not already exist. The Python SDK argument is the import root containing `cigar_sdk` and its installed dependencies. Each Node SDK argument points to its compiled `context-api.js`.

From the repository root:

```sh
python3 -I -B benchmarks/node_memory_diagnostic/installed_node_allocation_diagnostic.py prepare \
  --output /absolute/path/to/new-diagnostic \
  --node /absolute/path/to/node \
  --python-sdk /absolute/path/to/site-packages \
  --reference-sdk /absolute/path/to/reference/dist/context-api.js \
  --candidate-sdk /absolute/path/to/candidate/dist/context-api.js \
  --worker /absolute/path/to/cigar-context-worker
```

Preparation prints the actual plan path, byte count and SHA256. Pass that exact SHA256 to the separate run command:

```sh
python3 -I -B benchmarks/node_memory_diagnostic/installed_node_allocation_diagnostic.py run \
  --plan /absolute/path/to/new-diagnostic/plan.json \
  --plan-sha256 SHA256_PRINTED_BY_PREPARE
```

Run checks all artifact pins before spawning the diagnostic and again afterward. It consumes its output directory once; use a new destination for each attempt. Runtime version is checked in the actual Node ready frame. A failed attempt remains failed and its evidence must be preserved.

Default execution uses four phases of 21,600 cycles, for 86,400 cycles per SDK, and samples every 1,000 completed operations. A short functional check can be prepared with `--phase-cycles 10 10 --sample-every 5 --driver-seconds 110 --outer-seconds 120`; it checks the CLI and citation oracle, not sustained memory. Preparation and prerequisite/post-pin phases have separate 30-second limits. The bounded collector uses the explicitly declared child limit and one five-second cleanup allowance. No HOME or USERPROFILE override is made.

## What is checked

The 1,284-document fixture exposes 256 documents to one client per arm and selects three required documents within the original token budget. Every compiled result checks document ID, source, exact text, scope and budget. The independent citation oracle encodes the native `cigar.document.v1` domain, NUL separator and Document field order. It checks the document digest and line span for the registered ASCII single-line fixture; it does not use a worker-provided digest as its oracle.

Node actors must exit zero. Workers are deliberately terminated with SIGKILL by the Python broker's close implementation. The tool verifies reaping, stopped I/O thread, closed owned pipes and the original cleanup deadline. It reports forced termination and does not claim a graceful exit.

The helper manifest binds a bundled, explicit copy of the existing qualifier and fixture closure. Maintain that manifest when helper source changes. The tool downloads or installs nothing and does not modify SDKs, start VMs, allocate storage images or use company data.

## Interpreting results

Read `result.json`, `outer-result.json`, `run.log` and each arm's `samples.jsonl`. ArrayBuffer bytes are already included in external memory. Default harness allocation counters are synthetic zeros and are explicitly marked unobserved; they cannot establish absence of retained SDK state.

This is an accelerated single-client diagnostic. Operation-spaced sampling can miss peaks, and sequential arms are time-confounded. It does not establish a performance ratio, allocator cause, memory plateau or the original mixed twelve-client SQLite workload. CPU is not measured. Release acceptance requires the separate uninterrupted and recovery studies.

## Verification

```sh
python3 -I -B -m unittest discover -s benchmarks/node_memory_diagnostic
node benchmarks/node_memory_diagnostic/test_citation_oracle.mjs
```

Seven Python tests cover preparation without children, occupied-output preservation, symlink refusal, plan/helper tamper refusal before collector execution, cycle bounds and duplicate JSON keys. The Node test checks a known digest vector and four digest/span refusals. A fresh two-command CLI check against current installed development packages completed 20 cycles per arm; it establishes functional execution of the utility, not release qualification.
