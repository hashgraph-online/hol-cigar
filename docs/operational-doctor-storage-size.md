# Read-only store file lengths

The opt-in operational doctor reports bounded logical file lengths:

```
cigar-context doctor --operational --read-only --json --worker /absolute/worker --manifest /absolute/manifest.json --platform darwin-arm64 --store /absolute/private-store --storage-mode rows --store-size
```

Without `--store-size`, existing report fields and default behavior remain unchanged. With it, `storage.file_size` uses schema `cigar.store-file-size.v1`. The Python API is `inspect_store_size(path)`; the Node API is `inspectStoreSize(path)` from the existing operational-doctor subpath.

Only four source-enrolled names are inspected: `broker.sqlite3`, `broker.sqlite3-journal`, `broker.sqlite3-wal`, and `broker.sqlite3-shm`. Output uses the fixed roles database, rollback_journal, wal, shared_memory. No supplied path, file contents, filenames discovered from the directory, or native authority is exported. No directory enumeration, SQLite connection, database-body read, write, lock acquisition, worker launch, or exporter is performed. Existing manifest/worker verification still applies to the CLI.

`total_bytes` sums logical lengths of present fixed files when the database exists. Missing components have `present: false` and `bytes: null`; an absent database gives `status: unavailable` and `total_bytes: null`, never an inferred zero-sized store. Existing WAL/shared-memory files are included in the size and set `native_layout_compatible: false`: the current native persistence contract refuses them. This flag checks names only, not native openability. Unsupported ownership profiles give `status: unsupported`, null total/files, and perform no store inspection.

These are lengths, not allocated blocks or total directory/disk usage. Unrelated files are deliberately excluded. `physical_size` remains null. `allocated_bytes`, health/integrity/recovery checks and atomic-snapshot guarantees remain unavailable. A zero-length regular database is measured as zero; this does not certify native acceptance of a truncated database. Likewise an observed size does not mean ready, durable, or a successful commit. No recovery counts, epochs, or storage health are invented.

Both sweeps require regular, same-effective-UID, mode0600, single-link files, and safe integer lengths/totals (at most 2^53-1). Directory ownership remains the existing private0700/trusted-ancestry profile. A changed file or directory observation refuses the entire measurement with a fixed code; no retries or unstable values are returned. The Python profile uses a directory FD for relative metadata reads; Node retains the existing explicitly static POSIX/no-alias profile and adds directory FD/lexical checks. Neither claims to defeat a malicious same-UID concurrent mutator or to establish an atomic multi-file SQLite snapshot. Ordinary concurrent SQLite writes can cause `DoctorStoreChanged`; retry is an operator action, not a new automatic time allowance.

## Review and tests

Seven new Python tests and seven new Node tests cover absent/active/unsupported state, invalid file types/aliases/permissions/links, actual same-bytes replacement between metadata sweeps, structural overflow, opt-in/default behavior and CLI parsing. Replacement observations are actual OS stats; overflow observations are explicitly structural substitutes to avoid huge fixture files. No existing test is edited. No tests or SDK/native calls were executed by the implementation agent.

Root should run Ruff on the two changed Python files, the new Python pytest module against the staged current source package (`PYTHONPATH=sdk/python/src`), and the full ordinary strict TypeScript compiler into a fresh external outDir before executing only the new emitted Node test. Keep existing pinned dist bytes unchanged. Prospective test bounds are 180 seconds aggregate, 30 seconds per command, original fixed5 failure cleanup, under Root's canonical owner. All actual test/build/installed-artifact qualification fields remain null until Root supplies evidence. This diagnostic does not complete WP07 or any release/performance/endurance gate.

## Development validation

Root passed Ruff check/format, all seven maintained Python cases, full strict TypeScript7.0.2 compilation and all seven maintained Node cases. The new Node tests use descriptor-based filesystem instrumentation after an earlier readonly-property typecheck failure. All failures and exact preimages remain retained. Independent review `doctor-store-size-root01-independent-review.json` verifies2505 pins and the completed source checks; see [the execution tracker](release/context-sdk-0.15.0-execution.md) for exact artifacts. The old pressure tests are separate and are not operational-module regression coverage. Fresh installed distributions and supported-platform checks remain pending; no release qualification is claimed.

## Platform-specific test coverage

The six filesystem/CLI cases require the declared POSIX ownership profile. The seventh unsupported-profile case runs everywhere and checks the default unsupported/null result on non-POSIX/Windows. Current Darwin ARM64 validation runs all seven cases per SDK with zero skips and passes the full strict TypeScript7.0.2 build; independent replay is `doctor-store-size-platform-root01-independent-review.json` (2051 pins). The original POSIX bodies/callbacks are unchanged. Windows execution remains pending: the intended one-pass/six-POSIX-skips result there is prospective, not a platform qualification or waiver. Production behavior and the existing supported-profile limits are unchanged.
