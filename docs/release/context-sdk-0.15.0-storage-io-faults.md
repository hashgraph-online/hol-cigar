# Explicit storage I/O fault controls

This development harness builds an unpublished package from a copied worker and
broker worker source tree. It does not change production manifests, lockfiles,
unsafe-code policy, packaged workers, SDKs, or runtime fault configuration.
The copied worker receives a `cfg(test)` VFS module and an appended isolated test.
Its core dependency is the source-bound read-only checkout; both source sets and
the generated package are hashed before execution and checked afterward.

The registered first matrix has ten conditions: checkpoint and document-row
stores, each with a no-fault control plus first journal write, database write,
journal sync, and database sync errors. The VFS arms only after the baseline
commit, returns one SQLite `IOERR_WRITE` or `IOERR_FSYNC` before the selected
underlying callback, and forwards subsequent operations so rollback can run.
This does not emulate torn sectors, partial writes, lost successful syncs, or
physical power loss. Callback classes derive from SQLite's actual file-open
flags, rather than guessing filenames.

Each condition is a separately invoked exact ignored Rust test, with a bounded
process deadline and retained raw log. It records callback counts, one-shot
injection count, direct commit disposition, previous and recovered source
versions, exact evidence-block text and complete citation equality with the
baseline or successful mutation reference, and fresh recovery epoch. The fixture
has one source and one document, UTF-8/CRLF text and explicit host provenance,
with no edges or edge owners. Closed database/journal snapshots are retained
before and after recovery, including on a later test assertion failure.
The expected early-error state is the prior committed evidence; the no-fault
control must recover the new evidence. No protocol acknowledgement is witnessed
by these direct storage tests. A failed or lost API response still requires
reconciliation and remains unknown; this harness cannot justify mutation retries.

The FFI implementation is confined to the explicit unpublished test package.
It registers once before opening SQLite in a single-test child, preserves each
default VFS file allocation, retains copied method tables until close, and
forwards all other callbacks. It must not run in the ordinary parallel test
process or be included in a production build. The parent does not change the
host's SQLite configuration.

Run `tools/storage_io_faults.py --repo /absolute/checkout --output /new/external/study`.
Use `--prepare-only` to freeze registration without running a build. Outputs are
exclusive; failed studies and raw logs remain separate. Runtime, generated-source,
command and lock identities are receipts, not release qualification. Actual
protocol-ACK faults, current-limit and receipt semantics under faults, partial
and post-sync effects, physical disk pressure/power loss, every platform, final
artifact bytes, matched performance, and full endurance gates remain mandatory.

## Retained development results

`storage-io-fault-native-05/result.json`, SHA
`db06fa35032fc454efb7f19116239f12a05ab925bd5903b2aadd87a0f46fe7d1`,
passes all ten isolated conditions and twelve recorded commands. Both controls
recover source version 2; all eight modeled errors return a failed direct
commit and recover version 1. Each target callback executes and injects exactly
one error; rollback callbacks remain enabled. The 41 checkout inputs, generated
source, compiler tools, resolved lock, test binary and bound bundled SQLite
sources remain stable. This is a macOS ARM64 development test against current
0.14 metadata, not a final release distribution or another platform.

The copied production lock is normalized offline for the actual `rustc -vV`
host. Every selected package name/version/source/checksum must match the
production lock, apart from the explicitly unpublished harness; the build then
uses `--offline --locked`. The consumed bundled SQLite source directory is
bound separately. The entire cached dependency byte tree, system compiler/SDK,
and independent reproducibility are not qualified by this pilot.

Independent SDK-free `storage-io-fault-root-audit-02/result.json`, SHA
`8888d0fa7946059bd52cfbd467d99bdff2cd90ce2f7f924c45c64b807bc0e9fd`,
checks all twenty retained pre/post-recovery stores, both storage schemas,
internal journal/root/checkpoint commitments, exact permanent document/source
projection including provenance and versions, and persisted fresh recovery
epochs. Its fixture oracle has zero edges and owners; it does not establish
full graph recovery under faults. Expected-state publisher/clock authenticity
is not established by a synthetic fixture.

`storage-io-fault-tests-01/result.json`, SHA
`4c01cd8ddc954ed795649883629e3ef8531eb5ea3b4c2def5c0c2c6f7e49e69b`,
passes nineteen registration/witness units plus Ruff and strict Mypy on the
orchestrator and its owned unit suite. The nine independent adversarial tests
are included in the unit count and Ruff scope; they are outside that Mypy scope.
Independent witness baseline 01 retains nine tests with 32 failed subtest
assertions for permissive primitive/domain/counter/revision validation;
successor 02 passes the same nine tests on its bound corrected parser. Later
host/temp-directory changes do not relabel that frozen parser receipt.

Native attempts 01–04 remain failed and separate: locked normalization refusal,
rejected cached transitive-version drift, uncached foreign-target metadata
refusal, and sandboxed linker temporary-file refusal respectively. No native
condition ran in those attempts. Attempt 05 uses an owned temporary directory
and authorized compiler execution. The independent audit 01 preparation was
never executed and has no result; its earlier fixture-edge expectation is not
qualification. No earlier failed result is overwritten or promoted.
