# CIGAR 0.15.0 installed development checkpoint

Current development packages use native source commit
`5c5f845857f971e68a440182b0d2a40dc675a61d` and worker SHA256
`78dfab1197e245f1cc4b5f049abd51968800ccbddf9249aee183de3117117fd2`
(8,915,184 bytes). Wheel SHA256 is
`274aa358138aaae702c7724f3735f134f920ffcd96710ba4e594eed4ccfe5f41`
(4,432,623 bytes); npm SHA256 is
`3b7e3cb166cfa79ac967342cf8f20154787df8eff041faa14c776b5e18105d89`
(4,929,200 bytes). Both archives are retained on BlackThread_4 under
`new-worker-python-wheel-execution-root01/archives` and
`new-worker-installed-node-execution-root02/retained-archives`.

All four Darwin ARM64 combinations of Python 3.14.0/3.14.7 and Node
24.10.0/24.19.0 passed the complete 62-command installed functional suite,
including six public workflow oracles and four maintenance cases per combination.
Combined retained audit: `mac-installed-matrix-root-review01.json`, SHA256
`822c6be4071984246c997b2fe5bfe07c118278fda4306f94103a8a1dc3071776`.
The first minimum-Python outer integrity check remains failed because three
standard-library cache files changed. Separate audit retains their original
and regenerated hashes and verifies code equality except source filenames;
the second case passed against those explicitly admitted current bytes.
These are unsigned development packages. The full release is still unqualified.
See the execution tracker and bot handoff for exact evidence and limitations.

## Historical installed checkpoint

The following retained results concern the older a970/955006 artifacts.

The Darwin ARM64 development packages now run with a freshly built 0.15.0 worker.
This is one-platform correctness evidence. The packages are unsigned development
artifacts and remain unqualified for publication, performance or endurance claims.

The SDK and worker were frozen from commit
`a9703e356478712d1a0cc80f1668614acdcbb5db`. Later benchmark-only issuer changes
are recorded separately at `b3adc4a466320de6eb71376ac697cc754ed23b3b`.
The worker is 8,931,776 bytes, SHA256
`9550060f02d8570537c1ab1bf88c14e6db9f6e3ae86d4818f25cb585c22cda53`.

Evidence lives under `CIGAR/releases/cigar-0.15.0-development` outside the
worktree. Each failed, unexecuted and successful attempt has its own directory.

| Package | Bytes | SHA256 |
| --- | ---: | --- |
| `sdk-015-artifacts-02/archives/hol_cigar-0.15.0-py3-none-macosx_11_0_arm64.whl` | 4,414,500 | `6af19b3f871f05bd0a2019c3b5bc137527aced2a3d51a8f0c02b75d73cd08413` |
| `sdk-015-artifacts-02/archives/hol-org-cigar-0.15.0.tgz` | 4,709,745 | `1e87556443a36c48967f5cfc46c572f1919789c3d5f7e58abc33d3ad838fba0f` |

Archive construction `a83c60/session75954` ended `7a9b87`, exit 0.
ROOT audit `ae3519` verifies all 3,668 registered construction input bindings,
five original child terminals and logs, every staged SDK input, the complete
wheel RECORD, all 67 wheel and 386 npm member bodies, worker executable permissions,
development-only manifests and exact Apache license/NOTICE bodies. Its SHA256 is
`85ccc0a34f70dc858ea134ee1e79f92ea3b0eb2e2e406a2f95351f62e5ed50e4`.
Attempt 01 `f5f99e/session91039`, terminal `5cb121`, exit 1, is retained:
TypeScript compiled, then the wheel build hit a sandbox-denied public uv cache
write. Attempt 02 used a fresh directory with that cache permission.

Clean installation `sdk-015-installed-plan-05` registers 4,473 public runtime,
source, archive and dependency file bindings before execution. Ten harness,
oracle and fixture files were copied from the same source commit. Both SDKs
were loaded from fresh installations outside the checkout; no checkout SDK or
older worker supplied their results. Downloads, optional exporters and live
model calls were absent.

Actual run `ad5dd8/session31315` ended `a46de4`, exit 0: all 62 original commands
passed. This includes offline Python/npm installation, dependency checks, native
integrity tamper/refusal/restore, bundled worker handshake, isolated telemetry
cleanup, six public fixture journeys with independent oracles, and four maintenance
cases across Python/Node and checkpoint/document-row stores. Maintenance covered
verify, backup, restore, fresh recovery epochs, explicit regrant, prune evidence,
stale revision refusal and migration without invented historical receipts.

ROOT audit `2f7300` rechecks every registered runtime input and original command
log, all 61 Python and 386 npm archive-to-install file bodies, the six fixture
results, 14 CLI commands and 20 original independent store decodes. It independently
replays all 14 currently closed stores and joins six fresh activations. Audit
SHA256: `86c8bc32baa84ccf4f5ec5f3dce4e792d9599fb1e37cf1130e79e3a59ff17516`.
Separate PID-only ROOT observation `2bf558` confirms all 62 original command
owners absent, audit SHA256
`8f1d9c554e9bfa232d21ecd573c5f428a6380a7df865ac59bbc37ee614ef0ec1`.
This observation is not a descendant census or memory qualification.
Historical preactivation database bytes were not copied, so this audit does not
claim to replay those earlier snapshots. The installed helper retains its existing
10-second cleanup bounds; the final acceptance requirement of five seconds is
still unqualified.

Retained preparation attempts: plan 01 `3c0539` stopped before execution because
the oracle is not an SDK staging file; plan 02 is unexecuted because its 17 inputs
did not cover the complete public runtime closure; plan 03 `18274b` stopped before
execution because two runtime descriptors also carried a `role` field. Read-only
`657094` verified all 4,459 older runtime file bodies unchanged; successors preserve
their exact byte/hash pins while selecting the closed binding fields.

Installed attempt 04 `aa8021/session12570`, terminal `17a2a3`, exit 1, passed
installation and both native probes, then returned broker `Unavailable` on the
first reference journey. The broker binds localhost TCP; attempt 05 passed the
same frozen sources and archives with loopback permission outside the sandbox.
The failed attempt remains retained and is not counted as a pass.

Still required: exact final source/artifact freeze, signed manifests, SBOM and
dependency advisories, reproducible builds and all supported-platform installations,
independent held-out retrieval benefit, the full durable update study, telemetry
overhead/redaction qualification, original admission of all execution roles,
and the separate uninterrupted/recovery endurance studies. Publication and
registry readback have not occurred. Historical 0.14.0 artifacts remain unchanged.

The same installed packages also pass the fresh `installed-015-prov-01` check:
original `37bd7d/session83859` ended `81e10d`, exit 0. All 34 Python and 33 Node
PROV cases pass, including bundled-native authorization rechecks and refusal to
export denied lineage. Both runtimes produce matching JSON and Turtle for three
public fixtures. Separate SDK-free readers use PROV 3.2.2 and RDFLib 7.6.0 to
validate the expected semantics. ROOT `105338` independently checks 7,391
public source/runtime/parser inputs, 491 installed SDK files, all four original
commands/logs and canonical installed Node package origins. Audit SHA256:
`565bdc07ba9d238e0160fd804b5624d8925638fd872770f54f86a8456ac44f79`.
Its initial audit `0c363d` rejected a valid Node file URI because Python's
`Path.as_uri` percent-encodes `@`; the corrected audit parses the URI and checks
its canonical path. No SDK or test output changed, and the first audit failure
is retained. Parser libraries were copied from existing pinned public package
files; no installation or download occurred. This check does not qualify other
platforms, telemetry overhead, endurance or publication.
