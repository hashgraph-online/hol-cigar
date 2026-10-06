# Offline development SDK archives

`tools/development_sdk_archives.py` builds a platform wheel and npm tarball in a new directory outside the checkout. It does not change SDK versions, build a native worker, sign artifacts, publish, install consumers, or establish release qualification. The worker is supplied explicitly, with its byte identity and separately declared native-build commit. The SDK source comes from an explicit Git commit, even when unrelated tool files in the checkout are being edited.

The JSON config has exactly these fields: `repo`, `source_commit`, `native_build_commit`, `worker`, `platform`, `python`, `node`, `uv`, and `npm_cli`. The two commits are full lowercase 40-character Git identities. Every file field (`worker`, `python`, `node`, `uv`, `npm_cli`) is a canonical regular-file binding with exactly `path` and `sha256`; symlink spellings must be resolved when constructing it. `platform` selects the committed native inventory. This helper currently runs on POSIX hosts and stages the inventory's POSIX worker filename. Windows and final cross-platform release qualification remain separate requirements.

Use the module's `binding(Path(...))` helper to bind the actual local tools and previously built trusted worker. Tool SHA identities are explicit inputs. The helper discovers the nearest committed `pnpm-lock.yaml` and `uv.lock` above each SDK and verifies their current bytes match the frozen commit. It discovers the compiler CLI from the installed TypeScript package's `bin` metadata and, for the native TypeScript distribution, resolves and hashes its actual executable through the installed resolver. It does not guess `_tsc.js`, SDK-local workspace locks, or native compiler package paths.

Example invocation:

```sh
python3 tools/development_sdk_archives.py \
  --config /absolute/evidence/development-config.json \
  --output /absolute/evidence/new-development-build
```

The output must not already exist or lie inside the checkout. Git archive provides source bytes; special members are refused. The explicitly bound worker and a development manifest are staged into both SDKs. The frozen Node tree references the existing checkout's dependency installation read-only, while the committed lock and actual compiler identities are recorded. This is not a fresh dependency installation or a reproducible native build. Independently bind the dependency archives used by the installed qualifier; never treat these build receipts as registry, signature, or source-to-binary authentication.

Compilation emits to the new frozen tree. Wheel building uses `uv build --offline`; npm packing uses `--offline --ignore-scripts`, a new cache, and two distinct new empty configuration files. Version notification is disabled. Command environments exclude inherited tool option variables. Neither installer scripts nor package publication run.

Before each command, `receipt.json` records its exact argv, working directory and starting state. During launch it adds the owned process identity. In `finally`, it records the actual exit code and exact retained log hash, including launch failures, nonzero exits, timeouts and log-limit refusals. Logs retain at most 8 MiB; timeout or overflow kills the owned process group and waits for the direct child. Receipt replacement uses a flushed/fsynced temporary file and atomic rename. This protects evidence from software finalizer exceptions; it does not promise persistence when storage writes themselves fail, nor physical power-loss durability.

After all commands succeed, package archive hashes are saved **before** member verification. The verifier checks unchanged frozen inputs, exact broker/encoder bytes, and the explicitly bound worker bytes in both packages. It selects one wheel and one tarball by file type, so auxiliary `.gitignore` files do not become guessed package members. Full archive boundary, installed byte, application, authority, and runtime checks belong to the independent installed qualifier.

If finalization fails after successful commands and saved archive bindings, run:

```sh
python3 tools/development_sdk_archives.py \
  --output /absolute/evidence/existing-development-build \
  --verify-existing
```

This continuation is read-only. It refuses a still-running receipt, failed or unknown command outcomes, unbound or changed archives, changed source inputs and path escapes. It never retries commands, replaces package bytes, changes a failed receipt to success, or erases failed attempts. It prints a separate verification result, preserving the original status. If archive hashes could not be retained, use a new build directory rather than infer their identity. Consumers must continue to use explicit, independently checked archive plans.

The earlier twelve-test helper checkpoint covers actual child-process success, nonzero and launch failures, timeout cleanup, strict log truncation, nearest committed lock discovery, input/binding tampering, finalizer failure conservation, read-only continuation and refusal to promote changed archives or failed commands. Development `installed-current-build-04` runs the final helper through all five offline commands and archive verification. Its receipt binds SDK commit `973659468be549e0296cb43b811b99bce8a71aa5`, immutable worker `fbaa3e17…`, actual compiler, frozen locks and source/asset inventory. Development metadata remains 0.14.0. The earlier ad-hoc failures and the initial helper run in `installed-current-build-03` are retained separately.

The independent installed result for `installed-current-build-02` remains a different exact artifact identity: qualification03 covers six app/oracle journeys, four codec/runtime maintenance cases, 14 actual store CLI calls, six fresh activations, 20 in-study closed-store decodes and ten oversize-refusal/following-valid client cases. Its posthoc audit replays 14 currently closed databases, not 20 separately retained preactivation snapshots. Builder04 now has its own successful installed replay and independent 14-current-database audit (`installed-builder04-qualification-01` and `installed-builder04-audit-01`); those results remain bound to SDK973 and its exact archives. No held-out benefit, physical durability, overhead, production memory bound, full endurance, unfamiliar-developer trial, final 0.15 artifact or platform gate is waived.

The reviewed helper also completes all five offline commands for
`installed-current-build-05`, binding SDK `b6c57e08…` and the same immutable
native build `40df9357…`/worker `fbaa3e17…`. Its wheel SHA256 is
`6f6c733800d4596d1b68225121f9ef6c68d9131dfeb2125ea69f5cad4105e274`;
its npm archive SHA256 is
`d96c6fd9cefd6ef84765337c466519d6e2cd6898203748b060e8706d3e6c3bf3`.
`installed-capability-qualification-01` checks these fresh consumers through
six application/oracle journeys, four maintenance cases, 14 actual CLI calls
and six fresh activations. It verifies 61 Python and 370 Node archive files;
the installed package inventory also includes existing Python bytecode, totaling
105 Python and 370 Node files. Its independent audit replays 14 currently closed
databases; the study contains 20 original-stage decoder receipts. These counts
describe different evidence, not separately preserved preactivation snapshots.

`installed-capability-admission-02` additionally passes 20 Python and 17 Node
public admission tests with zero failures or skips on these installed bytes.
Only one emitted Node import is redirected to the public package export; test
bodies match Git `b6c57e08…`. Private test dependencies are copied outside the
SDK consumers, with 2,493 existing parser-tree files including 179 existing cache
files; the complete frozen input set has 2,500 files. No optional dependencies
are installed into either SDK consumer. All 475 installed package files remain
identical to the original qualifier inventory. The failed first wrapper remains
recorded separately. Installed PROV corpus and parser replay is also recorded in
[the installed PROV guide](context-sdk-0.15.0-installed-prov.md).
All these artifacts retain development 0.14.0 metadata and explicitly remain
unqualified for the final 0.15 release, other platforms, full endurance or any
performance, quality, memory-bound, physical-durability or usability gate.


### Command ownership and total deadlines

The release tools now retain an unreaped process owner until any required group
cleanup finishes. A successful private launch with `start_new_session=True`
executes `setsid()` before the child program starts, as documented in
[Python subprocess](https://docs.python.org/3.14/library/subprocess.html).
The original `Popen.returncode is None` reserves that owner; cleanup never polls
or waits before signalling. An observed mismatched process group is refused.
On Darwin, `getpgid` can return `ESRCH` for an exited but unreaped leader while
its descendants still belong to the launch-established group. The retained
private-launch witness allows cleanup before reaping; a reaped owner is never
signalled. The empirical probe records this specific macOS behavior.

The installed qualifier's stdout reader only reports overflow or read failure.
Its main thread owns signalling and one total deadline spanning stdout drain
and process exit. Expiry after EOF is a timeout, and wait errors retain raw logs
and cleanup disposition. Incomplete reader cleanup cannot qualify a command.

`release-command-ownership-combined-01` binds 42 passing cases: 20 qualifier,
17 builder and five independent real-process guards, plus strict type checks
for both tools. The tests cover reaped-owner refusal, inherited stdout, overflow,
EOF deadline expiry, wait failure and Darwin exited-owner cleanup. Source checks
02 retain their overall false result because lint reported 63 existing long
lines; lint-only successor 03 passes the explicit `E,F,I` policy with `E501`
exempted. This is a scoped release-tool lint result.

Baseline 01 preserves unsafe-signal failures and a separate canonical-path
fixture error. Corrected baseline 02 reproduces the old qualifier's roughly
three-second success beyond its one-second deadline. Provisional source checks
01 preserve two Darwin lookup failures and the wrong parent lint configuration.
All failures remain separate from the combined successful evidence. These
checks qualify local release-tool behavior, not SDK or installed artifact bytes,
final 0.15/platform, performance, endurance or any other release gate.


### Installed lifecycle development artifacts (315617)

Helper checkpoint `09ded6182edc384c47b836d23ee05b9e0d831279` builds
SDK source `315617dcb84068342321badf0ef678dd27e1efec` with unchanged native
build `40df9357f908040cca4b82a750977437fb087c54` and worker SHA256
`fbaa3e1768dd843e305c1c50b9a079c7af21f1a0a29ba08989a2fa2614b9744d`.
`installed-lifecycle-build-01` remains failed: uv's offline wheel step was denied
access to its existing build cache by the sandbox. Its four commands and raw
failure are retained; cleanup never signals the already-reaped nonzero child.
The separately registered `installed-lifecycle-build-02` passes five commands
with authorized offline cache access. Its new wheel SHA256 is
`d3f4fadff50787de98fa942c4bb7e4ff5fb25a16051c9ccdcb011259cc5b8512`;
the npm archive SHA256 is
`b8cc4f445eeeded4fde14b29f6fa37c6fdf810ffc607b5b7ef06db7fca07fd55`.
Both retain development 0.14.0 metadata. The original b6 archives are unchanged.

The independent all-member audit checks all 67 wheel members: 61 SDK files
equal frozen stage bytes; six metadata files are checked separately through
package/license metadata, LICENSE/NOTICE and full RECORD hashes. All 378 npm
members equal staged bytes. It also binds 252 Git inputs and the
worker/manifests/tool identities.
Fresh `installed-lifecycle-qualification-01` consumers pass 62 bounded commands:
six application/oracle journeys, integrity and telemetry cleanup checks,
four maintenance cases, 14 actual CLI calls and six fresh activations.
All 61 Python and 378 Node SDK archive files match installed bytes. The installed
inventory contains 105 Python files, including existing installer-created
bytecode, and 378 Node files: 483 total. Independent readback checks 20 original
in-study store-decoder receipts and redecodes 14 currently closed databases.
Those counts describe different evidence; no extra preactivation copies are
inferred. Original stores and backups remain unchanged.

Separate exact-byte installed windows pass 9 Python/8 Node lifecycle cases,
20 Python/17 Node public capability-admission cases, and 34 Python/33 Node PROV
cases, all with zero failures or skips. Lifecycle tests explicitly instrument
the private installed channel for synthetic races; four additional public
known-outcome checks use the default bundled worker. Capability cases use
synthetic authenticated peers and verify actual public import origins.
PROV native authority checks use the default bundled worker; both SDKs produce
identical JSON and Turtle serialization strings for three registered corpus
cases. The outer output files have different formatting. Two separate SDK-free
readers validate named records, four relation classes and RDF semantics with
PROV 3.2.2 and RDFLib 7.6.0.

Private parser/test dependencies stay outside SDK consumers: each tree contains
2,493 existing files, including 179 existing cache files. Probe inputs total
2,502 for lifecycle, 2,502 for capability and 2,506 for PROV; these are separate
study inventories. Python probes use `-I -B`; all 483 installed SDK files remain
unchanged. Independent raw-log, import, count and inventory audits pass for
each window. The original root preregistration/auditor contract corrections and
capability URI normalization failure remain recorded without test reruns.

These receipts qualify Darwin ARM64 development artifacts only. They establish
neither final 0.15 artifacts nor other platforms, physical power-loss durability,
performance/overhead bounds, full uninterrupted/recovery endurance, independent
held-out benefits or unfamiliar-developer usability. Every mandatory gate
across all ten work packages remains active; `release_qualified` remains false.

`installed-315617-root-milestone-01` (SHA256
`3574a20cbfe1f15701780324a0613bf7c7cb78550f61f625ab6c2d5d2ae99224`)
binds 12 exact receipts, the four SDK runtime Git bodies, new and preserved
archive identities, all 483 installed files, base journeys and the three
separate installed test windows. It retains the failed first build and all
qualification limits.

The current installed SDKs also pass the real-worker compatibility matrix in
`installed-315617-native-compatibility-02`: 75 Python and 44 Node cases for each
worker (238 executions, zero skips/failures). The candidate uses default bundled
`fbaa3e17…`; the published 0.14 worker uses an explicit trusted `6b58a647…`
override. This includes four actual decoded-outcome/close checks per worker,
alongside existing native and synthetic cases. Independent audit02 (SHA256
`2094e8ab7438e6dd6a06ffeb2f4b3c47abe0c132ac8478e859bb68ae306df38d`)
checks all four raw logs, 2,707 frozen inputs, 483 installed files, four core
Python import origins per worker and
the control's equality to its original signed-release wheel member. No fresh
signature verification was performed.
Node imports are frozen installed imports; this window does not repeat the
separate public-origin assertion retained in the capability study.

The unexecuted first preparation is retained as a failure: a reused path variable
wrote plan JSON to the source lockfile. The exact changed body was preserved,
then only `pnpm-lock.yaml` was restored from HEAD (SHA256
`e676c77ac83987d2245721a67cb8d159678e15c6ae23a4e02ebe46bc8f84f304`).
The successor uses a new study and consumer application directory; the source
and all installed package bytes are unchanged. This is Darwin ARM64 DEV 0.14
compatibility evidence, with every final release gate still pending.

The next durability observer extension is source-qualified only. Its separate
closed-fixture window passed 57 methods; source04 passes established benchmark
lint, strict helper/producer types and Node actor syntax, with audit04 verifying
1,165 bindings. Earlier expanded-lint and typing failures remain retained.
Neither these checks nor the installed compatibility matrix qualifies native
phase snapshots, coordinator descendant cleanup, actual storage pressure or
numerical write/latency benefits. See the [producer guide](context-sdk-0.15.0-durable-producer.md).
