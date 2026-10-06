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

Twelve unit tests cover actual child-process success, nonzero and launch failures, timeout cleanup, strict log truncation, nearest committed lock discovery, input/binding tampering, finalizer failure conservation, read-only continuation and refusal to promote changed archives or failed commands. Development `installed-current-build-04` runs the final helper through all five offline commands and archive verification. Its receipt binds SDK commit `973659468be549e0296cb43b811b99bce8a71aa5`, immutable worker `fbaa3e17…`, actual compiler, frozen locks and source/asset inventory. Development metadata remains 0.14.0. The earlier ad-hoc failures and the initial helper run in `installed-current-build-03` are retained separately.

The independent installed result for `installed-current-build-02` remains a different exact artifact identity: qualification03 covers six app/oracle journeys, four codec/runtime maintenance cases, 14 actual store CLI calls, six fresh activations, 20 in-study closed-store decodes and ten oversize-refusal/following-valid client cases. Its posthoc audit replays 14 currently closed databases, not 20 separately retained preactivation snapshots. Builder04's new archives require their own installed replay if selected for further qualification. No held-out benefit, physical durability, overhead, production memory bound, full endurance, unfamiliar-developer trial, final 0.15 artifact or platform gate is waived.
