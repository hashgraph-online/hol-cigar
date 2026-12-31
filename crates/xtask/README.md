# xtask

Stability: internal build infrastructure. This crate is the authoritative implementation of bootstrap, generation, quality, test, documentation, package, and release-verification commands.

## PRD section 28.1 command inventory

`PRD_28_1_COMMANDS` in `src/lib.rs` is the executable authority for all 29 clean-source
qualification routes. Exact examples dispatch through that table before legacy/internal command
forms. The same table generates:

- `prd-28.1-command-manifest.v1.json`, the complete machine authority;
- `generated/readme-command-inventory.md`, the human projection;
- `generated/ci-command-inventory.v1.json`, the 29 implemented native gates; and
- `generated/release-command-inventory.v1.json`, the complete 30-row projection,
  including the additional sanitizer route.

`cargo xtask generate --check` rejects byte drift in all four projections.

The PRD inventory deliberately distinguishes 28 implemented gates from the one intentionally
deferred `fuzz smoke` gate. `cargo xtask test sanitizers` is an additional, non-PRD native command,
so the generated CI inventory has 29 implemented entries. Fuzz and soak are not executed by the
command evidence helper; coverage explicitly excludes `cigar-soak`. The
native macOS coverage gate uses the date-pinned `nightly-2026-07-13` compiler required for LLVM
branch instrumentation: rustc `77cf889bc178ddb44d6a1c78e5a820b5abb31d8d`, Cargo
`59800466c5c41c444d264b1010b4d57e85a7117f`, and LLVM `22.1.8`. The gate accumulates profiles for
every supported explicit workspace feature composition and all targets. It then runs the
independent `tests/properties` workspace with dependency coverage enabled for its production
crates. `cigar-windows-ipc` is the only platform exclusion because its implementation is not
compiled or shipped on macOS.

The mutation route is separate from fuzz and soak and does not run either. It selects all 24
production packages under cargo-mutants 27.1.0, accounts for the five explicit non-production or
foreign-platform workspace exclusions, excludes only the exact reviewed generated/vendor/test
paths, and executes locked/offline nextest under a native Darwin deny-network sandbox. A passing
run must last at least 14,400 observed seconds, score at least 90%, cover every production package,
have zero timeouts, and have zero viable survivor in critical code. The raw-outcome verifier
independently recomputes all source/mutant identities, phase summaries, counts, denominator, score,
duration, and critical classification before accepting the source-bound attachment. Implementing
this route did not execute the four-hour campaign.

All command routes recognize one global `--evidence-dir <absolute-directory>` selector in any
argument position. `CIGAR_EVIDENCE_DIR` is the mutually exclusive environment alternative; both
forms require an absolute normalized path outside the checkout. Use a distinct empty workspace for
each command. Exact PRD routes are currently restricted to native Apple-silicon macOS and fail
before gate execution unless `HEAD` exists and the checkout is clean.

Before an implemented gate runs, xtask captures the full Git revision/tree, verifies the protected
external workspace is empty, and pins the source state. A successful gate is accepted only if the
same clean source remains afterward and the workspace contains exactly one nonempty raw result.
The helper then adds a create-new, owner-read-only (`0400`) wrapper receipt bound to that result,
the command manifest, source, producer, and native host. Matrix and reproducibility routes retain
their existing content-free result as the raw attachment. Coverage rejects missing packages,
targets, declared features, zero/missing branch denominators, malformed percentages, and any
per-package line or branch result below the release-policy threshold. Its content-free receipt
contains recomputed aggregate/per-package minima, output digests, and the checked policy digest.
When `CIGAR_COVERAGE_REPORT_DIR` names a new private directory outside the checkout, the same gate
also publishes its validated branch-bearing `lcov.info` and source-bound per-package JSON there;
CI uses this path for artifacts and never trusts an unverified LCOV upload.

Publication output is not accepted as proof by itself. Xtask invokes a separate read-only verifier
that derives the expected receipt and attachment paths again, opens the exact workspace inventory
through pinned directory descriptors, recomputes bytes and SHA-256, and requires canonical strict
JSON plus the exact command, manifest, producer, source, host, status, and non-release limitations.
Only the coverage and mutation routes may report metrics. Coverage's 14 metric names and
count/covered/percentage relationships are closed and reconciled; mutation's five metrics are
independently reconstructed from the exact raw campaign. Missing or mutable attachments, path substitution, stale
source or producer digests, duplicate manifest IDs, prohibited status, synthetic metrics, and
NaN/infinity therefore fail before the Rust dispatcher accepts command success.

These local receipts are deliberately unsigned and record
`source_descriptor_bound: false`, `source_archive_bound: false`, and
`release_eligible: false`. They cannot qualify a release until the independent candidate
descriptor, source archive, artifact bindings, signatures, and remaining unavailable gates exist.

## Python interpreter contract

There are three intentionally separate Python execution lanes on macOS:

- Rust launches `command_plane_evidence.py` through the absolute root-owned
  `/usr/bin/python3`. The macOS 15 baseline currently resolves this to Apple Python `3.9.6`.
  `command_plane_evidence.py`, `tool_authority.py`, their imported helper closure, and all xtask
  Python tests must therefore remain Python 3.9 compatible. The two system-helper entrypoints use
  an absolute `/usr/bin/python3` shebang; ambient `PATH` cannot select their interpreter.
- Native benchmark, package, sanitizer, and release adapters are launched only through
  `CIGAR_XTASK_NATIVE_PYTHON_PATH`. Rust and the adapter independently require the reviewed binary
  to report exactly Python `3.14.6` and match `CIGAR_XTASK_NATIVE_PYTHON_SHA256`. The adapter is
  import-compatible with 3.9 for complete test discovery, but a native route cannot execute on it.
- A standard route's `python3` is the exact executable in that route's reviewed tool authority.
  Hosted CI pins it to `3.14.6`; it is neither inherited from ambient `PATH` nor substituted for
  the fixed system evidence interpreter.

The compatibility regression command is:

```sh
/usr/bin/python3 -B -m unittest discover -s crates/xtask/tests -p 'test_*.py'
```

The suite also starts `/usr/bin/python3` from a closed environment and imports all three xtask
helpers, preventing Python-3.10-only runtime APIs from silently returning to the system lane.

## Reviewed standard-tool authority

Every implemented non-native route runs under a least-privilege tool authority. The exact tool
names for each route are source-controlled in `route-tools.v1.json`; a route rejects an omitted or
extra tool, an authority for another command ID, and any executable whose protected-file SHA-256
differs from operator approval. Xtask clears the ambient environment, exposes the reviewed tools
through a private shim directory, and binds every direct execution and its content-free output
digests into the receipt. The receipt explicitly reports `network_enforcement: "not-enforced"`;
offline environment flags are not represented as an operating-system no-egress guarantee. Cargo,
Python, Node, and similar runtimes can load transitive files outside their top-level executable, so
these receipts are diagnostic and remain `release_eligible: false`.

`tool_authority.py` never invents an approval digest. An operator first supplies a canonical,
owner-private `cigar.xtask-reviewed-tools.v1` document containing exactly the selected route's
absolute canonical executable paths and independently reviewed lowercase SHA-256 values. From a
clean committed checkout, create the source-bound authority in an external private directory:

```sh
authority_root=/private/tmp/cigar-reviewed-tools
umask 077
test ! -e "$authority_root"
mkdir -m 700 "$authority_root"
mkdir -m 700 "$authority_root"/{cargo,corepack,go-build,go-mod,home,npm,rustup,uv}

/usr/bin/python3 -B crates/xtask/tool_authority.py draft \
  --command-id format-check \
  --reviewed-tools "$authority_root/reviewed-format-tools.json" \
  --environment "CARGO_HOME=$authority_root/cargo" \
  --environment "COREPACK_HOME=$authority_root/corepack" \
  --environment "GOCACHE=$authority_root/go-build" \
  --environment "GOMODCACHE=$authority_root/go-mod" \
  --environment "HOME=$authority_root/home" \
  --environment "NPM_CONFIG_CACHE=$authority_root/npm" \
  --environment "RUSTUP_HOME=$authority_root/rustup" \
  --environment "UV_CACHE_DIR=$authority_root/uv" \
  --output "$authority_root/format-check.authority.json"
```

Each environment directory must already exist, be canonical, owner-owned, and mode `0700`. The
operator must compare the emitted authority SHA-256 through an independent review channel. The
reviewed value is mandatory when independently reopening the document and for an
operator-reviewed execution:

```sh
approved_sha256='<independently-reviewed-lowercase-sha256>'
/usr/bin/python3 -B crates/xtask/tool_authority.py validate \
  --authority "$authority_root/format-check.authority.json" \
  --expected-sha256 "$approved_sha256"
export CIGAR_XTASK_TOOL_INPUTS="$authority_root/format-check.authority.json"
export CIGAR_XTASK_TOOL_INPUTS_SHA256="$approved_sha256"
```

If the SHA selector is deliberately omitted, Rust labels the authority
`review_status: "diagnostic-self-observed"`; the already non-release-eligible receipt may support
development debugging but is not launch qualification. Supplying a malformed or wrong digest
always fails. Release workflows must require `review_status: "operator-reviewed"`.

One authority is valid for one command ID and one exact clean Git source only. CI therefore needs
an operator-maintained digest set for the macOS runner family and drafts a distinct authority after
tool installation, for the checked-out source, for every xtask route it invokes. Until those
external reviewed digests are configured, affected hosted xtask jobs are an explicit bootstrap
blocker rather than release evidence.

### Hosted macOS CI bootstrap contract

The guarded `fast-ci.yml` source-quality and merge-matrix jobs and the `security.yml`
dependency-policy and coverage jobs use
`tools/quality/ci_tool_authority.py`. The shared setup action creates eight private cache roots
outside the checkout and hydrates the pinned Rust toolchain there. Existing locked hydration steps
populate these roots before collection. The generation route explicitly includes Node because
`protoc-gen-es` is a JavaScript executable; pnpm copies package files so the generator is not an
unreviewable hardlink into a shared store. Setup also stages byte-identical Rustup launchers as
private, canonical, single-link native Mach-O files named `cargo`, `rustc`, `cargo-fmt` and the other
Rust tools. When Homebrew supplies environment scripts in `bin`, setup selects the actual native
`libexec/bin/rustup` sibling; copying a wrapper script would preserve its hardcoded `rustup` dispatch.
Unknown script layouts are rejected. The source-quality lane also stages a byte-identical private
native Python executable because framework-package installation paths may be group-writable; no
global permissions, Python version or prefix override is changed. Its transitive framework/stdlib
files remain outside this top-level executable attestation. This preserves multicall dispatch and `+nightly` selection without relaxing the existing
no-alias/no-hardlink execution contract. Staging is unapproved observation: the exact staged paths
and bytes still require independent approval. The coverage route includes Rustup because its fixed
toolchain probe invokes `rustup component list`. Every route's bootstrap must:

1. start from the exact checked-out clean commit and pinned macOS arm64 runner/tool installation;
2. obtain the route's exact tool names from `route-tools.v1.json`, with no global superset;
3. obtain each canonical executable path and SHA-256 from an independent operator-controlled
   review channel, then create the protected `cigar.xtask-reviewed-tools.v1` input;
4. create all eight external mode-`0700` environment directories and use `tool_authority.py draft`
   to produce one authority document bound to the checked-out source and the reviewed tools;
5. run `tool_authority.py validate --expected-sha256 ...` with the drafted digest, which rereads
   the document, requires the current clean source and rehashes every tool, and confirm its tool
   paths and digests equal the reviewed ones before exporting both selector variables;
6. invoke exactly one matching xtask route, unset both selectors, and independently reopen the
   receipt; and
7. reject launch qualification unless the receipt binds the expected source, route, manifest,
   exact tool set, execution digests, and `review_status: "operator-reviewed"`.

Because the authority embeds the Git source object, an authority document is never reused for a
different commit; each run drafts its own. The approval is the reviewed tool set, which does carry
over between commits. Tool-byte, tool-path or runner-family changes require a new review. Omitting only `CIGAR_XTASK_TOOL_INPUTS_SHA256` is an explicit development diagnostic; it can
never satisfy this bootstrap contract. Omitting `CIGAR_XTASK_TOOL_INPUTS`, using an authority for a
different route, or supplying a stale/wrong digest always blocks execution.

Collection publishes `xtask-tool-review-source-quality`, `xtask-tool-review-dependency-policy`,
`xtask-tool-review-coverage` and `xtask-tool-review-merge-matrices` artifacts.
Each contains canonical observed tool manifests,
source-bound authority proposals and `proposal.json` (the observed source, runner image and
authority digests are recorded under `observed` for the reviewer). Its `approval_status` is always
`unapproved-observation`; collection exports no execution selector and cannot turn a missing
approval into a green guarded check. Artifact-service SHA-256 validation identifies the uploaded
bundle; it does not approve the executables inside it.

An independent operator must review each actual executable path/hash, the exact clean source
binding, runner image and private environment roots through the independent channel. Only after
that review may an administrator store the reviewed `approval_candidate` JSON in the corresponding
repository Actions variable:

| Artifact lane | Independently maintained Actions variable |
|---|---|
| `source-quality` | `CIGAR_CI_SOURCE_QUALITY_APPROVAL` |
| `dependency-policy` | `CIGAR_CI_DEPENDENCY_POLICY_APPROVAL` |
| `coverage` | `CIGAR_CI_COVERAGE_APPROVAL` |
| `merge-matrices` | `CIGAR_CI_MERGE_MATRICES_APPROVAL` |

The merge job runs on pushes to `main`. Its first run collects the proposal even if
the approval variable is empty. Review all eight routes, including the pinned Docker
and Kubernetes clients used in the chaos and migration tool lists. The job stages
the clients without starting a daemon or connecting to a cluster. After independent
review, store the reviewed JSON in the variable and rerun the failed job. Each command
uses its own manifest and the verifier reopens that suite's report under `quality/`.
The installation matrix runs separately after all eight receipts pass.

The JSON schema is `cigar.ci-xtask-approval.v2`, with exactly `schema_version`, `lane`, `runner`
and `routes`. `runner` names the runner family (`image_os`, `system`, `architecture`), not the
hosted image patch version, which GitHub rotates between runs. Each route contains exactly
`reviewed_tools` (the existing reviewed-tools schema). An approval is not tied to one commit: the
earlier `v1` shape bound the exact source revision and image version, so it went stale on every
push and every image rotation and no hosted run could pass. Do not copy an observation into a variable
without that review. Do not commit approvals to the PR, synthesize approved hashes from a local
observation, create an unprotected environment, or reuse npm/PyPI credentials for this bootstrap.
The current integration uses administrator-maintained repository variables; it neither creates nor
claims protected-environment reviewer enforcement. If the project's policy requires that additional
enforcement, an administrator must provision and approve it separately before qualification.

The normal PR merge checkout remains the integration target: its source revision may differ from
the PR head, and the authority drafted for it binds that revision. Any runner-family, executable
byte, tool-path or cache-root-path change requires a fresh review. The helper checks the external
approval before drafting the execution authority, validates the drafted authority against the
current source and the reviewed tool digests,
exports both selectors only to one matching child, and reopens the resulting command receipt with
the fixed system-Python producer runtime. Missing, malformed, stale or cross-lane approvals fail
before launch. A diagnostic/self-observed receipt is rejected. No secrets are requested or printed.

Successful operator-reviewed command receipts remain unsigned and `release_eligible: false`, as
specified by the existing contract; this bootstrap does not attest transitive toolchain files or
network isolation and does not replace package signing, other release checks or performance gates.
The remaining live-proof prerequisite is independent approval of actual hosted proposals followed
by passing guarded commands. A checkout with concurrent edits must still fail source snapshotting.

## External benchmark, package, and release inputs

The nine PRD benchmark/package/release routes have exact command lines but intentionally do not put
signer handles, evaluator keys, independent trust roots, candidate locations, or producer
workspaces on their CLI. Select those inputs with exactly one
`CIGAR_XTASK_COMMAND_INPUTS=/absolute/canonical/authority.json` and its independently reviewed
byte digest with `CIGAR_XTASK_COMMAND_INPUTS_SHA256=<lowercase-sha256>`. The authority is strict canonical
JSON, mode `0400` or `0600`, owner-owned, single-link, outside the checkout, and contains exactly:

- `schema_version: "cigar.xtask-native-macos-command-inputs.v1"`;
- one exact `route` ID;
- the clean Git `source` object emitted by the command evidence snapshot; and
- one route-specific, closed `inputs` object.

The adapter rejects embedded private-key bytes. Key and seed fields contain only absolute protected
file paths; candidate CLI paths such as `dist/` remain safe-relative and resolve only beneath the
authority's external `artifact_root`. Every input path is canonical and free of symlink traversal,
hardlinks, writable group/world permissions, portable case/Unicode aliases, and repository-local
fallback. File identity, size, timestamps, and SHA-256—and read-only input-tree inventories where
applicable—must remain stable through the delegated tool. Only the authority byte count and digest,
tool output digests, counts, and status are retained in the content-free raw result.

Native routes also require an explicitly selected interpreter:
`CIGAR_XTASK_NATIVE_PYTHON_PATH=<absolute-canonical-path>` and
`CIGAR_XTASK_NATIVE_PYTHON_SHA256=<operator-reviewed-sha256>`. The executable and every ancestor
must be protected; Homebrew is not assumed. The interpreter must report exactly Python `3.14.6`.
Its version-probe stdout/stderr byte counts and SHA-256 values are independently captured by Rust
and the Python adapter and included in the raw binding. The top-level executable is pinned, while
its transitive standard-library/framework files are explicitly not claimed as bound.

The closed input sets are:

| Route | Required authority inputs |
|---|---|
| `bench-micro-verify` | Candidate/baseline performance manifests, sample streams, attestations, evaluator-key files, and the comparison report |
| `bench-macro-verify` | The micro inputs plus installed local-scale driver, immutable profile/binding, and completed physical-scale receipt |
| `bench-efficacy` | Complete 12-comparator evidence root, environment, hidden seed file, evaluator-key file, and expected matrix report |
| `package-all` | Ten exact producer workspaces, empty assembly output root, and source epoch |
| `package-smoke` | External artifact root, runtime/tool build receipts, and empty installed-qualification evidence root |
| `release-sbom` | External artifact root, safe candidate/output directories, and source epoch |
| `release-sign` | External candidate, signer/public/private-key paths, reviewed OpenSSL identity, time window, signature directory, and exact payload/purpose list |
| `release-attest` | External candidate, source epoch, builder/workflow/network declarations, exact build commands, materials, and output path |
| `release-verify` | External artifact root, independent trust policy, verification time, and empty report workspace |

Absent or mismatched authority fails blocked before the delegated operation. Signing is never
inferred and no production key is generated. The sanitizer route rejects this selector and instead
uses the fixed public `verify-manifest`, `run --receipt`, and `verify-receipt --receipt` contract in
`tools/quality/production_sanitizers.py`.

For example, from a clean committed checkout:

```sh
evidence_parent="$(mktemp -d /private/tmp/cigar-evidence.XXXXXX)"
evidence_root="$evidence_parent/generate-check"
CIGAR_EVIDENCE_DIR="$evidence_root" cargo xtask generate --check
```

The generated inventory, not this example, is authoritative for route availability.
