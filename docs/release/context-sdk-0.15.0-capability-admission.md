# Independent broker capability admission checks

Python and Node public-client checks exercise capability declarations against a
synthetic authenticated loopback peer. They verify socket admission, actual
capability queries, dispatch reporting, and client usability after refusals.
They complement the [native compatibility matrix](context-sdk-0.15.0-capability-negotiation.md).

The final development check passes 20 Python and 17 Node tests with no skips.
It qualifies these source-bound checks on darwin-arm64. Native authorization,
installed distribution compatibility, other platforms, and release readiness
require their own evidence.

## Behaviors covered

- A trusted false declaration refuses capabilities, ranked compilation, checked
  compilation, budget preflight, and ranked explanation before opening a
  socket. Each refusal releases the pending slot; a following legacy revalidation
  uses its exact previous envelope and the default five-field v1 export.
- False declarations preserve ordinary option validation, cancellation, frame
  limits, and admission against a real pending request. They cannot mask an
  invalid timeout, cancellation, an oversized payload, or overload.
- True and unknown declarations require an authenticated capability query
  before a feature command. A successful query lacking the required feature
  refuses that feature; declarations cannot invent support.
- A socket close after the capability command preserves `Transport` with
  `dispatched:null`, sends one query, and never retries or sends the feature
  command. A following legacy call remains usable.
- A correlated successful response with a wrong capability schema or more than
  64 entries yields `IncompatibleWorker` with `dispatched:true`: the capability
  query was acknowledged. This does not assert dispatch of a feature command.
- Default v1 export and reimport lose declaration knowledge. Explicit v2
  protected-IPC export preserves all three states. Python connection repr
  excludes the synthetic credentials.
- Python rejects string subclasses in schema, host, epoch, and secret without
  invoking their comparison, length, or iteration hooks. Node rejects a revoked
  proxy as `InvalidInput` without invoking user traps.

The paired checks live in
`sdk/python/tests/test_capability_declaration_admission.py` and
`sdk/typescript/src/tests/capability-declaration-admission.test.ts`.
Their peers validate the existing grant transcript, HMAC proof exchange, request
correlation, operation order, exact request count, and cleanup. All credentials
and data are synthetic.

## Retained development evidence

Evidence is under `CIGAR/releases/cigar-0.15.0-development/`, outside the checkout.
Each named directory retains frozen inputs, emitted Node code, bounded raw logs,
actual command exits, and a `result.json` receipt. None is release qualified.

| Attempt | Result | Receipt SHA256 |
| --- | --- | --- |
| `capability-declaration-admission-01` | Failed: Python 12 pass and 8 fail; Node tests did not run because the broad frozen test compilation lacked optional telemetry dependencies; lint used the wrong parent configuration. | `46557d15de0626e645fab0430f4243aa5105a5d39c15b7da3434020a8d9da5b5` |
| `capability-declaration-admission-02` | Failed: Python 12 pass and 8 fail; Node 12 pass and 5 fail. Strict scoped compilation passed; frozen lint still classified the SDK import incorrectly. | `60f6a72e434aae7be0d6708a77b8020d2f44f26621e26d545ffabe2ec911849e` |
| `capability-declaration-admission-03` | Passed: Python 20 and Node 17; strict compilation and SDK-configured lint passed. Source bindings were stable during the study. | `645f2e6f8eab7835a9b07f9bcf20b64e3136039327d08530eac59b6fc8fe9e04` |
| `capability-declaration-admission-04` | Passed: same 20 and 17 tests after an unrelated preflight test comment changed; binds the final source state. | `c3b2529adab251aa739d671e5e2154d10a7c9b9f64aca4d0c97d914099d9da8d` |

The failure baselines independently reproduced four malformed-response dispatch
failures per SDK, four Python config-field failures, and the Node revoked-proxy
failure. They remain failed receipts after the runtime fixes. The separate
harness configuration failures remain recorded as harness failures.

Attempts 03 and 04 each bind 565 source and dependency files before and after
execution, along with frozen copies, emitted files, Node, the Python executable,
the compiler shim and discovered native compiler, and the bounded command helper.
The five command attempts finish with exit zero and no timeout, overflow, or
reader or cleanup errors. The source bindings include copied existing protobuf,
Node types, and undici types; they are not a fresh dependency installation.
Python tests reuse the existing locked development virtual environment. Its
complete transitive test dependency closure is not independently qualified here.

## Reproduction and limits

Use the normal repository SDK test commands for development. For receipt-backed
checks, retained `capability-declaration-admission-runner-03.py` accepts a new
named attempt directory and refuses to reuse an existing destination. It freezes
SDK bytes, checks Python imports resolve under the frozen package, compiles the
production TypeScript graph and this peer test with strict settings into a new
directory, and runs Node with the explicit TAP reporter. It uses no native
worker, network service, model, or company data.

Synthetic peer authentication establishes the test exchange, not publisher
identity, remote feature attestation, native grant authority, or source ACLs.
The v2 declaration remains trusted protected-IPC metadata. These correctness
checks do not establish heap or RSS bounds, historical memory causation,
performance benefit, process-kill recovery, or endurance. Previous installed
archive receipts bind their previous SDK source; they do not transfer to this
new capability implementation. The full
[release plan](../proposals/context-sdk-0.15.0-release-plan.md) remains required.
