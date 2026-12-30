# Request encoding: local compatibility and admission evidence

This development checkpoint verifies Python and Node public-client request encoding.
It does not qualify the release, explain the historical Node soak, or establish a
process heap/RSS bound. Required endurance, installed distribution, platform and
performance checks remain open in [the execution tracker](context-sdk-0.15.0-execution.md).

The public probes are independent of the encoder implementation:

- [Python public admission probes](../../sdk/python/tests/test_request_encoding_admission.py).
- [Node public admission probes](../../sdk/typescript/src/tests/request-encoding-admission.test.ts).

Each synthetic loopback peer checks both authentication proofs, captures the raw
command frame, and compares it with the runtime's existing standard JSON serializer.
The peer does not implement native command semantics. Its credentials are synthetic;
these tests use no native worker, model service, company data or cloud resources.

## Retained failures and demonstrated changes

The original Python serializer rejected oversized requests after allocating the full
JSON representation. With caller inputs allocated before tracing, a 16 MiB value
and a 16 MiB key produced SDK allocation peaks of 37,750,441 and 37,750,523 bytes.
Both returned `LimitExceeded` with `dispatched=False` and opened no socket, but
failed the preregistered 8,388,608-byte scratch ceiling.

The initial chunked encoder still copied the whole request to remove a legacy
selection-policy marker. An independent 600,000-member request exposed a
23,069,448-byte SDK allocation peak. That failed measurement is also retained.
The subsequent implementation streams the omission without modifying the caller.

The original Node code attempted whole-envelope `JSON.stringify` for all three
oversized value/key/array probes. An instrumented serializer refused that operation,
producing `InvalidInput` where the probe required `LimitExceeded`. These are
instrumented path failures, not measurements of Node heap allocation.

## Verified local coverage

The final local admission run contains **25 Python and 31 Node public probes**, plus
four pure encoder tests per runtime: **29 Python and 35 Node checks passed**, with
no skips and empty stderr. The tests verify:

- Exact legacy UTF-8 bytes, Unicode/control escapes, Python floats and tuples,
  Node surrogate escaping, integer-key order, shared objects, null-prototype
  records, undefined omission and sparse-array nulls.
- Admission of exactly 2 MiB and refusal of one additional byte for four string
  encodings, followed by a successful call on the same client.
- Large values, large keys, large arrays and Python legacy-policy processing with
  the 8 MiB SDK scratch ceiling; no socket opens on refusal.
- Cycle/nonfinite/custom-object and hook refusal, content-free errors,
  `dispatched=False`, and admission-slot release.
- Expired encoding deadlines, rejection before ranked capability negotiation,
  and policy detection without executing mapping, accessor or proxy hooks.
- Legacy policy removal with unchanged caller input; inherited Node policy
  accessors are ignored without invocation.

Admission run `checks-03` freezes 59 Python package files and 87 TypeScript source files,
the two Python test files, emitted JavaScript, compiler/runtime hashes, command
arguments and raw logs. Source, frozen and emitted closures stayed unchanged during
compilation and execution. A separate candidate native regression passed 63 Python
and 32 Node tests using the immutable `fbaa3e1768dd843e305c1c50b9a079c7af21f1a0a29ba08989a2fa2614b9744d`
worker. Its six implementation/pure-test hashes match the final admission closure.

After adding one negotiation-uncertainty test per runtime, `checks-04` independently
ran the five updated pure tests in each runtime. All passed with empty stderr and
unchanged source/emitted closures. Four runtime files and both public probe files
still matched `checks-03`; that public suite was not rerun or pooled. The new tests
prove preservation of the original `Transport` error with unknown dispatch and
one negotiation attempt, without guessing a missing capability or caching success.

## Evidence receipts

Evidence is stored outside the worktree in the sibling
`releases/cigar-0.15.0-development` directory. Each named directory retains its
plans, raw output and `result.json`; failed runs have not been relabeled or replaced.

| Directory | SHA-256 of `result.json` | Result |
| --- | --- | --- |
| `request-encoding-admission-baseline-01` | `14c9ac704364a3c075048fa5648fd5be31233c6d7295482fb9295d64b3e54331` | Two expected pre-fix allocation failures |
| `request-encoding-node-baseline-01` | `8f4f7d518cf56e6c76fb72f150bccdc021fde4d0809f2824d05f98f358fbf162` | Three pre-fix instrumented path failures |
| `request-encoding-legacy-baseline-01` | `08873d45d6cd66946b85630ea69ff03f893f7a25e4d1781519f32a606bac0abf` | Initial legacy-copy allocation failure |
| `request-encoding-admission-checks-01` | `7d0855950ea1de8083d3ac854c425c9180ca0d428cf4429d4176239f98149b8b` | Initial 20 Python / 26 Node public probes passed |
| `request-encoding-admission-checks-02` | `0c215e606aae14574343f77421289641e1616d929b32af4d25d5c842593eb0ed` | Expanded 29 Python / 34 Node checks passed |
| `request-encoding-admission-checks-03` | `1451742dddabdc580f83029c138c571a8dd96030330291b3b4e4a8cc1687ea32` | Final 29 Python / 35 Node checks passed |
| `request-encoding-admission-checks-04` | `9a23777f2b2b37eb3213bd088615ffe0638c2e6b61866ba14dd26df9248512a3` | Updated five pure tests per runtime passed; runtime/public bytes equal run 03 |
| `request-encoding-regressions-01` | `485839d947fd237625f5b333480658f1e42a5f63d9aefb717aa5ba31d9da8ad3` | Candidate native regression and static checks passed |
| `request-encoding-published-regressions-01` | `eef07e71862bd1fa4a1937be5ca274e32b6524804dcad4b0b1ecef50efebc308` | Signed control: 62 Python / 31 Node passed; one negotiation expectation failed per runtime |

## Qualifications still required

The scratch ceiling measures Python allocations for the declared hostile inputs;
it does not measure process RSS or prove every possible input. Node uses bounded
application output chunks, but V8 property enumeration can allocate caches dependent
on object width. Runtime operations are synchronous and are not preemptible; deadline
polls occur between application chunks/elements. These limits must remain distinct
from the release's process-memory and endurance gates.

The signed 0.14.0 worker control also exposed two retained feature-negotiation test
failures: an unsupported capability command closes the connection, yielding
`Transport` rather than the tests' expected `IncompatibleWorker`. An arbitrary
transport failure cannot prove that a capability is absent. Preserve uncertainty
and no automatic retry; the compatibility gate remains open.

This evidence comes from local source and emitted JavaScript, rather than installed
final archives. Exact distribution qualification, all supported platforms,
72-hour uninterrupted and 24-hour recovery studies, comparative performance and
the remaining evaluation gates are still required.
