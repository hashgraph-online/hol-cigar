# `@hol-org/cigar`

Local context graphs, exact token budgets, source citations and reviewed answers for
Node.js applications. **No HOL service, account, API key, daemon or database is required.**
CIGAR owns a Rust graph in a persistent local worker process.

This checkout builds the unreleased 0.15.0 candidate. The signed 0.14.2 release
is the compatibility baseline. The installation example below applies after
0.15.0 publication. Candidate qualification is tracked in the [release notes](../../docs/release/context-sdk-0.15.0-notes.md).

The broker supports independent agent processes. See the
[broker guide](https://github.com/hashgraph-online/hol-cigar/blob/v0.14.2/sdk/LOCAL_BROKER_GUIDE.md)
for host/client authority, provenance, reviews and failure semantics.
Qualification applies to the exact artifacts named in the signed release receipts.

## 0.15.0 local Context SDK

The 0.14.2 baseline reduces exact-token initialization and SDK transport overhead and adds
atomic, owner-bound single-use ticket consumption. It preserves existing SDK
operations, exact budgets, citations, authorization, freshness checks, work limits,
persistence and context ABI/protocol v1. Compilation limits, Python HTTP deadlines
and the patched Node runtime floor from 0.14.1 remain in place. See the
[0.14.2 release notes](https://github.com/hashgraph-online/hol-cigar/blob/v0.14.2/docs/release/context-sdk-0.14.2-notes.md).

## Install and check

Version 0.15.0 supports ESM on Node.js `>=24.22.1 <25`:

```text
npm install --save-exact @hol-org/cigar@0.15.0
npx --no-install cigar-context doctor
npx --no-install cigar-context demo
```

Exact archive hashes and qualification receipts will accompany the
[0.15.0 release](https://github.com/hashgraph-online/hol-cigar/releases/tag/v0.15.0).
The release retains canonical-CBOR union decoding, bounded worker hashing and
seven native build targets. HUMIDOR adoption and broader task qualification remain open.

The [historical 0.14.0 24-hour soak](https://github.com/hashgraph-online/hol-cigar/blob/v0.14.2/docs/release/context-sdk-0.14.0-soak.md)
and its independent replay apply to those named macOS ARM64 artifacts, not a new
24-hour qualification of 0.14.2. Node client RSS grew within its cap.

`doctor` verifies a real local compile. `demo` runs ingestion, dependency selection,
citations, cache reuse, trusted fixture reviews, source updates and stale-review
rejection. Add `--json` for machine-readable results. Both run without a model provider.
The package has no install script and downloads no worker at runtime.

The 0.15 development candidate adds `cigar-store` for explicit offline
verification, backup, restore and checkpoint-to-row migration. For example,
`npx --no-install cigar-store verify --domain project --source /absolute/closed/store`.
Stop the owner first; copies require new destinations and separate activation.
See [the packaged broker guide](BROKER_GUIDE.md#offline-store-maintenance-015-development-candidate).

## Five agents sharing one graph

Run the packaged offline example after installation:

```sh
node --input-type=module -e 'import {runSharedViews} from "@hol-org/cigar/examples/shared-views"; console.log(await runSharedViews());'
```

The example runs five concurrent scripted agents through one worker/index. A trusted
host creates each view with `await graph.createView({id: "agent-1", allowed_sources:
["shared-policy", "agent-1"], writable_sources: ["agent-1"], policy_revision: "host-policy-1"})`.
Use `view.replaceSource(source, documents)` and `view.compile(request)`. Bind claims
to `result.context.snapshot.id`, obtain independently trusted `view.reviewKeys(draft)`
verdicts, and call `view.checkAnswer(result.context, draft, reviews)` before release.

Request `allowed` may only narrow the host's scope. Empty source lists deny all;
writable sources must be readable. ID collisions across sources are rejected.
Redefining or `await graph.revokeView(id)` invalidates the old handle. Any change
inside the readable sources/edges, even unselected evidence, requires fresh reviews.
Updates strictly outside the scope leave existing reviews valid. The assessment's
`checked_graph_revision` identifies a check point, not authority for a later effect.

Keep root graph access, scope configuration and reviews outside agent control.
These are logical scopes inside a trusted host/privacy domain, not authenticated
capabilities or an OS sandbox. For separate processes, use a host-owned
`LocalContextBroker` and one `LocalContextClient` per agent. The broker can persist
admitted evidence in an explicitly configured local directory. Recovery creates a
new authority epoch: reissue grants, recompile and obtain fresh reviews. Ordinary
graph views remain in-memory handles. Native graph calls remain serialized.
HUMIDOR retains scheduling and recovery; adopting the optional context-to-Honey
bridge requires its separate integration qualification.

All 0.12 root APIs retain their behavior. New view methods require the worker's
`context_views.v1` capability and fail with `IncompatibleWorker` if it is absent.

## Local Rust context graph

```ts
import { LocalContextGraph } from "@hol-org/cigar/context";

const graph = await LocalContextGraph.create("my-project");
try {
  await graph.replaceSource("docs/retries.md", [
    {id: "retry-policy", source: "docs/retries.md", text: "Retry at most three times."},
  ]);
  const result = await graph.compile({query: "retry", max_tokens: 512, reserve_tokens: 64});
  console.log(result.rendered); // use as ordinary context data in your application's prompt
} finally {
  await graph.close();
}
```

The local-only `/context` entry point avoids loading remote/protobuf code. Root exports also
include the new API without removing existing exports. `upsert`, `remove`, `link`/`unlink`,
atomic `replaceSource`, line-preserving `chunks`, `compile`, `verify`, `delta`, `applyDelta`,
`stats`, and `clearCache` use the same Rust selector, citations, exact `o200k_base` accounting,
incremental indexes, and bounded token cache as the Rust library. No server or model is needed.

The optional `promptView(snapshot, maxTokens)` returns a `LocalContextPrompt` with every
selected text block and short citation handles. Retain its citation map and full snapshot;
`verifyPrompt(prompt, snapshot)` and `resolveCitation("c1", prompt, snapshot)` check against
the expected authorized snapshot. A separate exact budget fails without truncating evidence.
Token savings depend on citation overhead. Source replacement reuses unchanged indexed documents.

The native inventory covers macOS ARM64/x64, Linux glibc/musl ARM64/x64 and
Windows x64. Use the signed receipt for your exact archive to identify its
installed tests, independent build comparison and offline qualification. Browser,
edge runtimes that prohibit subprocesses, and
CommonJS are outside this package's runtime contract. On an unsupported platform,
an explicitly supplied, trusted absolute `workerPath` can select a worker built from
the matching Rust 0.15.0 source. There is no install script, runtime download, PATH
lookup, shell, or implicit file ingestion. The worker is a persistent subprocess, not a native
Node addon or sandbox; it inherits your environment and OS privileges. Bundled bytes are checked
against their package manifest, not independently authenticated. Reuse a graph to amortize
startup; IPC and process memory cost more than embedding Rust directly.

Pass `allowed` IDs for each query when source permissions differ (`[]` authorizes none).
`required` evidence includes complete hard dependencies/counterclaims. Source withdrawal leaves
hard edges fail-closed until explicitly repaired. Full text is default; `excerpt_mode:
"query_windows"` opts into source-line excerpts. Digests detect changes; they are not signatures.
Delta reuse saves transport/storage bytes, not stateless prompt tokens. Budgets count complete
Rust-rendered context; reserve provider framing/history/output separately.

Use `await using` or `await graph.close()`. Calls are ordered, with at most 32 pending (configurable
`maxPending` 1..128), 64 MiB aggregate queued requests, 32 MiB per request, and 64 MiB per response.
`timeoutMs` defaults to 30 seconds **per active exchange**, including pipe writes; queued calls
wait their turn. `close()` aborts the active call and rejects the queue. Unsafe numeric integers
are rejected, not silently rounded. Customize graph/cache `limits`; default cache is 2048
strings/8 MiB. `clearCache` drops retained text but does not promise zeroization.
Errors expose a content-free `LocalContextError.code`. Timeout, malformed wire fields, and
protocol/pipe failures permanently close the graph; no mutations are automatically retried.

## Complete workflow and diagnostics

Import the same complete example run by `cigar-context demo`:

```ts
import { runLocalWorkflow } from "@hol-org/cigar/examples/local-workflow";

const result = await runLocalWorkflow();
console.log(result.status); // passed
```

Its reviewer uses separately authored fixture facts. Replace that reviewer with your
authenticated support-checking process for real answers; the library does not judge
arbitrary claims. Keep a graph alive across requests in your application, and use
`replaceSource` after edits so the cache and indexes retain their value.

```ts
import { getLocalContextCapabilities } from "@hol-org/cigar/context";

const capability = getLocalContextCapabilities();
console.log(capability.platform, capability.worker_available, capability.guidance);
```

The capability API inspects local worker bytes without spawning. `doctor` additionally
starts the worker, compiles synthetic context, verifies the snapshot and closes it.
`WorkerUnavailable` means a missing/unexecutable worker; `UnsupportedPlatform` means
there is no matching bundled target; `WorkerIntegrity` requires reinstalling verified
bytes. These errors do not indicate missing HOL services. For a deliberately supplied
matching worker, use `LocalContextGraph.create("project", {workerPath: "/absolute/path"})`
or `cigar-context doctor --worker /absolute/path`.

The 0.15 development branch also provides a file-only operational mode:
`doctor --operational --read-only --json`, with explicit worker, manifest and
platform arguments. Add `--store-size` with a private store and its storage mode
to report bounded logical file lengths. It opens no database and does not verify
live readiness or allocated disk usage. See the
[store-size diagnostic guide](../../docs/operational-doctor-storage-size.md).

The installed package includes `AGENT_GUIDE.md`, `BROKER_GUIDE.md`,
`SELECTION_EXPLANATIONS.md`, `SYNTAX_INGESTION.md` and `llms.txt`. The
[agent integration guide](https://github.com/hashgraph-online/hol-cigar/blob/v0.14.2/sdk/LOCAL_CONTEXT_GUIDE.md)
covers explicit file ingestion, graph relationships, authorization and the answer-review flow.

## Compatible remote client

Choose `CigarClient` when connecting to an existing CIGAR server. It supports all 45
frozen HTTP operations, resumable SSE streams, bounded deadlines, abort signals,
typed problems, pagination, idempotency-bound retries and local bundle/delta verification.
It accepts your server's URL; HOL hosting is optional. The exported `CONTEXT_ABI`
constant remains `cigar.context.v1`.

```ts
import { CigarClient, createIdempotencyKey } from "@hol-org/cigar";

const client = new CigarClient({
  baseUrl: "https://cigar.example",
  bearerToken: process.env.CIGAR_TOKEN,
});

const result = await client.compileContextBundle({
  payload: { plan_id: planId },
  idempotencyKey: createIdempotencyKey("compile"),
}, { timeoutMs: 15_000 });
```

Every mutating method preserves the caller's idempotency key across retry attempts.
`dispatchEffect` is never retried automatically, even when a larger attempt count is configured.
Use `for await` or `await using` with `subscribeSpaceEvents`; reconnections send the last
verified event ID.

Bearer providers receive the call's abort signal. Supplying a custom `fetch` requires
`trustCustomFetch: true`; the SDK still requests `redirect: "error"`. Published source
maps contain their exact source text, including declaration maps, and the package has no
postinstall hook.

Remote HTTPS construction requires an explicit `bearerToken` value or provider. The SDK never
discovers credentials from the URL, environment, project configuration, proxy settings, or a
redirect target. Explicit cleartext loopback mode remains available only for local development.
Node proxy environment variables are rejected when using the default fetch implementation. A
caller that intentionally supplies a proxy-aware fetch must inject it and set `trustCustomFetch`;
that explicit transport becomes the caller's channel-identity and redirect-policy boundary.

Run `pnpm qualify:bundle` to verify the packaged cross-SDK fixture and print its semantic
bundle ID.

## Honey two-agent observer

The packaged `dist/examples/two-agent-observer.js` example uses a distinct observer credential and
only the disclosure-safe `previewHandoff` and `getSpaceLog` reads. It reports counts and authority
attenuation without printing task text, source material, result claims, credentials, or event
payload digests:

```text
CIGAR_URL=http://127.0.0.1:8080 \
CIGAR_OBSERVER_TOKEN=... \
CIGAR_HANDOFF_ID=... \
CIGAR_SPACE_ID=... \
node dist/examples/two-agent-observer.js
```

The observer principal must be provisioned independently. This example never accepts, records,
merges, or revokes a handoff and therefore does not receive Agent A or Agent B mutation authority.

## Answer review

Use `await graph.reviewKeys(draft)` to bind every atomic claim to the supplied
snapshot. Obtain `LocalClaimReview` verdicts from a separate trusted host reviewer,
then call `await graph.checkAnswer(request, draft, reviews)`. Display only assessed
claims when `decision === "release"`. The check recompiles current authorized
context and refuses stale snapshots/reviews, invalid citations, missing support
or unreviewed explicit conflicts. `confidence_bps` (0–10000 or null) is telemetry;
it never authorizes release. Keep policy and verdicts outside model control.
CIGAR does not run a semantic judge. See the
[core contract](https://github.com/hashgraph-online/hol-cigar/blob/v0.12.0/crates/cigar-context/README.md#check-answers-before-display).
