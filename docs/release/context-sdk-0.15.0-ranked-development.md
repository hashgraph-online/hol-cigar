# Ranked selection development contract

This implementation is a development candidate, not held-out retrieval benefit
or release qualification evidence. Legacy selection remains the default.

Rust retains every original public `ContextRequest` field and the existing
`compile`, `explain`, scoped-view and broker entry points. A complete struct
literal is exercised by the native contract test. `ContextSelectionRequest`
contains the unchanged request plus `SelectionPolicy`; explicitly versioned
`compile_selection` and `explain_selection` entry points select that policy.
The default envelope serializes directly through the original request,
preserving exact field order and bytes. The ranked wire envelope rejects
duplicate, unknown and unsupported-policy fields.

Python and Node accept `selection_policy: "ranked"` on their request objects.
Restricted clients first negotiate `selection_policy.ranked.v1` under the
current grant, sharing the call deadline across negotiation and compilation.
They dispatch the independently introduced `compile_selection` broker command.
The existing public broker `Compile` command still takes `ContextRequest`.
Explicit `"legacy"` requests remove that SDK-only key before the legacy broker
command. Local graph and scoped-view clients check the worker capability before
sending ranked requests. An older worker returns `IncompatibleWorker` locally;
the SDK does not silently substitute legacy selection.

Ranked selection considers authorized existing IDs in supplied
`semantic_candidates` order. Unknown or denied IDs do not produce evidence or
disclose their existence. Required roots retain their existing exact hard
closure. Optional roots whose complete closure exceeds a bound are skipped;
the next supplied root can fit. Dependencies and counterevidence stay complete.
This policy has no lexical fallback and no optional graph expansion. Exact
rendered token and block bounds remain enforced by the existing packer.

A domain-separated ranked policy identity distinguishes snapshots from legacy
snapshots. Scoped contexts privately retain the selection envelope, include it
in their commitment and recompile using that policy during explanation,
answer checks and broker revalidation. Existing source revisions, grant
authority, expiry and fresh recovery epochs still apply.

Synthetic native and paired SDK tests establish these contracts only. The
independent scorer/protocol is in `context-sdk-0.15.0-retrieval-protocol.md`.
Budget preflight, omission explanations, a lexical candidate adapter,
independently authored held-out labels and task benefit, comparative token and
latency evidence, and exact-distribution compatibility remain release work.
