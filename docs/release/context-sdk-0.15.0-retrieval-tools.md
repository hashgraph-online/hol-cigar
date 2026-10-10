# CIGAR 0.15 retrieval tools: development contracts

These opt-in tools are locally verified development implementations. They do not
establish held-out retrieval benefit, performance gates or final archive qualification.
Legacy selector defaults and the Rust `ContextRequest` field list remain unchanged.

## Exact mandatory-evidence preflight

Restricted clients expose Python `preflight_budget(request, budget)` and Node
`preflightBudget(request, budget)` after negotiating `budget_preflight.v1` (and
`selection_policy.ranked.v1` for ranked requests). `budget` contains
`model_allowance`, `answer_reserve` and `tool_reserve`. Request `reserve_tokens`
is an additional reserve. Each declared allowance/reserve is bounded by 16,777,216.

The report uses the native tokenizer and actual rendered citation framing to count
the full mandatory hard closure, including dependency/counterevidence edges and
citation-preserving text coalescing. Unknown and unauthorized required IDs share
`RequiredUnavailable`; closure limits fail explicitly. The report contains no
candidate IDs or text. Required closure tokens may be zero for an empty request;
minimum allowances still require the native positive evidence allowance of one.

`evidence_allowance` is the smaller of the request evidence cap and model allowance
minus all reserves. `minimum_context_allowance` includes the request reserve;
`minimum_model_allowance` includes all reserves. `block_limit_satisfied` and
`required_fits` describe this observation only. `admission_checked` is always false:
preflight allocates no ticket, reserves no retention capacity and promises no later
admission. Source changes, grant revocation, expiry or quota pressure can invalidate
an otherwise fitting compile.

To enforce the reported model allocation at compile, use request `max_tokens =
evidence_allowance + reserve_tokens` and keep that request reserve. An ordinary
compile does not automatically inherit an earlier report or its answer/tool reserves.
Optional candidates can consume the remaining evidence allowance. Timeout and
cancellation cover negotiation and observation without dispatching a mutation.
Published 0.14 predates agent capabilities and closes that unknown command; its
transport uncertainty is preserved, with no retry or invented incompatibility proof.

## Optional offline lexical baseline

Import Python `cigar_sdk.retrieval.lexical_candidates` or Node
`@hol-org/cigar/retrieval` (`lexicalCandidates`). Supply documents, query and
explicit `allowed_sources`/`allowedSources`. The adapter filters sources before
reading document IDs/text or calculating corpus statistics. The application must
supply host-authorized inputs; the native selector independently authorizes returned
IDs. This pure adapter neither retrieves credentials nor reads files/network.

The fixed profile `ascii-words.v1` uses lowercase `[A-Za-z0-9_]+`, BM25 k1=1.2,
b=0.75 and positive IDF. Scores are rounded into 1e-9 bins, then ties use ASCII ID
order. Zero-score documents are omitted. This is an explicit lexical baseline,
not a multilingual or general retrieval-quality claim. Identical input order does
not affect ties. Duplicate authorized IDs and malformed authorized documents fail;
denied document IDs/text do not influence results.

Limits: 100,000 input documents, 4,096 allowed sources, 8,192 UTF-8 query bytes,
64 unique query terms, 1 MiB per authorized document, 64 MiB authorized text,
2,000,000 corpus terms and 1–4,096 output candidates. Native-compatible IDs are
1–128 ASCII graphic characters. Errors contain no input content. Only query-term
counts and full document lengths are retained, bounded by these limits.

## Authorized ranked dispositions

Python broker clients expose `explain_ranked(ticket)` and Node `explainRanked(ticket)`
after negotiating `ranked_explanation.v1`. The separate `cigar.ranked-explanation.v1`
report embeds the unchanged selected-step explanation and adds authorized supplied
roots in input order. It observes actual selector decisions rather than inferring
omissions from a final snapshot. Unknown and denied supplied roots are both absent;
missing dependency identities are never reported. Duplicate supplied IDs retain the
existing `InvalidInput` contract rather than being silently removed.

Dispositions are `selected`, `covered` (mandatory or earlier closure already included
that root), `missing_dependency`, `candidate_limit`, and `budget` (token or physical
block ceiling). Optional ranked roots that cannot fit are skipped while subsequent
roots are considered. Ranked preparation retains one root closure at a time; its
ordered pending roots reference existing graph IDs. The public `max_candidates`
meaning remains a root bound, with existing hard-closure limits also enforced. Same-text roots can add original citations to an existing
physical block even at the block ceiling, subject to exact rendered token accounting.
The legacy packing loop and explanation schema are unchanged. Native Debug output
reports counts/dispositions rather than root IDs.

Only current own ranked tickets can be explained. Full view evidence, grant,
provenance, expiry and source lineage are revalidated first. An unrelated private
source write can preserve the original view; an authorized source revision change
invalidates the whole ticket with `Stale`. This implementation does not invent a
per-document `superseded` status from absence or disclose newer source contents.
Revoked socket authentication closes before dispatch (SDK `Transport`, dispatched
false); direct native authority checks return `AccessDenied`. Failed observation
never triggers a compile or mutation retry. Ordinary legacy tickets fail explicitly.

## External vector/hybrid rank contract

Python restricted clients expose `compile_ranked_checked(request, expected)` and
Node `compileRankedChecked(request, expected)`, negotiated with
`compile_ranked_checked.v1`. The request must explicitly choose `ranked`.
`expected` maps EVERY source in the grant's readable scope to its exact native
`{epoch, version}` revision, including never-admitted/tombstone sources. Versions
are canonical decimal strings, never JavaScript numbers. Do not silently substitute
ordinary ranked compile if this capability is missing.

The native broker validates current grant, provenance, expiry and lineage, then
checks the complete source set and revisions and performs selection/ticket capture
within one exclusive scheduler execution. Missing, extra, unknown and private source
key sets share `AccessDenied`; mismatched versions/epochs return `Conflict`. No ticket
is created on these failures. Legacy requests fail explicitly. A matching set does
not reserve quota or promise success: ordinary budgets, dependencies and retention
limits still apply. Successful tickets retain the exact checked revisions and become
stale after authorized source changes. Recovery epochs invalidate old rank manifests.

Build a retriever manifest from the host's exact authorized source bytes, document
IDs/digests, grant scope/policy identity, tokenizer/index/ranker configuration and
acknowledged native source revisions. Source mutation acknowledgements expose
`receipt.revision`; a retained host reconciliation proof exposes the historical
`admitted_revision`. Keep those identities with the corresponding admitted bytes.
A later `source_revision` query alone cannot prove that an older index describes
those bytes. Unknown mutation outcome stays unknown; do not infer success or retry
from a matching revision. This API checks revision freshness, not whether an
application has truthfully associated its index bytes and revisions.

Filter authorized sources BEFORE corpus statistics, embeddings or hybrid scoring.
A provider receives only application-authorized input; CIGAR creates no embedding
service calls, credentials, vector database, cloud resources or external grants.
External service scores are application ranking signals, never authority or semantic
truth. Supply a stable unique ordered list of native-compatible IDs; ties belong to
the external retriever's frozen deterministic contract. Unknown/denied IDs are
suppressed without disclosing which condition applied. Native mandatory closure,
counterevidence, original citations and exact rendered budgeting remain authoritative.
Record the external manifest with evaluation evidence, without sending private IDs
or text to telemetry.

On `Conflict`, refresh the application index/manifest from known current admitted
bytes and rerank as a NEW explicit application operation. The SDK does not retry.
A transport timeout/cancellation can leave ticket creation uncertain even though
this call does not mutate source evidence; do not classify it as a proven conflict.

## Local graph and scoped-view parity

Trusted-host local graphs expose Python `preflight_budget(request, budget)` /
`explain_ranked(request, snapshot)` and Node `preflightBudget(request, budget)` /
`explainRanked(request, snapshot)`. Local scoped views expose the same preflight
method and `explain_ranked(context)` / `explainRanked(context)`. Types are also
available in the existing SDK broker-types modules; these data-only imports do not
start a broker or load optional telemetry dependencies.

Local worker features negotiate `budget_preflight.v1` and `ranked_explanation.v1`;
unsupported workers fail before sending the new commands. Scope and exact snapshot
checks stay native. Local views are logical trusted-host partitions, not broker
credentials or an operating-system sandbox. Their authorized evidence must still
match, including unselected data; private outside writes can preserve a view.
Revision-bound external admission uses the broker API and its native source epochs;
it is not advertised as a local graph capability.

## Remaining mandatory retrieval work

### Baseline-only evaluation phase

The benchmark producer now supports `freeze --baseline-only`. Supply the same
label-blind workload, exact counter, seed and paired Python/Node descriptors as
the full producer, with exactly these three treatment keys:

- `released-014-default`
- `released-014-hook`
- `flat-lexical`

The baseline registration deliberately excludes `candidate-015-ranked` and its
SDK descriptor. It retains every task, all three token budgets and both runtimes,
using the same frozen ordering, source closure, original outcomes and token/citation
replay. Hook and flat treatments must use the exact released-default renderer.
The producer rejects candidate treatments, cells or a changed phase. `run` and
`export` consume the resulting registration through the existing CLI.

Baseline registrations, runs and exports use separate v2 schemas with
`phase: baseline-only`. Exported runtime streams contain only the three baseline
methods; they cannot satisfy the complete four-method benefit scorer. Reports
leave coverage and power review pending and mark candidate comparison false.
Neither a phase name nor passing source tests establish independent labels,
split review, feasibility, statistical power, runtime qualification or benefit.

Use these outputs to review baseline feasibility, annotation coverage, clustered
variance and the prespecified effect/power assumptions before exposing candidate
scores. Freeze the reviewed final comparison separately; the original full v1
registration remains the default and still requires all four methods. Do not
pool Python and Node observations as additional independent tasks, tune from
held-out baseline labels, or replace failed baseline cells with retries.

Independent final labels must stay separate from selector tuning. The preregistered four-method/
three-budget, three-domain clustered evaluation in
`../proposals/context-sdk-0.15.0-retrieval-protocol.md`, runtime/token/citation/closure
checks and all held-out acceptance gates remain mandatory.
