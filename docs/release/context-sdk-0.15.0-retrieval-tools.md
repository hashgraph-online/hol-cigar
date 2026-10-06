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
roots are considered. Same-text roots can add original citations to an existing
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

## Remaining mandatory retrieval work

A source-revision-bound external vector/hybrid rank contract and standalone local/
view SDK observation methods remain pending. Independent final labels must stay
separate from selector tuning. The preregistered four-method/three-budget,
three-domain clustered evaluation in
`../proposals/context-sdk-0.15.0-retrieval-protocol.md`, runtime/token/citation/closure
checks and all held-out acceptance gates remain mandatory.
