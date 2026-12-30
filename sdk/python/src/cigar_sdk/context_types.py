"""Typed wire values for the local Rust graph (separate from the frozen remote ABI)."""

from typing import Literal, NotRequired, Required, TypedDict

LocalEdgeKind = Literal["requires", "contradicts", "supports", "related"]


class LocalAnswerClaim(TypedDict):
    text: str
    citations: list[str]
    confidence_bps: int | None


class LocalAnswerDraft(TypedDict):
    snapshot_id: str
    claims: list[LocalAnswerClaim]
    abstain: NotRequired[bool]


class LocalClaimReview(TypedDict):
    """Host-trusted judgment; never take this from the generator's untrusted draft."""

    claim_key: str
    verdict: Literal["supported", "unsupported", "contradicted", "unknown"]
    reviewed_counterevidence: NotRequired[list[str]]


class LocalAnswerPolicy(TypedDict, total=False):
    min_sources: int
    high_confidence_bps: int


class LocalClaimAssessment(TypedDict):
    claim_key: str
    independent_sources: int
    issues: list[
        Literal[
            "uncited",
            "invalid_citation",
            "insufficient_sources",
            "unreviewed",
            "unsupported",
            "contradicted",
            "unknown",
            "unreviewed_counterevidence",
        ]
    ]


class LocalAnswerAssessment(TypedDict):
    snapshot_id: str
    draft_id: str
    decision: Literal["release", "abstain"]
    claims: list[LocalClaimAssessment]
    confident_failures: int
    missing_confidence: int


class LocalDocument(TypedDict):
    id: str
    source: str
    text: str
    start_line: NotRequired[int]


class LocalContextLimits(TypedDict, total=False):
    max_documents: int
    max_document_bytes: int
    max_total_bytes: int
    max_edges_per_document: int
    max_edges: int
    cache_entries: int
    cache_text_bytes: int


class LocalContextRequest(TypedDict, total=False):
    query: str
    max_tokens: int
    reserve_tokens: int
    required: list[str]
    allowed: list[str] | None
    semantic_candidates: list[str]
    policy_revision: str
    max_candidates: int
    max_blocks: int
    graph_depth: int
    evidence_per_term: int
    excerpt_mode: Literal["full", "query_windows"]


class LocalRankedContextRequest(LocalContextRequest, total=False):
    """Explicit selection-policy request; the historical base schema stays unchanged.

    ``ranked`` requires negotiated worker support. ``legacy`` explicitly selects
    the original policy for controlled comparisons. TypedDict is a static schema,
    not runtime authorization or validation.
    """

    selection_policy: Required[Literal["legacy", "ranked"]]


class LocalCitation(TypedDict):
    node_id: str
    source: str
    document_digest: str
    start_line: int
    end_line: int


class LocalContextPrompt(TypedDict):
    schema: Literal["cigar.context-prompt.v1"]
    id: str
    snapshot_id: str
    tokenizer: str
    rendered: str
    rendered_tokens: int
    max_tokens: int
    citations: dict[str, list[LocalCitation]]


class LocalEvidenceBlock(TypedDict):
    text: str
    citations: list[LocalCitation]


class LocalSelectionStats(TypedDict):
    documents: int
    lexical_matches: int
    candidates: int
    selected_blocks: int
    selected_sources: int
    query_terms: int
    covered_terms: int
    rendered_tokens: int
    available_tokens: int
    unavailable_roots: int
    limit_rejected_roots: int
    budget_rejected_roots: int


class LocalContextSnapshot(TypedDict):
    id: str
    domain: str
    policy_revision: str
    tokenizer: str
    graph_revision: int
    blocks: list[LocalEvidenceBlock]
    stats: LocalSelectionStats


class LocalContextResult(TypedDict):
    snapshot: LocalContextSnapshot
    rendered: str


LocalSelectionSignal = Literal[
    "required", "lexical_match", "declaration_match", "semantic_candidate", "graph_expansion"
]


class LocalSelectionStep(TypedDict):
    root_id: str
    added_ids: list[str]
    signals: list[LocalSelectionSignal]


class LocalSelectionExplanation(TypedDict):
    """Current selection trace, not truth confidence or execution authority. Contains selected IDs."""

    schema: Literal["cigar.context-selection-explanation.v1"]
    snapshot_id: str
    request_id: str
    checked_graph_revision: int
    tokenizer: str
    steps: list[LocalSelectionStep]


class LocalContextDelta(TypedDict):
    base_id: str
    target_id: str
    graph_revision: int
    stats: LocalSelectionStats
    order: list[str]
    added: list[LocalEvidenceBlock]


class LocalSourceUpdate(TypedDict):
    inserted: int
    replaced: int
    removed: int
    unchanged: int
    revision: int


class LocalTokenCacheStats(TypedDict):
    hits: int
    misses: int
    entries: int
    text_bytes: int


class LocalGraphStats(TypedDict):
    documents: int
    revision: int
    cache: LocalTokenCacheStats


class LocalViewSpec(TypedDict):
    """Host-owned exact source scope; definition and root access stay outside agent control."""

    id: str
    allowed_sources: list[str]
    writable_sources: NotRequired[list[str]]
    policy_revision: str


class LocalViewHandle(TypedDict):
    """Session-local routing identity, not a bearer credential or signed capability."""

    id: str
    generation: int


class LocalViewContext(TypedDict):
    id: str
    view: LocalViewHandle
    request: LocalContextRequest
    scope_id: str
    snapshot: LocalContextSnapshot


class LocalViewResult(TypedDict):
    context: LocalViewContext
    rendered: str


class LocalViewAssessment(TypedDict):
    context_id: str
    checked_graph_revision: int
    assessment: LocalAnswerAssessment
