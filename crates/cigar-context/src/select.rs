use crate::{
    Citation, ContextError, ContextGraph, ContextSnapshot, EdgeKind, EvidenceBlock,
    SelectionExplanation, SelectionSignal, SelectionStep, TokenCounter,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

#[path = "select_leads.rs"]
mod leads;

/// Source representation for optional query matches. Hard dependencies always use complete text.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExcerptMode {
    /// Include complete source documents.
    #[default]
    Full,
    /// Include matching line windows with neighboring lines and explicit source ranges.
    QueryWindows,
}

/// Independently versioned optional root-selection policy. Legacy remains the default.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionPolicy {
    /// Existing lexical/semantic/graph utility packing.
    #[default]
    Legacy,
    /// Supplied root order, skipping optional closures that do not fit. No lexical fallback.
    Ranked,
}

impl SelectionPolicy {
    pub(crate) fn is_legacy(&self) -> bool {
        *self == Self::Legacy
    }
}

/// Actual disposition of a known, authorized supplied root during ranked packing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RankedDisposition {
    /// This root added evidence at its supplied priority.
    Selected,
    /// Its evidence was already included through required/earlier hard closure.
    Covered,
    /// The full hard closure could not be obtained in this authorized view.
    MissingDependency,
    /// The full hard closure exceeded the configured candidate bound.
    CandidateLimit,
    /// The proposed rendering exceeded token or physical block allowance.
    Budget,
}

/// Authorized supplied root and its packing disposition; unknown/denied roots are suppressed.
#[derive(Clone, Serialize)]
pub struct RankedCandidateDisposition {
    /// Known authorized root ID supplied by the application.
    pub root_id: String,
    /// Actual packing decision; does not disclose missing dependency identities.
    pub disposition: RankedDisposition,
}

/// Separate ranked report preserving the legacy explanation schema.
#[derive(Clone, Serialize)]
pub struct RankedExplanation {
    /// Independently versioned report profile.
    pub schema: &'static str,
    /// Exact snapshot-bound existing selection explanation.
    pub selection: SelectionExplanation,
    /// Known authorized supplied roots in input order, bounded by request validation.
    pub candidates: Vec<RankedCandidateDisposition>,
}

impl std::fmt::Debug for RankedCandidateDisposition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RankedCandidateDisposition")
            .field("disposition", &self.disposition)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for RankedExplanation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RankedExplanation")
            .field("candidates", &self.candidates.len())
            .finish_non_exhaustive()
    }
}

/// Explicit model allocation for observational preflight; no provider request is made.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelBudget {
    /// Entire application-selected model allowance, including all declared reserves.
    pub model_allowance: usize,
    /// Separately reserved answer tokens; do not also include them in request reserve.
    #[serde(default)]
    pub answer_reserve: usize,
    /// Separately reserved tool tokens; do not also include them in request reserve.
    #[serde(default)]
    pub tool_reserve: usize,
}

/// Exact required-closure rendering within the current authorized view, without a ticket.
#[derive(Clone, Debug, Serialize)]
pub struct BudgetPreflight {
    /// Independently versioned observational report.
    pub schema: &'static str,
    /// Exact algorithm/vocabulary identity used for required rendered evidence.
    pub tokenizer: String,
    /// Entire model allowance supplied by the application.
    pub model_allowance: usize,
    /// Explicit answer reserve.
    pub answer_reserve: usize,
    /// Explicit tool reserve.
    pub tool_reserve: usize,
    /// Existing request reserve, for other framing/history/system overhead.
    pub other_reserve: usize,
    /// Effective evidence budget after both the request and model ceilings/reserves.
    pub evidence_allowance: usize,
    /// Exact token count of full required closure including rendered citation framing.
    pub required_closure_tokens: usize,
    /// Physical coalesced blocks in that required closure.
    pub required_closure_blocks: usize,
    /// Exact minimum context allowance for that closure and positive-budget engine contract.
    pub minimum_context_allowance: usize,
    /// Exact minimum model allowance including each explicitly declared reserve once.
    pub minimum_model_allowance: usize,
    /// Whether the required closure satisfies the configured physical block ceiling.
    pub block_limit_satisfied: bool,
    /// Whether token and block ceilings permit the required closure at this instant.
    pub required_fits: bool,
    /// Always false: preflight neither reserves nor checks ticket/retention admission capacity.
    pub admission_checked: bool,
}

/// A bounded query against one local graph. Authorization is supplied by the owning application.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContextRequest {
    /// Natural-language query or code identifiers.
    pub query: String,
    /// Maximum context-text tokens, before subtracting `reserve_tokens`.
    pub max_tokens: usize,
    /// Caller allowance for system prompt, history, output, and provider framing.
    pub reserve_tokens: usize,
    /// Exact IDs that must appear, with their complete hard closure.
    pub required: BTreeSet<String>,
    /// Authorized IDs for this call; `None` means all documents in this caller-owned local graph.
    pub allowed: Option<BTreeSet<String>>,
    /// Optional ranked IDs from an application-supplied semantic retriever. Every ID is still
    /// filtered by `allowed`. Rank, not an incompatible model similarity scale, supplies the gain.
    pub semantic_candidates: Vec<String>,
    /// Application policy revision; changing it invalidates delta reuse.
    pub policy_revision: String,
    /// Maximum candidate roots retained after lexical lookup and graph expansion.
    pub max_candidates: usize,
    /// Maximum physical evidence blocks in the output, including hard closure.
    pub max_blocks: usize,
    /// Maximum optional graph-expansion depth. Hard closure is never silently truncated.
    pub graph_depth: usize,
    /// Number of distinct source witnesses sought for each query term, between one and four.
    pub evidence_per_term: usize,
    /// Representation mode for optional roots.
    pub excerpt_mode: ExcerptMode,
}

impl Default for ContextRequest {
    fn default() -> Self {
        Self {
            query: String::new(),
            max_tokens: 4096,
            reserve_tokens: 0,
            required: BTreeSet::new(),
            allowed: None,
            semantic_candidates: Vec::new(),
            policy_revision: "local-owner.v1".to_owned(),
            max_candidates: 256,
            max_blocks: 16,
            graph_depth: 2,
            evidence_per_term: 1,
            excerpt_mode: ExcerptMode::Full,
        }
    }
}

/// Versioned selection envelope. The legacy public request retains every original field.
#[derive(Clone)]
pub struct ContextSelectionRequest {
    /// Unchanged legacy query and authority bounds.
    pub request: ContextRequest,
    /// Independently negotiated root ordering.
    pub selection_policy: SelectionPolicy,
}

impl From<ContextRequest> for ContextSelectionRequest {
    fn from(request: ContextRequest) -> Self {
        Self {
            request,
            selection_policy: SelectionPolicy::Legacy,
        }
    }
}

impl std::ops::Deref for ContextSelectionRequest {
    type Target = ContextRequest;
    fn deref(&self) -> &Self::Target {
        &self.request
    }
}

impl std::ops::DerefMut for ContextSelectionRequest {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.request
    }
}

impl Serialize for ContextSelectionRequest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.selection_policy.is_legacy() {
            return self.request.serialize(serializer);
        }
        let mut value = serde_json::to_value(&self.request).map_err(serde::ser::Error::custom)?;
        value
            .as_object_mut()
            .ok_or_else(|| serde::ser::Error::custom("request object required"))?
            .insert(
                "selection_policy".into(),
                serde_json::to_value(self.selection_policy).map_err(serde::ser::Error::custom)?,
            );
        value.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ContextSelectionRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueObject;
        impl<'de> serde::de::Visitor<'de> for UniqueObject {
            type Value = serde_json::Value;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("selection request object with unique fields")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                    if object.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate request field"));
                    }
                }
                Ok(serde_json::Value::Object(object))
            }
        }
        let mut value = deserializer.deserialize_map(UniqueObject)?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| serde::de::Error::custom("request object required"))?;
        let selection_policy = object
            .remove("selection_policy")
            .map(serde_json::from_value)
            .transpose()
            .map_err(serde::de::Error::custom)?
            .unwrap_or_default();
        let request = serde_json::from_value(value).map_err(serde::de::Error::custom)?;
        Ok(Self {
            request,
            selection_policy,
        })
    }
}

/// Content-free statistics. Coverage counts describe lexical query concepts, not answer quality.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionStats {
    /// Live documents at query time.
    pub documents: usize,
    /// Authorized documents matching at least one indexed term.
    pub lexical_matches: usize,
    /// Roots considered after bounded expansion.
    pub candidates: usize,
    /// Physical blocks in the result.
    pub selected_blocks: usize,
    /// Sources represented by selected blocks, including exact-text aliases.
    pub selected_sources: usize,
    /// Distinct non-stopword query terms.
    pub query_terms: usize,
    /// Query terms covered by at least one selected source's indexed text or locator.
    pub covered_terms: usize,
    /// Final exact rendered-text token count, including citations.
    pub rendered_tokens: usize,
    /// Available context-text budget after the caller reserve.
    pub available_tokens: usize,
    /// Optional roots refused because their hard closure was unavailable or unauthorized.
    pub unavailable_roots: usize,
    /// Optional roots refused because their hard closure exceeded the candidate bound.
    pub limit_rejected_roots: usize,
    /// Optional roots refused because their complete representation did not fit the budget.
    pub budget_rejected_roots: usize,
}

struct Root<'a> {
    id: &'a str,
    score: u64,
    depth: usize,
    semantic: bool,
    declarations: usize,
}

type PreparedRoot<'a> = (
    Root<'a>,
    BTreeSet<String>,
    Vec<EvidenceBlock>,
    usize,
    BTreeMap<String, BTreeSet<String>>,
);

#[derive(Default)]
struct Witnesses {
    sources: BTreeSet<String>,
    content: BTreeSet<String>,
    // An incidental text mention must not suppress a distinct matching source locator.
    source_match: bool,
}

// These limits belong to the host implementation, never to ContextRequest. Output and
// retained-ticket limits cannot bound preparation of overlapping dependency closures.
struct CompileBudget {
    work: usize,
    bytes: usize,
    exhausted: bool,
}

impl CompileBudget {
    fn new() -> Self {
        Self {
            work: 1_000_000,
            bytes: 64 * 1024 * 1024,
            exhausted: false,
        }
    }

    fn charge(&mut self, work: usize, bytes: usize) -> Result<(), ContextError> {
        match (self.work.checked_sub(work), self.bytes.checked_sub(bytes)) {
            (Some(work), Some(bytes)) if !self.exhausted => {
                self.work = work;
                self.bytes = bytes;
                Ok(())
            }
            _ => {
                self.exhausted = true;
                Err(ContextError::LimitExceeded)
            }
        }
    }

    fn count(
        &mut self,
        blocks: &[EvidenceBlock],
        tokenizer: &impl TokenCounter,
    ) -> Result<usize, ContextError> {
        // JSON strings can expand sixfold. Charge before render creates intermediate
        // strings, including every citation, even when identical text is coalesced.
        for block in blocks {
            self.charge(1, block.text.len().saturating_mul(6).saturating_add(128))?;
            for citation in &block.citations {
                self.charge(
                    1,
                    citation
                        .node_id
                        .len()
                        .saturating_add(citation.source.len())
                        .saturating_mul(6)
                        .saturating_add(128),
                )?;
            }
        }
        tokenizer.count(&crate::snapshot::render(blocks))
    }
}

impl ContextGraph {
    /// Count complete mandatory evidence without selecting optional roots or creating authority.
    /// This exact token minimum does not promise future ticket/retention admission capacity.
    pub fn preflight_budget(
        &self,
        request: &ContextSelectionRequest,
        budget: ModelBudget,
        tokenizer: &impl TokenCounter,
    ) -> Result<BudgetPreflight, ContextError> {
        const MAX_ALLOWANCE: usize = 16_777_216;
        if !(1..=MAX_ALLOWANCE).contains(&request.max_tokens)
            || !(1..=MAX_ALLOWANCE).contains(&budget.model_allowance)
            || request.reserve_tokens > MAX_ALLOWANCE
            || budget.answer_reserve > MAX_ALLOWANCE
            || budget.tool_reserve > MAX_ALLOWANCE
        {
            return Err(ContextError::InvalidInput);
        }
        // Validate the unchanged request vocabulary while allowing a report for insufficient
        // declared tokens. Token insufficiency is reported, never silently dropped evidence.
        let mut validated = request.request.clone();
        validated.max_tokens = MAX_ALLOWANCE;
        validated.reserve_tokens = 0;
        validate(&validated, tokenizer)?;
        let terms = query_terms(&request.query);
        if terms.len() > 64 {
            return Err(ContextError::LimitExceeded);
        }
        let mut selected = BTreeSet::new();
        let mut blocks = Vec::new();
        let mut work = CompileBudget::new();
        for id in &request.required {
            let closure = self.hard_closure(id, request, &mut work)?;
            if selected.union(&closure).count() > request.max_candidates {
                return Err(ContextError::LimitExceeded);
            }
            let additions = self.blocks_for(&closure, &selected, &terms, None, &mut work)?;
            append_coalesced(&mut blocks, additions, &mut work)?;
            selected.extend(closure);
        }
        let tokens = work.count(&blocks, tokenizer)?;
        let reserves = request.reserve_tokens + budget.answer_reserve + budget.tool_reserve;
        let allowance = request
            .max_tokens
            .saturating_sub(request.reserve_tokens)
            .min(budget.model_allowance.saturating_sub(reserves));
        let positive_tokens = tokens.max(1);
        let minimum_context = positive_tokens
            .checked_add(request.reserve_tokens)
            .ok_or(ContextError::LimitExceeded)?;
        let minimum_model = positive_tokens
            .checked_add(reserves)
            .ok_or(ContextError::LimitExceeded)?;
        let block_limit_satisfied = blocks.len() <= request.max_blocks;
        Ok(BudgetPreflight {
            schema: "cigar.budget-preflight.v1",
            tokenizer: tokenizer.identity().to_owned(),
            model_allowance: budget.model_allowance,
            answer_reserve: budget.answer_reserve,
            tool_reserve: budget.tool_reserve,
            other_reserve: request.reserve_tokens,
            evidence_allowance: allowance,
            required_closure_tokens: tokens,
            required_closure_blocks: blocks.len(),
            minimum_context_allowance: minimum_context,
            minimum_model_allowance: minimum_model,
            block_limit_satisfied,
            required_fits: allowance > 0 && tokens <= allowance && block_limit_satisfied,
            admission_checked: false,
        })
    }

    fn scored_roots<'a>(
        &'a self,
        request: &ContextRequest,
        terms: &BTreeSet<String>,
        total: usize,
    ) -> (BTreeMap<String, u64>, Vec<Root<'a>>, usize) {
        let allowed = |id: &str| request.allowed.as_ref().is_none_or(|ids| ids.contains(id));
        let work = terms
            .iter()
            .filter_map(|term| self.postings.get(term))
            .fold(0_usize, |count, posting| {
                count.saturating_add(posting.len())
            });
        let dense = self.slots.len() > 512 && work > self.slots.len() / 4;
        let authorization = (dense && request.allowed.is_some()).then(|| {
            let mut slots = vec![false; self.slots.len()];
            if let Some(ids) = &request.allowed {
                for node in ids.iter().filter_map(|id| self.documents.get(id)) {
                    if let Some(entry) = slots.get_mut(node.slot) {
                        *entry = true;
                    }
                }
            }
            slots
        });
        let slot_allowed = |slot: usize| {
            authorization
                .as_ref()
                .is_none_or(|slots| slots.get(slot).copied().unwrap_or(false))
        };
        let mut weights = BTreeMap::new();
        let mut sparse = HashMap::<&str, u64>::new();
        let mut scores = if dense {
            vec![0_u64; self.slots.len()]
        } else {
            Vec::new()
        };
        let mut touched = Vec::new();
        for term in terms {
            let Some(posting) = self.postings.get(term) else {
                continue;
            };
            let frequency = if request.allowed.is_none() {
                posting.len()
            } else if dense {
                posting
                    .values()
                    .filter(|entry| slot_allowed(entry.slot))
                    .count()
            } else {
                posting.keys().filter(|id| allowed(id)).count()
            };
            // Preserve the integer score and authorized corpus statistics exactly.
            let weight = 1000 + (1000 * total as u64 / (frequency as u64 + 1)).min(100_000);
            weights.insert(term.clone(), weight);
            if dense {
                for entry in posting.values().filter(|entry| slot_allowed(entry.slot)) {
                    if let Some(score) = scores.get_mut(entry.slot) {
                        if *score == 0 {
                            touched.push(entry.slot);
                        }
                        *score += weight * (3 + u64::from(entry.count));
                    }
                }
            } else {
                for (id, entry) in posting.iter().filter(|(id, _)| allowed(id)) {
                    *sparse.entry(id).or_default() += weight * (3 + u64::from(entry.count));
                }
            }
        }
        let lexical_matches = if dense { touched.len() } else { sparse.len() };
        for (rank, id) in request.semantic_candidates.iter().enumerate() {
            let Some(node) = self.documents.get(id) else {
                continue;
            };
            if dense {
                if slot_allowed(node.slot)
                    && let Some(score) = scores.get_mut(node.slot)
                {
                    if *score == 0 {
                        touched.push(node.slot);
                    }
                    *score += 600_000 / (60 + rank as u64);
                }
            } else if allowed(id) {
                *sparse.entry(id).or_default() += 600_000 / (60 + rank as u64);
            }
        }
        let semantic = request
            .semantic_candidates
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let root = |node: &'a crate::graph::IndexedDocument, score| Root {
            declarations: node.declarations.intersection(terms).count(),
            semantic: semantic.contains(node.document.id.as_str()),
            id: node.document.id.as_str(),
            score,
            depth: 0,
        };
        let roots = if dense {
            touched
                .into_iter()
                .filter_map(|slot| {
                    self.slots
                        .get(slot)
                        .and_then(Option::as_deref)
                        .zip(scores.get(slot))
                        .map(|(node, score)| root(node, *score))
                })
                .collect()
        } else {
            sparse
                .into_iter()
                .filter_map(|(id, score)| self.documents.get(id).map(|node| root(node, score)))
                .collect()
        };
        (weights, roots, lexical_matches)
    }

    /// Retrieves, expands, selects, cites, and seals a context snapshot using exact final counts.
    /// Every selected hard dependency and counterclaim must be authorized and fit in full.
    pub fn compile(
        &self,
        request: &ContextRequest,
        tokenizer: &impl TokenCounter,
    ) -> Result<ContextSnapshot, ContextError> {
        self.compile_selection(&request.clone().into(), tokenizer)
    }

    /// Compile an explicitly versioned selection policy without changing legacy request types.
    pub fn compile_selection(
        &self,
        request: &ContextSelectionRequest,
        tokenizer: &impl TokenCounter,
    ) -> Result<ContextSnapshot, ContextError> {
        self.compile_traced(request, tokenizer, None)
    }

    /// Reconstruct the selector's successful steps for an exact current snapshot/request.
    /// Stale, substituted or differently scoped snapshots fail before a trace is returned.
    /// This opt-in operation recompiles; ordinary compilation allocates no selection trace.
    pub fn explain(
        &self,
        request: &ContextRequest,
        snapshot: &ContextSnapshot,
        tokenizer: &impl TokenCounter,
    ) -> Result<SelectionExplanation, ContextError> {
        self.explain_selection(&request.clone().into(), snapshot, tokenizer)
    }

    /// Explain an exact snapshot under its explicitly chosen selection policy.
    pub fn explain_selection(
        &self,
        request: &ContextSelectionRequest,
        snapshot: &ContextSnapshot,
        tokenizer: &impl TokenCounter,
    ) -> Result<SelectionExplanation, ContextError> {
        let mut steps = Vec::new();
        let current = self.compile_traced(request, tokenizer, Some(&mut steps))?;
        if snapshot != &current {
            return Err(ContextError::BaseMismatch);
        }
        SelectionExplanation::new(snapshot, request, self.revision(), tokenizer, steps)
    }

    pub(crate) fn compile_traced(
        &self,
        request: &ContextSelectionRequest,
        tokenizer: &impl TokenCounter,
        trace: Option<&mut Vec<SelectionStep>>,
    ) -> Result<ContextSnapshot, ContextError> {
        self.compile_observed(request, tokenizer, trace, None)
    }

    /// Explain ranked packing only after verifying the exact current snapshot.
    /// Unknown and denied supplied IDs are both omitted from this report.
    pub fn explain_ranked(
        &self,
        request: &ContextSelectionRequest,
        snapshot: &ContextSnapshot,
        tokenizer: &impl TokenCounter,
    ) -> Result<RankedExplanation, ContextError> {
        if request.selection_policy != SelectionPolicy::Ranked {
            return Err(ContextError::InvalidInput);
        }
        let mut steps = Vec::new();
        let mut decisions = BTreeMap::new();
        let current =
            self.compile_observed(request, tokenizer, Some(&mut steps), Some(&mut decisions))?;
        if snapshot != &current {
            return Err(ContextError::BaseMismatch);
        }
        Ok(RankedExplanation {
            schema: "cigar.ranked-explanation.v1",
            selection: SelectionExplanation::new(
                snapshot,
                request,
                self.revision(),
                tokenizer,
                steps,
            )?,
            candidates: request
                .semantic_candidates
                .iter()
                .filter_map(|id| {
                    decisions
                        .get(id)
                        .map(|disposition| RankedCandidateDisposition {
                            root_id: id.clone(),
                            disposition: *disposition,
                        })
                })
                .collect(),
        })
    }

    fn compile_observed(
        &self,
        request: &ContextSelectionRequest,
        tokenizer: &impl TokenCounter,
        mut trace: Option<&mut Vec<SelectionStep>>,
        mut decisions: Option<&mut BTreeMap<String, RankedDisposition>>,
    ) -> Result<ContextSnapshot, ContextError> {
        validate(request, tokenizer)?;
        let mut budget = CompileBudget::new();
        let available = request.max_tokens - request.reserve_tokens;
        let terms = query_terms(&request.query);
        if terms.len() > 64 {
            return Err(ContextError::LimitExceeded);
        }
        // A compound record name is not a request for each component record. Seek extra
        // locator witnesses only for explicitly listed or conjoined query subjects.
        let multiple_records = request.query.contains(',')
            || request.query.contains(';')
            || request
                .query
                .split_whitespace()
                .any(|word| word.eq_ignore_ascii_case("and"));
        let allowed = |id: &str| request.allowed.as_ref().is_none_or(|ids| ids.contains(id));
        let total = request
            .allowed
            .as_ref()
            .map_or(self.len(), |ids| self.authorized_documents(ids).count());
        let (weights, mut roots, lexical_matches) = self.scored_roots(request, &terms, total);
        let ranked = request.selection_policy == SelectionPolicy::Ranked;
        if ranked {
            roots = request
                .semantic_candidates
                .iter()
                .filter(|id| allowed(id))
                .filter_map(|id| {
                    self.documents.get(id).map(|node| Root {
                        id: node.document.id.as_str(),
                        score: 0,
                        depth: 0,
                        semantic: true,
                        declarations: node.declarations.intersection(&terms).count(),
                    })
                })
                .collect();
        }
        let rank = |a: &Root<'_>, b: &Root<'_>| {
            b.declarations
                .cmp(&a.declarations)
                .then_with(|| b.score.cmp(&a.score))
                .then_with(|| a.id.cmp(b.id))
        };
        let seed_limit = if request.graph_depth == 0 {
            request.max_candidates
        } else {
            request.max_candidates.div_ceil(2)
        };
        // Select exactly the same total-order prefix without sorting every matching document.
        // Hash iteration order cannot affect the result: document IDs break every score tie.
        if !ranked && roots.len() > seed_limit {
            roots.select_nth_unstable_by(seed_limit, rank);
            roots.truncate(seed_limit);
        }
        if !ranked {
            roots.sort_by(rank);
        }
        let mut seen = roots.iter().map(|r| r.id).collect::<BTreeSet<_>>();
        let mut queue = roots
            .iter()
            .filter(|_| !ranked)
            .map(|r| (r.id, r.score, 0))
            .collect::<VecDeque<_>>();
        // Reserve space for graph leads without evicting stronger lexical matches. The queue
        // has a fixed bound even for cyclic, dense, or adversarial graphs.
        while let Some((id, score, depth)) = queue.pop_front() {
            if depth >= request.graph_depth || roots.len() >= request.max_candidates {
                continue;
            }
            if let Some(edges) = self.edges.get(id) {
                for (kind, target) in edges {
                    if roots.len() >= request.max_candidates {
                        break;
                    }
                    if !allowed(target)
                        || !self.documents.contains_key(target)
                        || !seen.insert(target.as_str())
                    {
                        continue;
                    }
                    let divisor = if *kind == EdgeKind::Related { 4 } else { 2 };
                    let next = score / divisor;
                    roots.push(Root {
                        declarations: self
                            .documents
                            .get(target)
                            .map_or(0, |node| node.declarations.intersection(&terms).count()),
                        id: target,
                        score: next,
                        depth: depth + 1,
                        semantic: false,
                    });
                    queue.push_back((target, next, depth + 1));
                }
            }
        }
        if request.graph_depth > 0 && roots.len() < request.max_candidates {
            let room = request.max_candidates - roots.len();
            let leads =
                self.declared_leads(&roots, &terms, allowed, room, &mut seen, &mut budget)?;
            roots.extend(leads);
        }
        let mut selected = BTreeSet::new();
        let mut blocks = Vec::new();
        let mut coverage = BTreeMap::<String, Witnesses>::new();
        for id in &request.required {
            let closure = self.hard_closure(id, request, &mut budget)?;
            if selected.union(&closure).count() > request.max_candidates {
                return Err(ContextError::LimitExceeded);
            }
            let additions = self.blocks_for(&closure, &selected, &terms, None, &mut budget)?;
            append_coalesced(&mut blocks, additions, &mut budget)?;
            if let Some(steps) = trace.as_deref_mut()
                && !closure.is_subset(&selected)
            {
                steps.push(SelectionStep {
                    root_id: id.clone(),
                    added_ids: closure.difference(&selected).cloned().collect(),
                    signals: vec![SelectionSignal::Required],
                });
            }
            selected.extend(closure);
            if blocks.len() > request.max_blocks {
                return Err(ContextError::BudgetUnsatisfiable);
            }
        }
        if blocks.len() > request.max_blocks || budget.count(&blocks, tokenizer)? > available {
            return Err(ContextError::BudgetUnsatisfiable);
        }
        self.add_coverage(&blocks, &terms, &mut coverage, multiple_records);
        let mut unavailable = 0;
        let mut limit_rejected = 0;
        let mut budget_rejected = 0;
        let mut hard_nodes = request
            .required
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        if request.excerpt_mode == ExcerptMode::QueryWindows {
            for (from, edges) in self.edges.iter().filter(|(id, _)| allowed(id)) {
                for (kind, to) in edges {
                    budget.charge(1, 0)?;
                    if matches!(kind, EdgeKind::Requires | EdgeKind::Contradicts) {
                        hard_nodes.insert(from.as_str());
                        hard_nodes.insert(to.as_str());
                    }
                }
            }
        }
        // Build and tokenize root closures once. Coverage changes only utility, not source bytes.
        let mut prepared = Vec::new();
        let mut pending_roots = VecDeque::new();
        for root in roots {
            if selected.contains(root.id) {
                if let Some(values) = decisions.as_deref_mut() {
                    values.insert(root.id.to_owned(), RankedDisposition::Covered);
                }
                continue;
            }
            if ranked {
                pending_roots.push_back(root);
                continue;
            }
            match self.prepare_root(root, request, &terms, &hard_nodes, tokenizer, &mut budget) {
                Ok(value) => prepared.push(value),
                Err(ContextError::RequiredUnavailable) => unavailable += 1,
                Err(ContextError::LimitExceeded) if !budget.exhausted => limit_rejected += 1,
                Err(error) => return Err(error),
            }
        }
        let candidate_count = prepared.len() + pending_roots.len() + unavailable + limit_rejected;
        while (!prepared.is_empty() || !pending_roots.is_empty())
            && (ranked || blocks.len() < request.max_blocks)
        {
            // Ranked decisions need only the next root's closure. Retain at most
            // one prepared closure rather than every supplied root's copied evidence.
            if ranked {
                let Some(root) = pending_roots.pop_front() else {
                    break;
                };
                if selected.contains(root.id) {
                    if let Some(values) = decisions.as_deref_mut() {
                        values.insert(root.id.to_owned(), RankedDisposition::Covered);
                    }
                    continue;
                }
                let root_id = root.id;
                match self.prepare_root(root, request, &terms, &hard_nodes, tokenizer, &mut budget)
                {
                    Ok(value) => prepared.push(value),
                    Err(ContextError::RequiredUnavailable) => {
                        unavailable += 1;
                        if let Some(values) = decisions.as_deref_mut() {
                            values.insert(root_id.to_owned(), RankedDisposition::MissingDependency);
                        }
                        continue;
                    }
                    Err(ContextError::LimitExceeded) if !budget.exhausted => {
                        limit_rejected += 1;
                        if let Some(values) = decisions.as_deref_mut() {
                            values.insert(root_id.to_owned(), RankedDisposition::CandidateLimit);
                        }
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            let retained_selected = self.retained_terms(&blocks, &terms);
            let covered_declarations = selected
                .iter()
                .filter_map(|id| self.documents.get(id).map(|node| (id, node)))
                .flat_map(|(id, node)| {
                    node.declarations
                        .intersection(&terms)
                        .filter(|term| {
                            retained_selected
                                .get(id)
                                .is_some_and(|words| words.contains(*term))
                        })
                        .cloned()
                })
                .collect::<BTreeSet<_>>();
            let mut best = None;
            for (index, (root, closure, _, cost, retained)) in prepared.iter().enumerate() {
                budget.charge(
                    closure
                        .len()
                        .saturating_mul(terms.len().saturating_mul(2).saturating_add(1)),
                    0,
                )?;
                if closure.is_subset(&selected) {
                    continue;
                }
                if ranked {
                    best = Some((index, 0, *cost, false));
                    break;
                }
                let mut gain = 0_u64;
                let mut new_declaration = false;
                for id in closure {
                    if let Some(node) = self.documents.get(id) {
                        for term in node.declarations.intersection(&terms) {
                            if !covered_declarations.contains(term)
                                && retained.get(id).is_some_and(|words| words.contains(term))
                            {
                                new_declaration = true;
                                gain += weights.get(term).copied().unwrap_or(1000) * 20;
                            }
                        }
                    }
                }
                for (term, weight) in &weights {
                    let witnesses = coverage.get(term);
                    let witnessed = witnesses.map_or(0, |v| v.sources.len());
                    let enough_witnesses = witnessed >= request.evidence_per_term;
                    if enough_witnesses
                        && (!multiple_records || witnesses.is_some_and(|v| v.source_match))
                    {
                        continue;
                    }
                    if closure.iter().any(|id| {
                        self.documents.get(id).is_some_and(|node| {
                            retained.get(id).is_some_and(|terms| terms.contains(term))
                                && (!enough_witnesses
                                    || node.terms.get(term).is_some_and(|value| value.in_source))
                                && !witnesses.is_some_and(|v| {
                                    v.sources.contains(&node.document.source)
                                        || v.content.contains(&node.text_digest)
                                })
                        })
                    }) {
                        gain += weight * 10 / (witnessed as u64 + 1);
                    }
                }
                // Explicit supporting leads can add evidence without repeating the query words.
                if root.depth > 0 || root.semantic {
                    gain += root.score / 2;
                }
                if gain == 0 {
                    continue;
                }
                let value = gain + root.score / 16;
                if best.is_none_or(
                    |(_, best_value, best_cost, best_declaration): (usize, u64, usize, bool)| {
                        (new_declaration && !best_declaration)
                            || (new_declaration == best_declaration
                                && u128::from(value) * best_cost as u128
                                    > u128::from(best_value) * *cost as u128)
                    },
                ) {
                    best = Some((index, value, *cost, new_declaration));
                }
            }
            let Some((index, _, _, _)) = best else {
                break;
            };
            let (root, closure, additions, _, _) = prepared.remove(index);
            // Charge the selected-block copy before cloning it for this proposal.
            for block in &blocks {
                budget.charge(
                    1,
                    block
                        .text
                        .len()
                        .saturating_add(block.citations.len().saturating_mul(2304)),
                )?;
            }
            let mut proposed = blocks.clone();
            append_coalesced(
                &mut proposed,
                additions
                    .into_iter()
                    .filter(|block| {
                        !block
                            .citations
                            .iter()
                            .all(|citation| selected.contains(&citation.node_id))
                    })
                    .collect(),
                &mut budget,
            )?;
            if proposed.len() > request.max_blocks
                || budget.count(&proposed, tokenizer)? > available
            {
                budget_rejected += 1;
                if let Some(values) = decisions.as_deref_mut() {
                    values.insert(root.id.to_owned(), RankedDisposition::Budget);
                }
                continue;
            }
            if let Some(steps) = trace.as_deref_mut() {
                let mut signals = Vec::new();
                if self
                    .documents
                    .get(root.id)
                    .is_some_and(|node| terms.iter().any(|term| node.terms.contains_key(term)))
                {
                    signals.push(SelectionSignal::LexicalMatch);
                }
                if root.declarations > 0 {
                    signals.push(SelectionSignal::DeclarationMatch);
                }
                if root.semantic {
                    signals.push(SelectionSignal::SemanticCandidate);
                }
                if root.depth > 0 {
                    signals.push(SelectionSignal::GraphExpansion);
                }
                steps.push(SelectionStep {
                    root_id: root.id.to_owned(),
                    added_ids: closure.difference(&selected).cloned().collect(),
                    signals,
                });
            }
            blocks = proposed;
            if let Some(values) = decisions.as_deref_mut() {
                values.insert(root.id.to_owned(), RankedDisposition::Selected);
            }
            selected.extend(closure);
            self.add_coverage(&blocks, &terms, &mut coverage, multiple_records);
        }
        if let Some(values) = decisions {
            for (root, closure, _, _, _) in &prepared {
                if closure.is_subset(&selected) {
                    values.insert(root.id.to_owned(), RankedDisposition::Covered);
                }
            }
        }
        let tokens = budget.count(&blocks, tokenizer)?;
        let stats = SelectionStats {
            documents: total,
            lexical_matches,
            candidates: candidate_count,
            selected_blocks: blocks.len(),
            selected_sources: selected.len(),
            query_terms: terms.len(),
            covered_terms: coverage.len(),
            rendered_tokens: tokens,
            available_tokens: available,
            unavailable_roots: unavailable,
            limit_rejected_roots: limit_rejected,
            budget_rejected_roots: budget_rejected,
        };
        let ranked_identity;
        let policy_identity = if ranked {
            ranked_identity = format!(
                "ranked.v1:{}",
                crate::digest("cigar.selection-policy.ranked.v1", &request.policy_revision)?
            );
            ranked_identity.as_str()
        } else {
            request.policy_revision.as_str()
        };
        let snapshot = ContextSnapshot::seal(
            &self.domain,
            policy_identity,
            tokenizer.identity(),
            self.revision,
            blocks,
            stats,
        )?;
        snapshot.verify(tokenizer)?;
        Ok(snapshot)
    }

    fn prepare_root<'a>(
        &'a self,
        root: Root<'a>,
        request: &ContextRequest,
        terms: &BTreeSet<String>,
        hard_nodes: &BTreeSet<&str>,
        tokenizer: &impl TokenCounter,
        budget: &mut CompileBudget,
    ) -> Result<PreparedRoot<'a>, ContextError> {
        let closure = self.hard_closure(root.id, request, budget)?;
        let excerpt_root = (request.excerpt_mode == ExcerptMode::QueryWindows
            && closure.len() == 1
            && !hard_nodes.contains(root.id))
        .then_some(root.id);
        let values = self.blocks_for(&closure, &BTreeSet::new(), terms, excerpt_root, budget)?;
        let cost = budget.count(&values, tokenizer)?.max(1);
        budget.charge(closure.len().saturating_mul(terms.len().max(1)), 0)?;
        let retained = if excerpt_root.is_none() {
            closure
                .iter()
                .filter_map(|id| {
                    self.documents.get(id).map(|node| {
                        (
                            id.clone(),
                            terms
                                .iter()
                                .filter(|term| node.terms.contains_key(*term))
                                .cloned()
                                .collect::<BTreeSet<_>>(),
                        )
                    })
                })
                .collect()
        } else {
            self.retained_terms(&values, terms)
        };
        Ok((root, closure, values, cost, retained))
    }

    fn hard_closure(
        &self,
        root: &str,
        request: &ContextRequest,
        budget: &mut CompileBudget,
    ) -> Result<BTreeSet<String>, ContextError> {
        let mut seen = BTreeSet::new();
        let mut pending = vec![root.to_owned()];
        while let Some(id) = pending.pop() {
            budget.charge(1, id.len())?;
            if !seen.insert(id.clone()) {
                continue;
            }
            if seen.len() > request.max_candidates {
                return Err(ContextError::LimitExceeded);
            }
            if !self.documents.contains_key(&id)
                || request
                    .allowed
                    .as_ref()
                    .is_some_and(|ids| !ids.contains(&id))
            {
                return Err(ContextError::RequiredUnavailable);
            }
            if let Some(edges) = self.edges.get(&id) {
                for (kind, target) in edges {
                    budget.charge(1, target.len())?;
                    if matches!(kind, EdgeKind::Requires | EdgeKind::Contradicts) {
                        pending.push(target.clone());
                    }
                }
            }
        }
        Ok(seen)
    }

    fn add_coverage(
        &self,
        blocks: &[EvidenceBlock],
        terms: &BTreeSet<String>,
        coverage: &mut BTreeMap<String, Witnesses>,
        source_witnesses: bool,
    ) {
        for (id, retained) in self.retained_terms(blocks, terms) {
            if let Some(node) = self.documents.get(&id) {
                for term in terms {
                    if retained.contains(term) {
                        let witnesses = coverage.entry(term.clone()).or_default();
                        if source_witnesses {
                            witnesses.source_match |=
                                node.terms.get(term).is_some_and(|value| value.in_source);
                        }
                        if !witnesses.sources.contains(&node.document.source)
                            && !witnesses.content.contains(&node.text_digest)
                        {
                            witnesses.sources.insert(node.document.source.clone());
                            witnesses.content.insert(node.text_digest.clone());
                        }
                    }
                }
            }
        }
    }

    fn blocks_for(
        &self,
        ids: &BTreeSet<String>,
        selected: &BTreeSet<String>,
        terms: &BTreeSet<String>,
        excerpt_root: Option<&str>,
        budget: &mut CompileBudget,
    ) -> Result<Vec<EvidenceBlock>, ContextError> {
        let mut blocks = Vec::new();
        for id in ids.difference(selected) {
            let node = self
                .documents
                .get(id)
                .ok_or(ContextError::RequiredUnavailable)?;
            let text = &node.document.text;
            // Account for copied text, citation metadata, and excerpt line/index
            // work before allocating any representation of this document.
            budget.charge(
                terms.len().saturating_add(1),
                text.len()
                    .saturating_add(node.document.source.len())
                    .saturating_add(id.len())
                    .saturating_add(256),
            )?;
            if excerpt_root != Some(id.as_str()) {
                blocks.push(EvidenceBlock::new(
                    text.clone(),
                    vec![Citation {
                        node_id: id.clone(),
                        source: node.document.source.clone(),
                        document_digest: node.digest.clone(),
                        start_line: node.document.start_line,
                        end_line: node.document.start_line + text.lines().count() - 1,
                    }],
                )?);
                continue;
            }
            let line_count = text.lines().count();
            budget.charge(
                line_count,
                line_count.saturating_mul(std::mem::size_of::<&str>()),
            )?;
            let lines = text.lines().collect::<Vec<_>>();
            let mut matching_lines = BTreeSet::new();
            for line in terms
                .iter()
                .filter_map(|term| node.terms.get(term))
                .flat_map(|value| value.lines())
            {
                budget.charge(1, 64)?;
                matching_lines.insert(line);
            }
            budget.charge(
                matching_lines.len(),
                matching_lines
                    .len()
                    .saturating_mul(2 * std::mem::size_of::<usize>()),
            )?;
            let ranges = windows(lines.len(), matching_lines);
            // A single document can produce many disjoint excerpts. Every window
            // owns its own citation; charge all metadata before any of those copies.
            let citation_bytes = id
                .len()
                .saturating_add(node.document.source.len())
                .saturating_add(node.digest.len())
                .saturating_add(128);
            budget.charge(
                ranges.len(),
                ranges
                    .len()
                    .saturating_mul(citation_bytes)
                    .saturating_add(text.len().saturating_mul(2)),
            )?;
            let mut excerpts = Vec::new();
            let mut citations = Vec::new();
            for (start, end) in ranges {
                let content = lines
                    .get(start..end)
                    .ok_or(ContextError::Integrity)?
                    .join("\n");
                excerpts.push(content);
                citations.push(Citation {
                    node_id: id.clone(),
                    source: node.document.source.clone(),
                    document_digest: node.digest.clone(),
                    start_line: node.document.start_line + start,
                    end_line: node.document.start_line + (end - 1),
                });
            }
            let body = excerpts.join("\n[… omitted …]\n");
            blocks.push(EvidenceBlock::new(body, citations)?);
        }
        Ok(blocks)
    }

    // All blocks here were constructed from this graph. Query-term line postings let us compute
    // precisely the old retained-text coverage without repeatedly analyzing each candidate body.
    fn retained_terms(
        &self,
        blocks: &[EvidenceBlock],
        terms: &BTreeSet<String>,
    ) -> BTreeMap<String, BTreeSet<String>> {
        let mut retained = BTreeMap::new();
        for block in blocks {
            for citation in &block.citations {
                let Some(node) = self.documents.get(&citation.node_id) else {
                    continue;
                };
                let words = retained
                    .entry(citation.node_id.clone())
                    .or_insert_with(BTreeSet::new);
                for term in terms {
                    if node.terms.get(term).is_some_and(|value| {
                        value.in_source || {
                            let start = citation.start_line - node.document.start_line;
                            let end = citation.end_line - node.document.start_line;
                            value.intersects(start, end)
                        }
                    }) || (term == "omitted" && block.text.contains("\n[… omitted …]\n"))
                    {
                        words.insert(term.clone());
                    }
                }
            }
        }
        retained
    }
}

fn append_coalesced(
    blocks: &mut Vec<EvidenceBlock>,
    additions: Vec<EvidenceBlock>,
    budget: &mut CompileBudget,
) -> Result<(), ContextError> {
    for block in additions {
        let mut duplicate = None;
        for (index, existing) in blocks.iter().enumerate() {
            // Equal-length bodies can share an arbitrarily long prefix. Bound
            // repeated comparisons as well as allocations before max_blocks is checked.
            budget.charge(
                1,
                if existing.text.len() == block.text.len() {
                    block.text.len()
                } else {
                    0
                },
            )?;
            if existing.text == block.text {
                duplicate = Some(index);
                break;
            }
        }
        if let Some(index) = duplicate {
            let existing = blocks.get_mut(index).ok_or(ContextError::Integrity)?;
            let citations = existing
                .citations
                .len()
                .saturating_add(block.citations.len());
            budget.charge(
                citations.saturating_mul((usize::BITS - citations.leading_zeros()) as usize),
                0,
            )?;
            existing.citations.extend(block.citations);
            existing.citations.sort();
            existing.citations.dedup();
        } else {
            blocks.push(block);
        }
    }
    Ok(())
}

fn windows(line_count: usize, matching_lines: BTreeSet<usize>) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for index in matching_lines {
        let start = index.saturating_sub(1);
        let end = index.saturating_add(2).min(line_count);
        if let Some(last) = ranges.last_mut()
            && start <= last.1
        {
            last.1 = end;
            continue;
        }
        ranges.push((start, end));
    }
    if ranges.is_empty() {
        ranges.push((0, line_count));
    }
    ranges
}

fn query_terms(text: &str) -> BTreeSet<String> {
    const STOP: &[&str] = &[
        "the", "and", "for", "with", "from", "that", "this", "what", "which", "how", "does", "are",
        "was", "were", "into", "can", "should", "please", "about", "then", "than",
    ];
    let terms = |stems| {
        crate::terms::counts(text, stems)
            .into_keys()
            .filter(|term| !STOP.contains(&term.as_str()))
            .collect::<BTreeSet<_>>()
    };
    // Stems only widen recall; a prompt they would push past the term limit goes without.
    let stemmed = terms(true);
    if stemmed.len() > 64 {
        terms(false)
    } else {
        stemmed
    }
}

fn validate(request: &ContextRequest, tokenizer: &impl TokenCounter) -> Result<(), ContextError> {
    if request.query.trim().is_empty() && request.required.is_empty()
        || request.query.len() > 8192
        || request.max_tokens <= request.reserve_tokens
        || request.max_tokens > 16_777_216
        || !(1..=4096).contains(&request.max_candidates)
        || request.max_blocks == 0
        || request.max_blocks > request.max_candidates
        || request.required.len() > request.max_candidates
        || request.semantic_candidates.len() > request.max_candidates
        || request
            .semantic_candidates
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != request.semantic_candidates.len()
        || request.graph_depth > 8
        || !(1..=4).contains(&request.evidence_per_term)
        || request.policy_revision.is_empty()
        || request.policy_revision.len() > 256
        || tokenizer.identity().is_empty()
        || tokenizer.identity().len() > 256
    {
        return Err(ContextError::InvalidInput);
    }
    Ok(())
}
