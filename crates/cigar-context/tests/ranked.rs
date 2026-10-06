//! Synthetic policy contract cases, not independently held-out retrieval evidence.
use cigar_context::{
    ContextError, ContextGraph, ContextRequest, ContextSelectionRequest, Document, EdgeKind,
    GraphLimits, SelectionPolicy, Utf8ByteCounter,
};
use std::collections::BTreeSet;

fn request(ids: &[&str]) -> ContextSelectionRequest {
    ContextSelectionRequest {
        request: ContextRequest {
            query: "query".into(),
            max_tokens: 4096,
            semantic_candidates: ids.iter().map(|id| (*id).into()).collect(),
            ..ContextRequest::default()
        },
        selection_policy: SelectionPolicy::Ranked,
    }
}

#[test]
fn rank_preserves_priority_over_query_coverage_and_cost() -> Result<(), ContextError> {
    let mut graph = ContextGraph::new("rank", GraphLimits::default())?;
    graph.upsert(Document::new(
        "first",
        "a",
        "unmatched evidence with greater cost",
    ))?;
    graph.upsert(Document::new("second", "b", "query"))?;
    let req = request(&["first", "second"]);
    let snapshot = graph.compile_selection(&req, &Utf8ByteCounter)?;
    let explanation = graph.explain_selection(&req, &snapshot, &Utf8ByteCounter)?;
    assert_eq!(
        explanation
            .steps
            .iter()
            .map(|step| step.root_id.as_str())
            .collect::<Vec<_>>(),
        vec!["first", "second"]
    );
    Ok(())
}

#[test]
fn ranked_skips_optional_oversize_and_retains_dependency_counterevidence()
-> Result<(), ContextError> {
    let mut graph = ContextGraph::new("rank", GraphLimits::default())?;
    graph.upsert(Document::new("large", "a", "x".repeat(5000)))?;
    for id in ["root", "dependency", "counter"] {
        graph.upsert(Document::new(id, id, "query"))?;
    }
    graph.link("root", "dependency", EdgeKind::Requires)?;
    graph.link("root", "counter", EdgeKind::Contradicts)?;
    let mut req = request(&["large", "root"]);
    req.max_tokens = 1000;
    let snapshot = graph.compile_selection(&req, &Utf8ByteCounter)?;
    assert_eq!(
        snapshot
            .blocks()
            .iter()
            .flat_map(|block| block.citations.iter().map(|cite| cite.node_id.as_str()))
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["root", "dependency", "counter"])
    );
    assert_eq!(snapshot.stats().budget_rejected_roots, 1);
    req.required.insert("large".into());
    assert_eq!(
        graph.compile_selection(&req, &Utf8ByteCounter).err(),
        Some(ContextError::BudgetUnsatisfiable)
    );
    Ok(())
}

#[test]
fn denied_and_unknown_candidates_cannot_disclose_or_add_evidence() -> Result<(), ContextError> {
    let mut graph = ContextGraph::new("rank", GraphLimits::default())?;
    graph.upsert(Document::new("private", "sealed", "PRIVATE_CANARY"))?;
    graph.upsert(Document::new("public", "a", "query"))?;
    let mut req = request(&["private", "missing", "public"]);
    req.allowed = Some(BTreeSet::from(["public".into()]));
    let snapshot = graph.compile_selection(&req, &Utf8ByteCounter)?;
    assert!(!snapshot.render().contains("PRIVATE_CANARY"));
    assert_eq!(snapshot.blocks().len(), 1);
    graph.link("public", "private", EdgeKind::Requires)?;
    assert!(
        graph
            .compile_selection(&req, &Utf8ByteCounter)?
            .blocks()
            .is_empty()
    );
    req.required.insert("public".into());
    assert_eq!(
        graph.compile_selection(&req, &Utf8ByteCounter).err(),
        Some(ContextError::RequiredUnavailable)
    );
    Ok(())
}

#[test]
fn legacy_identity_and_duplicate_validation_stay_explicit() -> Result<(), ContextError> {
    let legacy = ContextRequest::default();
    let encoded = serde_json::to_value(&legacy).map_err(|_| ContextError::Integrity)?;
    assert!(encoded.get("selection_policy").is_none());
    let mut graph = ContextGraph::new("rank", GraphLimits::default())?;
    graph.upsert(Document::new("a", "a", "query"))?;
    let duplicate = request(&["a", "a"]);
    assert_eq!(
        graph.compile_selection(&duplicate, &Utf8ByteCounter).err(),
        Some(ContextError::InvalidInput)
    );
    let mut default = request(&["a"]);
    default.selection_policy = SelectionPolicy::Legacy;
    let old = graph.compile_selection(&default, &Utf8ByteCounter)?;
    default.selection_policy = SelectionPolicy::Ranked;
    let new = graph.compile_selection(&default, &Utf8ByteCounter)?;
    assert_ne!(old.id(), new.id());
    Ok(())
}

#[test]
fn unchanged_legacy_struct_literal_and_wire_envelope() -> Result<(), serde_json::Error> {
    // Deliberately list every original field: adding one to ContextRequest breaks this consumer.
    let legacy = ContextRequest {
        query: String::new(),
        max_tokens: 4096,
        reserve_tokens: 0,
        required: BTreeSet::new(),
        allowed: None,
        semantic_candidates: Vec::new(),
        policy_revision: "local-owner.v1".into(),
        max_candidates: 256,
        max_blocks: 16,
        graph_depth: 2,
        evidence_per_term: 1,
        excerpt_mode: cigar_context::ExcerptMode::Full,
    };
    let old = serde_json::to_vec(&legacy)?;
    let envelope = ContextSelectionRequest::from(legacy);
    assert_eq!(old, serde_json::to_vec(&envelope)?);
    assert!(
        serde_json::from_str::<ContextSelectionRequest>(r#"{"query":"a","query":"b"}"#).is_err()
    );
    assert!(
        serde_json::from_str::<ContextSelectionRequest>(r#"{"selection_policy":"unknown"}"#)
            .is_err()
    );
    assert!(serde_json::from_str::<ContextSelectionRequest>(r#"{"unexpected":true}"#).is_err());
    Ok(())
}
