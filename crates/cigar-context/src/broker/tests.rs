#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::{
    AnswerClaim, AnswerDecision, ClaimIssue, ClaimVerdict, ContextError, ContextViewSpec,
    Utf8ByteCounter,
};

pub(super) fn broker() -> ContextBroker {
    ContextBroker::new(
        "test-private-domain",
        GraphLimits::default(),
        BrokerLimits::default(),
    )
    .unwrap()
}

pub(super) fn spec(agent: &str, sources: &[&str], writable: &[&str]) -> AgentGrantSpec {
    AgentGrantSpec {
        view: ContextViewSpec {
            id: agent.into(),
            allowed_sources: sources.iter().map(|s| (*s).into()).collect(),
            writable_sources: writable.iter().map(|s| (*s).into()).collect(),
            policy_revision: "policy-1".into(),
        },
        limits: AgentLimits::default(),
        lease_ms: 60_000,
    }
}

pub(super) fn provenance(version: &str) -> SourceProvenance {
    SourceProvenance {
        authority: "trusted-fixture-host".into(),
        upstream_revision: version.into(),
        observed_at_ms: 1,
        valid_until_ms: None,
        origin: SourceOrigin::Host,
        derived_from: Vec::new(),
    }
}

pub(super) fn ingest(
    broker: &mut ContextBroker,
    source: &str,
    id: &str,
    text: &str,
) -> SourceReceipt {
    let revision = broker.host_source_revision(source).unwrap();
    broker
        .host_replace_source(
            source,
            &revision,
            vec![Document::new(id, source, text)],
            provenance("v1"),
        )
        .unwrap()
}

#[test]
fn document_delta_is_atomic_owned_revision_checked_and_equivalent_to_replacement() {
    let mut patched = broker();
    let mut replaced = broker();
    let initial = vec![
        Document::new("a", "docs", "one"),
        Document::new("b", "docs", "two"),
        Document::new("c", "docs", "three"),
    ];
    for value in [&mut patched, &mut replaced] {
        let expected = value.host_source_revision("docs").unwrap();
        value
            .host_replace_source("docs", &expected, initial.clone(), provenance("v1"))
            .unwrap();
    }
    let expected = patched.host_source_revision("docs").unwrap();
    let unchanged = patched.graph.documents.get("c").unwrap().clone();
    let receipt = patched
        .host_patch_source(
            "docs",
            &expected,
            vec![
                Document::new("a", "docs", "new"),
                Document::new("d", "docs", "four"),
            ],
            vec!["b".into()],
            provenance("v2"),
        )
        .unwrap();
    assert_eq!(
        (receipt.inserted, receipt.replaced, receipt.removed),
        (1, 1, 1)
    );
    assert!(std::sync::Arc::ptr_eq(
        &unchanged,
        patched.graph.documents.get("c").unwrap()
    ));
    let expected_other = replaced.host_source_revision("docs").unwrap();
    replaced
        .host_replace_source(
            "docs",
            &expected_other,
            vec![
                Document::new("a", "docs", "new"),
                Document::new("c", "docs", "three"),
                Document::new("d", "docs", "four"),
            ],
            provenance("v2"),
        )
        .unwrap();
    assert_eq!(patched.graph.len(), replaced.graph.len());
    assert_eq!(patched.graph.sources, replaced.graph.sources);
    for (id, node) in &patched.graph.documents {
        assert_eq!(node.document, replaced.graph.documents[id].document);
    }
    assert!(matches!(
        patched.host_patch_source("docs", &expected, Vec::new(), Vec::new(), provenance("v2")),
        Err(BrokerError::Conflict)
    ));
    let current = patched.host_source_revision("docs").unwrap();
    for (upserts, removed) in [
        (vec![Document::new("a", "docs", "bad")], vec!["a".into()]),
        (Vec::new(), vec!["missing".into()]),
        (vec![Document::new("a", "other", "bad")], Vec::new()),
        (Vec::new(), vec!["a".into(), "a".into()]),
    ] {
        assert!(
            patched
                .host_patch_source("docs", &current, upserts, removed, provenance("bad"))
                .is_err()
        );
        assert_eq!(patched.host_source_revision("docs").unwrap(), current);
        assert_eq!(patched.graph.documents["a"].document.text, "new");
    }
    let unchanged = patched
        .host_patch_source(
            "docs",
            &current,
            vec![Document::new("a", "docs", "new")],
            Vec::new(),
            provenance("v2"),
        )
        .unwrap();
    assert_eq!(unchanged.revision, current);
    let metadata = patched
        .host_patch_source("docs", &current, Vec::new(), Vec::new(), provenance("v3"))
        .unwrap();
    assert_eq!(metadata.revision.version, current.version + 1);
}

fn request() -> ContextRequest {
    ContextRequest {
        query: "meaningful evidence".into(),
        ..ContextRequest::default()
    }
}

#[test]
fn external_ranks_require_complete_atomic_readable_source_revisions() {
    let mut broker = broker();
    ingest(&mut broker, "docs", "root", "original authorized evidence");
    let credential = broker
        .host_grant(spec("retriever", &["docs", "empty-source"], &[]))
        .unwrap();
    let request = crate::ContextSelectionRequest {
        request: ContextRequest {
            query: "evidence".into(),
            semantic_candidates: vec!["root".into()],
            ..ContextRequest::default()
        },
        selection_policy: crate::SelectionPolicy::Ranked,
    };
    let expected = BTreeMap::from([
        (
            "docs".into(),
            broker.source_revision(&credential, "docs").unwrap(),
        ),
        (
            "empty-source".into(),
            broker.source_revision(&credential, "empty-source").unwrap(),
        ),
    ]);
    let ticket = broker
        .compile_ranked_checked(&credential, &request, &expected, &Utf8ByteCounter)
        .unwrap();
    broker
        .revalidate(&credential, &ticket.ticket, &Utf8ByteCounter)
        .unwrap();
    for name in ["PRIVATE_SOURCE", "unknown"] {
        let mut wrong = expected.clone();
        wrong.insert(name.into(), expected["docs"].clone());
        assert_eq!(
            broker
                .compile_ranked_checked(&credential, &request, &wrong, &Utf8ByteCounter)
                .err()
                .unwrap(),
            BrokerError::AccessDenied
        );
    }
    let mut incomplete = expected.clone();
    incomplete.remove("empty-source");
    assert_eq!(
        broker
            .compile_ranked_checked(&credential, &request, &incomplete, &Utf8ByteCounter)
            .err()
            .unwrap(),
        BrokerError::AccessDenied
    );
    let before = broker.host_pressure();
    ingest(&mut broker, "docs", "root", "new authorized evidence");
    let after = broker.host_pressure();
    assert_eq!(
        broker
            .compile_ranked_checked(&credential, &request, &expected, &Utf8ByteCounter)
            .err()
            .unwrap(),
        BrokerError::Conflict
    );
    assert_eq!(broker.host_pressure(), after);
    assert_eq!(before["tickets"], after["tickets"]);
    let mut fresh = expected.clone();
    fresh.insert(
        "docs".into(),
        broker.source_revision(&credential, "docs").unwrap(),
    );
    let mut wrong_epoch = fresh.clone();
    wrong_epoch.get_mut("docs").unwrap().epoch = "0".repeat(64);
    assert_eq!(
        broker
            .compile_ranked_checked(&credential, &request, &wrong_epoch, &Utf8ByteCounter)
            .err()
            .unwrap(),
        BrokerError::Conflict
    );
    let current = broker
        .compile_ranked_checked(&credential, &request, &fresh, &Utf8ByteCounter)
        .unwrap();
    broker
        .revalidate(&credential, &current.ticket, &Utf8ByteCounter)
        .unwrap();
    let legacy = crate::ContextSelectionRequest {
        request: request.request.clone(),
        selection_policy: crate::SelectionPolicy::Legacy,
    };
    assert_eq!(
        broker
            .compile_ranked_checked(&credential, &legacy, &fresh, &Utf8ByteCounter)
            .err()
            .unwrap(),
        BrokerError::InvalidInput
    );
}

#[test]
fn ranked_dispositions_preserve_coalesced_citations_and_suppress_private_candidates() {
    let mut broker = broker();
    ingest(&mut broker, "docs", "first", "exact original evidence");
    ingest(&mut broker, "docs-two", "same", "exact original evidence");
    ingest(
        &mut broker,
        "large",
        "too-large",
        &"oversized evidence ".repeat(200),
    );
    ingest(&mut broker, "needs", "missing-closure", "visible root");
    ingest(&mut broker, "private", "PRIVATE_ID", "SECRET evidence");
    broker
        .graph
        .link("missing-closure", "PRIVATE_ID", EdgeKind::Requires)
        .unwrap();
    let request = crate::ContextSelectionRequest {
        request: ContextRequest {
            query: "evidence".into(),
            semantic_candidates: vec![
                "first".into(),
                "same".into(),
                "too-large".into(),
                "missing-closure".into(),
                "PRIVATE_ID".into(),
                "unknown".into(),
            ],
            allowed: Some(BTreeSet::from([
                "first".into(),
                "same".into(),
                "too-large".into(),
                "missing-closure".into(),
            ])),
            max_tokens: 512,
            max_blocks: 1,
            ..ContextRequest::default()
        },
        selection_policy: crate::SelectionPolicy::Ranked,
    };
    let snapshot = broker
        .graph
        .compile_selection(&request, &Utf8ByteCounter)
        .unwrap();
    assert_eq!(snapshot.blocks().len(), 1);
    assert_eq!(snapshot.blocks()[0].citations.len(), 2);
    let report = broker
        .graph
        .explain_ranked(&request, &snapshot, &Utf8ByteCounter)
        .unwrap();
    assert_eq!(
        report
            .candidates
            .iter()
            .map(|c| (c.root_id.as_str(), c.disposition))
            .collect::<Vec<_>>(),
        vec![
            ("first", crate::RankedDisposition::Selected),
            ("same", crate::RankedDisposition::Selected),
            ("too-large", crate::RankedDisposition::Budget),
            (
                "missing-closure",
                crate::RankedDisposition::MissingDependency
            ),
        ]
    );
    let bytes = serde_json::to_string(&report).unwrap();
    assert!(
        !bytes.contains("PRIVATE_ID") && !bytes.contains("unknown") && !bytes.contains("SECRET")
    );
    let mut other = request.clone();
    other.request.semantic_candidates.retain(|id| id != "same");
    let substituted = broker
        .graph
        .compile_selection(&other, &Utf8ByteCounter)
        .unwrap();
    assert_eq!(
        broker
            .graph
            .explain_ranked(&request, &substituted, &Utf8ByteCounter)
            .unwrap_err(),
        ContextError::BaseMismatch
    );
    let mut duplicate = request.clone();
    duplicate.request.semantic_candidates.push("first".into());
    assert_eq!(
        broker
            .graph
            .compile_selection(&duplicate, &Utf8ByteCounter)
            .unwrap_err(),
        ContextError::InvalidInput
    );
    let credential = broker
        .host_grant(spec(
            "rank-reader",
            &["docs", "docs-two", "large", "needs"],
            &[],
        ))
        .unwrap();
    let compiled = broker
        .compile_selection(&credential, &request, &Utf8ByteCounter)
        .unwrap();
    let first_report = broker
        .explain_ranked(&credential, &compiled.ticket, &Utf8ByteCounter)
        .unwrap();
    assert_eq!(first_report.candidates.len(), 4);
    ingest(
        &mut broker,
        "unrelated-private",
        "private-two",
        "unseen changed bytes",
    );
    let after = broker
        .explain_ranked(&credential, &compiled.ticket, &Utf8ByteCounter)
        .unwrap();
    assert_eq!(
        first_report.selection.snapshot_id,
        after.selection.snapshot_id
    );
    assert_ne!(
        first_report.selection.checked_graph_revision,
        after.selection.checked_graph_revision
    );
    let legacy = broker
        .compile(
            &credential,
            &ContextRequest {
                query: "evidence".into(),
                ..ContextRequest::default()
            },
            &Utf8ByteCounter,
        )
        .unwrap();
    assert_eq!(
        broker
            .explain_ranked(&credential, &legacy.ticket, &Utf8ByteCounter)
            .unwrap_err(),
        BrokerError::Context(ContextError::InvalidInput)
    );
    ingest(&mut broker, "docs", "first", "new authorized revision");
    assert_eq!(
        broker
            .explain_ranked(&credential, &compiled.ticket, &Utf8ByteCounter)
            .unwrap_err(),
        BrokerError::Stale
    );
    assert!(broker.host_revoke("rank-reader"));
    assert_eq!(
        broker
            .explain_ranked(&credential, &compiled.ticket, &Utf8ByteCounter)
            .unwrap_err(),
        BrokerError::AccessDenied
    );
    broker
        .graph
        .link("first", "same", EdgeKind::Requires)
        .unwrap();
    let limited = crate::ContextSelectionRequest {
        request: ContextRequest {
            query: "evidence".into(),
            semantic_candidates: vec!["first".into()],
            allowed: Some(BTreeSet::from(["first".into(), "same".into()])),
            max_candidates: 1,
            max_blocks: 1,
            ..ContextRequest::default()
        },
        selection_policy: crate::SelectionPolicy::Ranked,
    };
    let empty = broker
        .graph
        .compile_selection(&limited, &Utf8ByteCounter)
        .unwrap();
    assert_eq!(
        broker
            .graph
            .explain_ranked(&limited, &empty, &Utf8ByteCounter)
            .unwrap()
            .candidates[0]
            .disposition,
        crate::RankedDisposition::CandidateLimit
    );
    let mut required = request.clone();
    required.request.max_blocks = 2;
    required.request.required.insert("first".into());
    let mandatory = broker
        .graph
        .compile_selection(&required, &Utf8ByteCounter)
        .unwrap();
    assert_eq!(
        broker
            .graph
            .explain_ranked(&required, &mandatory, &Utf8ByteCounter)
            .unwrap()
            .candidates[0]
            .disposition,
        crate::RankedDisposition::Covered
    );
}

#[test]
fn budget_preflight_computes_exact_closure_minimum_without_ticket_or_admission_promise() {
    let mut broker = broker();
    ingest(
        &mut broker,
        "root-source",
        "root",
        "meaningful evidence root",
    );
    ingest(
        &mut broker,
        "dependency-source",
        "dependency",
        "full hard dependency",
    );
    let expected = BTreeMap::from([(
        "root-source".into(),
        broker.host_source_revision("root-source").unwrap(),
    )]);
    broker
        .host_set_edge("root", "dependency", EdgeKind::Requires, true, &expected)
        .unwrap();
    let mut grant = spec("reader", &["root-source", "dependency-source"], &[]);
    grant.limits.max_tickets = 1;
    let credential = broker.host_grant(grant).unwrap();
    let mut requested = crate::ContextSelectionRequest {
        request: ContextRequest {
            required: BTreeSet::from(["root".into()]),
            reserve_tokens: 20,
            ..request()
        },
        selection_policy: crate::SelectionPolicy::Ranked,
    };
    let mut budget = crate::ModelBudget {
        model_allowance: 4096,
        answer_reserve: 100,
        tool_reserve: 50,
    };
    let before = broker.host_pressure();
    let report = broker
        .preflight_budget(&credential, &requested, budget, &Utf8ByteCounter)
        .unwrap();
    assert!(report.required_fits && !report.admission_checked);
    assert_eq!(report.required_closure_blocks, 2);
    assert_eq!(
        report.minimum_context_allowance,
        report.required_closure_tokens + 20
    );
    assert_eq!(
        report.minimum_model_allowance,
        report.required_closure_tokens + 170
    );
    assert_eq!(broker.host_pressure(), before);
    budget.model_allowance = report.minimum_model_allowance - 1;
    assert!(
        !broker
            .preflight_budget(&credential, &requested, budget, &Utf8ByteCounter)
            .unwrap()
            .required_fits
    );
    budget.model_allowance += 1;
    assert!(
        broker
            .preflight_budget(&credential, &requested, budget, &Utf8ByteCounter)
            .unwrap()
            .required_fits
    );
    requested.max_blocks = 1;
    let blocked = broker
        .preflight_budget(&credential, &requested, budget, &Utf8ByteCounter)
        .unwrap();
    assert!(!blocked.block_limit_satisfied && !blocked.required_fits);
    assert_eq!(
        blocked.required_closure_tokens,
        report.required_closure_tokens
    );
    requested.max_blocks = 16;
    requested.max_tokens = report.minimum_context_allowance - 1;
    assert!(
        !broker
            .preflight_budget(&credential, &requested, budget, &Utf8ByteCounter)
            .unwrap()
            .required_fits
    );
    assert!(matches!(
        broker.compile_selection(&credential, &requested, &Utf8ByteCounter),
        Err(BrokerError::Context(ContextError::BudgetUnsatisfiable))
    ));
    requested.max_tokens += 1;
    let compiled = broker
        .compile_selection(&credential, &requested, &Utf8ByteCounter)
        .unwrap();
    assert_eq!(
        compiled.context.snapshot().stats().rendered_tokens,
        report.required_closure_tokens
    );
    // Current ticket capacity is exhausted, but preflight reports evidence size without creating
    // authority or falsely claiming capacity is reserved.
    assert!(
        broker
            .preflight_budget(&credential, &requested, budget, &Utf8ByteCounter)
            .unwrap()
            .required_fits
    );
    assert!(matches!(
        broker.compile_selection(&credential, &requested, &Utf8ByteCounter),
        Err(BrokerError::Quota)
    ));
}

#[test]
fn budget_preflight_does_not_reveal_denied_or_unknown_required_ids() {
    let mut broker = broker();
    ingest(&mut broker, "shared", "allowed", "public evidence");
    ingest(&mut broker, "private", "PRIVATE_ID", "SECRET evidence");
    let credential = broker.host_grant(spec("reader", &["shared"], &[])).unwrap();
    let budget = crate::ModelBudget {
        model_allowance: 4096,
        answer_reserve: 0,
        tool_reserve: 0,
    };
    for id in ["PRIVATE_ID", "UNKNOWN_ID"] {
        let requested = ContextRequest {
            required: BTreeSet::from([id.into()]),
            ..request()
        }
        .into();
        assert!(matches!(
            broker.preflight_budget(&credential, &requested, budget, &Utf8ByteCounter),
            Err(BrokerError::Context(ContextError::RequiredUnavailable))
        ));
    }
    let requested = request().into();
    let report = broker
        .preflight_budget(&credential, &requested, budget, &Utf8ByteCounter)
        .unwrap();
    assert_eq!(report.required_closure_tokens, 0);
    assert_eq!(report.minimum_context_allowance, 1);
    assert_eq!(broker.host_pressure()["tickets"], 0);
}

#[test]
fn pressure_snapshot_tracks_retention_without_private_labels_or_authority() {
    let mut broker = broker();
    ingest(
        &mut broker,
        "private-source",
        "PRIVATE_ID",
        "meaningful SECRET evidence",
    );
    let credential = broker
        .host_grant(spec("private-agent", &["private-source"], &[]))
        .unwrap();
    let context = compile(&mut broker, &credential);
    let before = broker.host_pressure();
    assert_eq!(before["grants"], 1);
    assert_eq!(before["sources"], 1);
    assert_eq!(before["tickets"], 1);
    assert!(before["ticket_bytes"] > 0 && before["source_bytes"] > 0);
    assert_eq!(broker.host_pressure(), before);
    let encoded = serde_json::to_string(&before).unwrap();
    for private in [
        "private-source",
        "private-agent",
        "PRIVATE_ID",
        "SECRET",
        &credential.secret,
        &context.ticket,
    ] {
        assert!(!encoded.contains(private));
    }
    assert_eq!(before.len(), 12);
    broker.forget_ticket(&credential, &context.ticket).unwrap();
    let after = broker.host_pressure();
    assert_eq!(after["tickets"], 0);
    assert_eq!(after["ticket_bytes"], 0);
    assert_eq!(after["source_bytes"], before["source_bytes"]);
}

#[test]
fn consume_ticket_is_current_owner_bound_and_single_use() {
    let mut broker = broker();
    ingest(&mut broker, "shared", "fact", "meaningful evidence");
    let a = broker.host_grant(spec("a", &["shared"], &[])).unwrap();
    let b = broker.host_grant(spec("b", &["shared"], &[])).unwrap();
    let context = compile(&mut broker, &a);
    assert_eq!(
        broker.consume_ticket(&b, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::AccessDenied)
    );
    assert!(broker.tickets.contains_key(&context.ticket));
    broker
        .consume_ticket(&a, &context.ticket, &Utf8ByteCounter)
        .unwrap();
    assert!(!broker.tickets.contains_key(&context.ticket));
    assert_eq!(
        broker.consume_ticket(&a, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::AccessDenied)
    );
}

#[test]
fn admitted_network_context_uses_existing_cas_and_provenance_authority() {
    let mut broker = broker();
    let package = crate::EncryptedNetworkContextPackage {
        schema_version: crate::NETWORK_CONTEXT_PACKAGE_SCHEMA_V1.into(),
        package_id: "network-package".into(),
        network_id: "network:test".into(),
        source_digest: "a".repeat(64),
        revision: 1,
        disclosure_class: "summary".into(),
        expires_at: "2099-01-01T00:00:00Z".into(),
        ciphertext: "opaque".into(),
        provenance_signature: "signature".into(),
    };
    broker.host_submit_network_context(package).unwrap();
    let not_admitted_expected = broker.host_source_revision("network-source").unwrap();
    assert_eq!(
        broker.host_admit_network_context_source(
            "network-package",
            "network-source",
            &not_admitted_expected,
            vec![Document::new(
                "network-doc",
                "network-source",
                "decrypted host text"
            )],
            provenance("network-v1"),
        ),
        Err(BrokerError::AccessDenied)
    );
    broker
        .host_review_network_context("network-package", "admit", None)
        .unwrap();
    let expected = broker.host_source_revision("network-source").unwrap();
    let receipt = broker
        .host_admit_network_context_source(
            "network-package",
            "network-source",
            &expected,
            vec![Document::new(
                "network-doc",
                "network-source",
                "decrypted host text",
            )],
            SourceProvenance {
                origin: SourceOrigin::ReviewedProposal,
                ..provenance("network-v1")
            },
        )
        .unwrap();
    assert_eq!(receipt.revision.version, 1);
    assert_eq!(
        broker
            .host_source_revision("network-source")
            .unwrap()
            .version,
        1
    );
}

#[test]
fn consume_ticket_does_not_consume_stale_expired_or_revoked_authority() {
    let mut broker = broker();
    ingest(&mut broker, "shared", "fact", "meaningful evidence");
    let a = broker.host_grant(spec("a", &["shared"], &[])).unwrap();
    let context = compile(&mut broker, &a);
    ingest(&mut broker, "shared", "fact", "changed evidence");
    assert_eq!(
        broker.consume_ticket(&a, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::Stale)
    );
    assert!(broker.tickets.contains_key(&context.ticket));
    broker.forget_ticket(&a, &context.ticket).unwrap();
    let context = compile(&mut broker, &a);
    broker.tickets.get_mut(&context.ticket).unwrap().expires = Instant::now();
    assert_eq!(
        broker.consume_ticket(&a, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::AccessDenied)
    );
    broker.host_revoke("a");
    assert_eq!(
        broker.consume_ticket(&a, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::AccessDenied)
    );
}

pub(super) fn compile(broker: &mut ContextBroker, credential: &BrokerCredential) -> BrokerContext {
    broker
        .compile(credential, &request(), &Utf8ByteCounter)
        .unwrap()
}

#[test]
fn explanations_preserve_ticket_authority_provenance_and_selected_only_disclosure() {
    let mut broker = broker();
    ingest(&mut broker, "shared", "fact", "meaningful evidence");
    ingest(
        &mut broker,
        "private",
        "PRIVATE_ID",
        "meaningful SECRET evidence",
    );
    let a = broker.host_grant(spec("a", &["shared"], &[])).unwrap();
    let b = broker
        .host_grant(spec("b", &["shared", "private"], &[]))
        .unwrap();
    let request = ContextRequest {
        semantic_candidates: vec!["PRIVATE_ID".into()],
        ..request()
    };
    let context = broker.compile(&a, &request, &Utf8ByteCounter).unwrap();
    let explanation = broker
        .explain(&a, &context.ticket, &Utf8ByteCounter)
        .unwrap();
    assert_eq!(explanation.snapshot_id, context.context.snapshot().id());
    assert_eq!(explanation.steps[0].added_ids, ["fact"]);
    assert!(
        !serde_json::to_string(&explanation)
            .unwrap()
            .contains("PRIVATE_ID")
    );
    assert_eq!(
        broker.explain(&b, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::AccessDenied)
    );
    ingest(&mut broker, "private", "PRIVATE_ID", "Changed PRIVATE_TEXT");
    assert_eq!(
        broker
            .explain(&a, &context.ticket, &Utf8ByteCounter)
            .unwrap()
            .steps,
        explanation.steps
    );
    let revision = broker.host_source_revision("shared").unwrap();
    broker
        .host_replace_source(
            "shared",
            &revision,
            vec![Document::new("fact", "shared", "meaningful evidence")],
            provenance("v2"),
        )
        .unwrap();
    assert_eq!(
        broker.explain(&a, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::Stale)
    );
    let fresh = compile(&mut broker, &a);
    broker.tickets.get_mut(&fresh.ticket).unwrap().expires = Instant::now();
    assert_eq!(
        broker.explain(&a, &fresh.ticket, &Utf8ByteCounter),
        Err(BrokerError::AccessDenied)
    );
    broker.host_revoke("a");
    assert_eq!(
        broker.explain(&a, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::AccessDenied)
    );
}

#[test]
fn five_and_twelve_agents_share_one_graph_without_sharing_scopes_or_tickets() {
    for agents in [5, 12] {
        let mut broker = broker();
        ingest(
            &mut broker,
            "shared",
            "common",
            "meaningful evidence shared by all agents",
        );
        let mut clients = Vec::new();
        for agent in 0..agents {
            let source = format!("private-{agent}");
            ingest(
                &mut broker,
                &source,
                &format!("doc-{agent}"),
                &format!("meaningful evidence SECRET_{agent}_"),
            );
            clients.push(
                broker
                    .host_grant(spec(
                        &format!("agent-{agent}"),
                        &["shared", &source],
                        &[&source],
                    ))
                    .unwrap(),
            );
        }
        let contexts = clients
            .iter()
            .enumerate()
            .map(|(agent, client)| {
                let request = ContextRequest {
                    required: BTreeSet::from(["common".into(), format!("doc-{agent}")]),
                    ..request()
                };
                broker.compile(client, &request, &Utf8ByteCounter).unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(broker.graph.len(), agents + 1);
        for (agent, context) in contexts.iter().enumerate() {
            assert!(context.rendered.contains("shared by all"));
            assert!(context.rendered.contains(&format!("SECRET_{agent}_")));
            assert_eq!(context.context.snapshot().stats().documents, 2);
            for other in 0..agents {
                if agent == other {
                    continue;
                }
                assert!(!context.rendered.contains(&format!("SECRET_{other}_")));
                assert_eq!(
                    broker.revalidate(&clients[other], &context.ticket, &Utf8ByteCounter),
                    Err(BrokerError::AccessDenied)
                );
                assert_eq!(
                    broker.source_revision(&clients[agent], &format!("private-{other}")),
                    Err(BrokerError::AccessDenied)
                );
            }
        }
        ingest(
            &mut broker,
            "private-0",
            "doc-0",
            "meaningful evidence updated only for agent zero",
        );
        assert_eq!(
            broker.revalidate(&clients[0], &contexts[0].ticket, &Utf8ByteCounter),
            Err(BrokerError::Stale)
        );
        for other in 1..agents {
            broker
                .revalidate(&clients[other], &contexts[other].ticket, &Utf8ByteCounter)
                .unwrap();
        }
    }
}

#[test]
fn tickets_cannot_resolve_uncited_or_denied_nodes_and_request_cannot_widen_scope() {
    let mut broker = broker();
    ingest(
        &mut broker,
        "public",
        "visible",
        "meaningful evidence public",
    );
    ingest(
        &mut broker,
        "private",
        "hidden",
        "meaningful evidence private",
    );
    let client = broker.host_grant(spec("reader", &["public"], &[])).unwrap();
    let context = compile(&mut broker, &client);
    assert_eq!(
        broker
            .citations(&client, &context.ticket, "visible", &Utf8ByteCounter)
            .unwrap()[0]
            .source,
        "public"
    );
    assert_eq!(
        broker.citations(&client, &context.ticket, "hidden", &Utf8ByteCounter),
        Err(BrokerError::AccessDenied)
    );
    let narrowed = ContextRequest {
        allowed: Some(BTreeSet::from(["hidden".into()])),
        ..request()
    };
    assert!(
        broker
            .compile(&client, &narrowed, &Utf8ByteCounter)
            .unwrap()
            .context
            .snapshot()
            .blocks()
            .is_empty()
    );
    let required = ContextRequest {
        required: BTreeSet::from(["hidden".into()]),
        ..request()
    };
    assert!(matches!(
        broker.compile(&client, &required, &Utf8ByteCounter),
        Err(BrokerError::Context(
            crate::ContextError::RequiredUnavailable
        ))
    ));
}

#[test]
fn concurrent_revision_proposals_require_host_admission_and_only_one_can_win() {
    let mut broker = broker();
    let a = broker
        .host_grant(spec("a", &["shared"], &["shared"]))
        .unwrap();
    let b = broker
        .host_grant(spec("b", &["shared"], &["shared"]))
        .unwrap();
    let initial = broker.source_revision(&a, "shared").unwrap();
    let pa = broker
        .propose_source(
            &a,
            "request-a",
            "shared",
            &initial,
            vec![Document::new(
                "one",
                "shared",
                "meaningful evidence first proposal",
            )],
        )
        .unwrap();
    let pb = broker
        .propose_source(
            &b,
            "request-b",
            "shared",
            &initial,
            vec![Document::new(
                "two",
                "shared",
                "meaningful evidence competing proposal",
            )],
        )
        .unwrap();
    let pc = broker
        .propose_source(
            &b,
            "request-c",
            "shared",
            &initial,
            vec![Document::new("three", "shared", "reported proposal")],
        )
        .unwrap();
    assert!(
        compile(&mut broker, &a)
            .context
            .snapshot()
            .blocks()
            .is_empty()
    );
    assert_eq!(broker.graph.len(), 0);
    assert_eq!(
        broker.host_proposal(&pa.proposal_id).unwrap().2[0].id,
        "one"
    );
    assert_eq!(
        broker.proposal_status(&b, "request-a"),
        Err(BrokerError::AccessDenied)
    );
    assert!(matches!(
        broker.propose_source(&a, "request-a", "shared", &initial, Vec::new()),
        Err(BrokerError::Conflict)
    ));
    assert_eq!(
        broker.host_admit_proposal(&pa.proposal_id, provenance("v1")),
        Err(BrokerError::InvalidInput)
    );
    let reviewed = SourceProvenance {
        origin: SourceOrigin::ReviewedProposal,
        ..provenance("review-a")
    };
    let receipt = broker
        .host_admit_proposal(&pa.proposal_id, reviewed.clone())
        .unwrap();
    assert_eq!(receipt.revision.version, 1);
    assert_eq!(
        broker.host_admit_proposal(&pb.proposal_id, reviewed.clone()),
        Err(BrokerError::Conflict)
    );
    assert_eq!(
        broker.host_admit_proposal(&pa.proposal_id, reviewed),
        Err(BrokerError::Conflict)
    );
    assert_eq!(
        broker.proposal_status(&a, "request-a").unwrap().outcome,
        ProposalOutcome::Admitted { receipt }
    );
    assert!(compile(&mut broker, &a).rendered.contains("first proposal"));
    assert!(
        !compile(&mut broker, &b)
            .rendered
            .contains("competing proposal")
    );
    broker.host_reject_proposal(&pb.proposal_id).unwrap();
    assert_eq!(
        broker.proposal_status(&b, "request-b").unwrap().outcome,
        ProposalOutcome::Rejected
    );
    broker
        .host_report_proposal(&pc.proposal_id, "network_context_unverified")
        .unwrap();
    assert_eq!(
        broker.proposal_status(&b, "request-c").unwrap().outcome,
        ProposalOutcome::Reported {
            reason: "network_context_unverified".into()
        }
    );
}

#[test]
fn withdrawal_and_change_back_never_reset_source_versions_or_revive_tickets() {
    let mut broker = broker();
    let v1 = ingest(&mut broker, "docs", "one", "meaningful evidence original");
    let client = broker
        .host_grant(spec("agent", &["docs"], &["docs"]))
        .unwrap();
    let context = compile(&mut broker, &client);
    let v2 = broker
        .host_replace_source("docs", &v1.revision, Vec::new(), provenance("v1"))
        .unwrap();
    assert_eq!(v2.revision.version, 2);
    let v3 = ingest(&mut broker, "docs", "one", "meaningful evidence original");
    assert_eq!(v3.revision.version, 3);
    assert_eq!(
        broker.revalidate(&client, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::Stale)
    );
    assert_eq!(
        broker.host_replace_source("docs", &v1.revision, Vec::new(), provenance("v1")),
        Err(BrokerError::Conflict)
    );
    let unchanged = ingest(&mut broker, "docs", "one", "meaningful evidence original");
    assert_eq!(unchanged.revision, v3.revision);
    assert_eq!(unchanged.unchanged, 1);
}

#[test]
fn metadata_only_change_invalidates_context_without_changing_legacy_graph_bytes() {
    let mut broker = broker();
    let before = ingest(&mut broker, "docs", "one", "meaningful evidence original");
    let client = broker.host_grant(spec("agent", &["docs"], &[])).unwrap();
    let context = compile(&mut broker, &client);
    let graph_revision = broker.graph.revision();
    let claim = AnswerClaim {
        text: "The original evidence is current.".into(),
        citations: BTreeSet::from(["one".into()]),
        confidence_bps: Some(10_000),
    };
    let old_review = ClaimReview {
        claim_key: claim.review_key(context.context.snapshot().id()).unwrap(),
        verdict: ClaimVerdict::Supported,
        reviewed_counterevidence: BTreeSet::new(),
    };
    let next = broker
        .host_replace_source(
            "docs",
            &before.revision,
            vec![Document::new("one", "docs", "meaningful evidence original")],
            provenance("independent-new-observation"),
        )
        .unwrap();
    assert_eq!(next.revision.version, 2);
    assert_eq!(broker.graph.revision(), graph_revision);
    assert_eq!(
        broker.revalidate(&client, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::Stale)
    );
    let fresh = compile(&mut broker, &client);
    assert_ne!(
        fresh.context.snapshot().id(),
        context.context.snapshot().id()
    );
    broker
        .revalidate(&client, &fresh.ticket, &Utf8ByteCounter)
        .unwrap();
    let fresh_draft = AnswerDraft {
        snapshot_id: fresh.context.snapshot().id().to_owned(),
        claims: vec![claim],
        abstain: false,
    };
    let submission = broker
        .submit_answer(&client, &fresh.ticket, fresh_draft, &Utf8ByteCounter)
        .unwrap();
    assert!(
        broker
            .host_check_answer(
                &fresh.ticket,
                &submission,
                &[old_review],
                &AnswerPolicy::default(),
                &Utf8ByteCounter
            )
            .is_err()
    );
}

#[test]
fn identical_evidence_in_a_new_authority_epoch_cannot_reuse_review_keys() {
    let mut before = broker();
    let mut after = broker();
    ingest(&mut before, "docs", "one", "meaningful evidence");
    ingest(&mut after, "docs", "one", "meaningful evidence");
    let previous = before.host_grant(spec("agent", &["docs"], &[])).unwrap();
    let current = after.host_grant(spec("agent", &["docs"], &[])).unwrap();
    let old = compile(&mut before, &previous);
    let new = compile(&mut after, &current);
    assert_eq!(old.rendered, new.rendered);
    assert_ne!(old.context.snapshot().id(), new.context.snapshot().id());
    let claim = AnswerClaim {
        text: "The evidence is meaningful.".into(),
        citations: BTreeSet::from(["one".into()]),
        confidence_bps: None,
    };
    assert_ne!(
        claim.review_key(old.context.snapshot().id()).unwrap(),
        claim.review_key(new.context.snapshot().id()).unwrap()
    );
}

#[test]
fn changed_or_withdrawn_transitive_input_blocks_derived_evidence_even_outside_read_scope() {
    for withdraw in [false, true] {
        let mut broker = broker();
        let root = ingest(
            &mut broker,
            "root",
            "root-id",
            "meaningful evidence from original observation",
        );
        let middle_meta = SourceProvenance {
            derived_from: vec![SourceDependency {
                source: "root".into(),
                revision: root.revision,
            }],
            ..provenance("derived-middle")
        };
        let empty = broker.host_source_revision("middle").unwrap();
        let middle = broker
            .host_replace_source(
                "middle",
                &empty,
                vec![Document::new(
                    "middle-id",
                    "middle",
                    "meaningful evidence middle",
                )],
                middle_meta,
            )
            .unwrap();
        let leaf_meta = SourceProvenance {
            derived_from: vec![SourceDependency {
                source: "middle".into(),
                revision: middle.revision,
            }],
            ..provenance("derived-leaf")
        };
        let empty = broker.host_source_revision("leaf").unwrap();
        broker
            .host_replace_source(
                "leaf",
                &empty,
                vec![Document::new("leaf-id", "leaf", "meaningful evidence leaf")],
                leaf_meta,
            )
            .unwrap();
        let client = broker
            .host_grant(spec("leaf-reader", &["leaf"], &[]))
            .unwrap();
        let context = compile(&mut broker, &client);
        assert!(!context.rendered.contains("root"));
        let expected = broker.host_source_revision("root").unwrap();
        let documents = if withdraw {
            Vec::new()
        } else {
            vec![Document::new(
                "root-id",
                "root",
                "meaningful evidence new fact",
            )]
        };
        broker
            .host_replace_source("root", &expected, documents, provenance("v2"))
            .unwrap();
        assert_eq!(
            broker.revalidate(&client, &context.ticket, &Utf8ByteCounter),
            Err(BrokerError::Stale)
        );
        assert!(matches!(
            broker.compile(&client, &request(), &Utf8ByteCounter),
            Err(BrokerError::Stale)
        ));
        ingest(
            &mut broker,
            "root",
            "root-id",
            "meaningful evidence from original observation",
        );
        assert!(matches!(
            broker.compile(&client, &request(), &Utf8ByteCounter),
            Err(BrokerError::Stale)
        ));
    }
}

#[test]
fn derivation_cycles_and_duplicate_inputs_are_rejected_without_mutation() {
    let mut broker = broker();
    let root = ingest(&mut broker, "a", "a-id", "meaningful evidence a");
    let dep = SourceDependency {
        source: "a".into(),
        revision: root.revision.clone(),
    };
    let empty = broker.host_source_revision("b").unwrap();
    let duplicate = SourceProvenance {
        derived_from: vec![dep.clone(), dep.clone()],
        ..provenance("duplicate")
    };
    assert_eq!(
        broker.host_replace_source(
            "b",
            &empty,
            vec![Document::new("b-id", "b", "meaningful evidence b")],
            duplicate
        ),
        Err(BrokerError::InvalidInput)
    );
    assert_eq!(broker.graph.len(), 1);
    let b = broker
        .host_replace_source(
            "b",
            &empty,
            vec![Document::new("b-id", "b", "meaningful evidence b")],
            SourceProvenance {
                derived_from: vec![dep],
                ..provenance("b")
            },
        )
        .unwrap();
    let cycle = SourceProvenance {
        derived_from: vec![SourceDependency {
            source: "b".into(),
            revision: b.revision,
        }],
        ..provenance("cycle")
    };
    assert_eq!(
        broker.host_replace_source(
            "a",
            &root.revision,
            vec![Document::new("a-id", "a", "changed")],
            cycle
        ),
        Err(BrokerError::Stale)
    );
    assert_eq!(broker.host_source_revision("a").unwrap(), root.revision);
}

#[test]
fn failed_graph_validation_is_atomic_for_graph_provenance_and_source_authority() {
    let mut broker = broker();
    let v1 = ingest(&mut broker, "a", "a-id", "meaningful evidence a");
    ingest(&mut broker, "b", "b-id", "meaningful evidence b");
    let before = broker.graph.revision();
    let invalid = vec![
        Document::new("fresh", "a", "staged first"),
        Document::new("b-id", "a", "collision"),
    ];
    assert!(
        broker
            .host_replace_source("a", &v1.revision, invalid, provenance("changed"))
            .is_err()
    );
    assert_eq!(broker.host_source_revision("a").unwrap(), v1.revision);
    assert_eq!(broker.host_provenance("a").unwrap().upstream_revision, "v1");
    assert_eq!(broker.graph.revision(), before);
    assert_eq!(broker.graph.len(), 2);
}

#[test]
fn redefinition_revocation_epoch_and_expiry_reject_inherited_authority() {
    let mut broker = broker();
    ingest(&mut broker, "docs", "one", "meaningful evidence");
    let first = broker
        .host_grant(spec("agent", &["docs"], &["docs"]))
        .unwrap();
    let context = compile(&mut broker, &first);
    let expected = broker.source_revision(&first, "docs").unwrap();
    let proposal = broker
        .propose_source(&first, "old", "docs", &expected, Vec::new())
        .unwrap();
    let mut invalid = spec("agent", &["docs"], &["denied"]);
    assert!(broker.host_grant(invalid.clone()).is_err());
    broker
        .revalidate(&first, &context.ticket, &Utf8ByteCounter)
        .unwrap();
    invalid.view.writable_sources.clear();
    let second = broker.host_grant(invalid).unwrap();
    assert_ne!(first.secret, second.secret);
    assert_eq!(
        broker.revalidate(&first, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::AccessDenied)
    );
    assert_eq!(
        broker.revalidate(&second, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::AccessDenied)
    );
    assert!(matches!(
        broker.host_proposal(&proposal.proposal_id),
        Err(BrokerError::AccessDenied)
    ));
    assert!(broker.host_revoke("agent"));
    assert!(!broker.host_revoke("agent"));
    assert_eq!(
        broker.source_revision(&second, "docs"),
        Err(BrokerError::AccessDenied)
    );
    let live = broker.host_grant(spec("agent", &["docs"], &[])).unwrap();
    let wrong_epoch = BrokerCredential {
        epoch: "0".repeat(64),
        secret: live.secret.clone(),
    };
    assert_eq!(
        broker.source_revision(&wrong_epoch, "docs"),
        Err(BrokerError::AccessDenied)
    );
    let other = ContextBroker::new(
        "same-domain",
        GraphLimits::default(),
        BrokerLimits::default(),
    )
    .unwrap();
    assert_ne!(other.epoch(), broker.epoch());
    assert_eq!(
        other.source_revision(&live, "docs"),
        Err(BrokerError::AccessDenied)
    );
    broker
        .grants
        .get_mut(&secret_key(&live.secret))
        .unwrap()
        .expires = Instant::now();
    assert_eq!(
        broker.source_revision(&live, "docs"),
        Err(BrokerError::AccessDenied)
    );
}

#[test]
fn per_agent_saturation_does_not_exhaust_another_grant_and_expiry_reclaims_slots() {
    let mut broker = broker();
    ingest(&mut broker, "docs", "one", "meaningful evidence");
    let mut limited = spec("limited", &["docs"], &["docs"]);
    limited.limits.max_tickets = 1;
    limited.limits.max_proposals = 1;
    let a = broker.host_grant(limited).unwrap();
    let b = broker.host_grant(spec("other", &["docs"], &[])).unwrap();
    let first = compile(&mut broker, &a);
    assert!(matches!(
        broker.compile(&a, &request(), &Utf8ByteCounter),
        Err(BrokerError::Quota)
    ));
    let other = compile(&mut broker, &b);
    assert_eq!(
        broker.forget_ticket(&a, &other.ticket),
        Err(BrokerError::AccessDenied)
    );
    broker.tickets.get_mut(&first.ticket).unwrap().expires = Instant::now();
    assert_eq!(
        broker.revalidate(&a, &first.ticket, &Utf8ByteCounter),
        Err(BrokerError::AccessDenied)
    );
    compile(&mut broker, &a);
    let expected = broker.source_revision(&a, "docs").unwrap();
    let pending = broker
        .propose_source(&a, "first", "docs", &expected, Vec::new())
        .unwrap();
    assert!(matches!(
        broker.propose_source(&a, "second", "docs", &expected, Vec::new()),
        Err(BrokerError::Quota)
    ));
    broker
        .proposals
        .get_mut(&pending.proposal_id)
        .unwrap()
        .expires = Instant::now();
    assert!(matches!(
        broker.host_proposal(&pending.proposal_id),
        Err(BrokerError::AccessDenied)
    ));
    broker
        .propose_source(&a, "second", "docs", &expected, Vec::new())
        .unwrap();
    broker
        .revalidate(&b, &other.ticket, &Utf8ByteCounter)
        .unwrap();
}

#[test]
fn retention_bounds_count_escaped_bytes_and_source_tombstones() {
    let mut broker = ContextBroker::new(
        "bounded",
        GraphLimits::default(),
        BrokerLimits {
            max_sources: 1,
            ..BrokerLimits::default()
        },
    )
    .unwrap();
    let v1 = ingest(&mut broker, "a", "a-id", "meaningful evidence");
    broker
        .host_replace_source("a", &v1.revision, Vec::new(), provenance("withdrawal"))
        .unwrap();
    let zero = broker.host_source_revision("b").unwrap();
    assert_eq!(
        broker.host_replace_source("b", &zero, Vec::new(), provenance("first")),
        Err(BrokerError::Quota)
    );
    let mut limited = spec("agent", &["a"], &["a"]);
    limited.limits.max_proposal_bytes = RECORD_ALLOWANCE + 1024;
    let client = broker.host_grant(limited).unwrap();
    let current = broker.source_revision(&client, "a").unwrap();
    let huge_wire = Document::new("new", "a", format!("prefix {}", "\0".repeat(400)));
    assert!(matches!(
        broker.propose_source(&client, "huge", "a", &current, vec![huge_wire]),
        Err(BrokerError::Quota)
    ));
    assert!(broker.proposals.is_empty());
    assert_eq!(broker.host_source_revision("a").unwrap(), current);
    broker
        .propose_source(
            &client,
            "valid",
            "a",
            &current,
            vec![Document::new("new", "a", "small")],
        )
        .unwrap();
}

#[test]
fn source_expiration_blocks_new_and_retained_context_without_clock_sleep() {
    let mut broker = broker();
    let empty = broker.host_source_revision("live").unwrap();
    let now = unix_ms().unwrap();
    let metadata = SourceProvenance {
        observed_at_ms: now,
        valid_until_ms: Some(now + 60_000),
        ..provenance("ttl")
    };
    broker
        .host_replace_source(
            "live",
            &empty,
            vec![Document::new("one", "live", "meaningful evidence")],
            metadata,
        )
        .unwrap();
    let client = broker.host_grant(spec("reader", &["live"], &[])).unwrap();
    let context = compile(&mut broker, &client);
    // The monotonic deadline prevents a backwards wall-clock adjustment from reviving evidence.
    broker.sources.get_mut("live").unwrap().expires = Some(Instant::now());
    assert_eq!(
        broker.revalidate(&client, &context.ticket, &Utf8ByteCounter),
        Err(BrokerError::Stale)
    );
    assert!(matches!(
        broker.compile(&client, &request(), &Utf8ByteCounter),
        Err(BrokerError::Stale)
    ));
}

#[test]
fn exact_complete_answer_needs_host_reviews_and_substitution_invalidates_submission_id() {
    let mut broker = broker();
    ingest(
        &mut broker,
        "docs",
        "one",
        "meaningful evidence the configured port is 8080",
    );
    let client = broker.host_grant(spec("agent", &["docs"], &[])).unwrap();
    let context = compile(&mut broker, &client);
    let draft = AnswerDraft {
        snapshot_id: context.context.snapshot().id().to_owned(),
        claims: vec![AnswerClaim {
            text: "The configured port is 8080.".into(),
            citations: BTreeSet::from(["one".into()]),
            confidence_bps: Some(10_000),
        }],
        abstain: false,
    };
    let original = broker
        .submit_answer(&client, &context.ticket, draft.clone(), &Utf8ByteCounter)
        .unwrap();
    let unreviewed = broker
        .host_check_answer(
            &context.ticket,
            &original,
            &[],
            &AnswerPolicy::default(),
            &Utf8ByteCounter,
        )
        .unwrap();
    assert_eq!(unreviewed.assessment.decision, AnswerDecision::Abstain);
    assert_eq!(unreviewed.assessment.confident_failures, 1);
    assert!(
        unreviewed.assessment.claims[0]
            .issues
            .contains(&ClaimIssue::Unreviewed)
    );
    let review = ClaimReview {
        claim_key: draft.review_keys().unwrap()[0].clone(),
        verdict: ClaimVerdict::Supported,
        reviewed_counterevidence: BTreeSet::new(),
    };
    let released = broker
        .host_check_answer(
            &context.ticket,
            &original,
            std::slice::from_ref(&review),
            &AnswerPolicy::default(),
            &Utf8ByteCounter,
        )
        .unwrap();
    assert_eq!(released.assessment.decision, AnswerDecision::Release);
    let mut changed = draft;
    changed.claims.push(AnswerClaim {
        text: "This proves every server uses that port.".into(),
        citations: BTreeSet::from(["one".into()]),
        confidence_bps: Some(10_000),
    });
    let next = broker
        .submit_answer(&client, &context.ticket, changed, &Utf8ByteCounter)
        .unwrap();
    assert_ne!(original, next);
    assert_eq!(
        broker
            .host_submission(&context.ticket, &Utf8ByteCounter)
            .unwrap()
            .submission_id,
        next
    );
    assert!(matches!(
        broker.host_check_answer(
            &context.ticket,
            &original,
            std::slice::from_ref(&review),
            &AnswerPolicy::default(),
            &Utf8ByteCounter
        ),
        Err(BrokerError::Stale)
    ));
    let incomplete = broker
        .host_check_answer(
            &context.ticket,
            &next,
            &[review],
            &AnswerPolicy::default(),
            &Utf8ByteCounter,
        )
        .unwrap();
    assert_eq!(incomplete.assessment.decision, AnswerDecision::Abstain);
    ingest(
        &mut broker,
        "docs",
        "one",
        "meaningful evidence port is now 9090",
    );
    assert!(matches!(
        broker.host_check_answer(
            &context.ticket,
            &next,
            &[],
            &AnswerPolicy::default(),
            &Utf8ByteCounter
        ),
        Err(BrokerError::Stale)
    ));
}

#[test]
fn credentials_errors_and_closed_data_shapes_do_not_echo_or_accept_authority_overrides() {
    let mut broker = broker();
    let client = broker.host_grant(spec("agent", &["docs"], &[])).unwrap();
    assert!(!format!("{client:?}").contains(&client.secret));
    assert!(!format!("{client:?}").contains(&client.epoch));
    let hostile = BrokerCredential {
        epoch: broker.epoch().into(),
        secret: "PRIVATE_QUERY_TOKEN".into(),
    };
    let error = broker.source_revision(&hostile, "SECRET_PATH").unwrap_err();
    assert_eq!(error, BrokerError::AccessDenied);
    assert!(!error.to_string().contains("PRIVATE"));
    let mut value = serde_json::to_value(client).unwrap();
    value["view"] = serde_json::json!("administrator");
    assert!(serde_json::from_value::<BrokerCredential>(value).is_err());
    assert!(serde_json::from_value::<AnswerSubmission>(serde_json::json!({
        "submission_id": "forged", "draft": {"snapshot_id": "0".repeat(64), "claims": [], "abstain": true},
        "reviews": [{"verdict": "supported"}]
    })).is_err());
}

#[test]
fn host_relationships_use_cas_and_change_back_does_not_revive_context() {
    let mut broker = broker();
    ingest(&mut broker, "a", "a-id", "meaningful evidence a");
    ingest(&mut broker, "b", "b-id", "meaningful evidence b");
    ingest(
        &mut broker,
        "other",
        "other-id",
        "meaningful evidence independent",
    );
    let client = broker.host_grant(spec("reader", &["a", "b"], &[])).unwrap();
    let unaffected = broker
        .host_grant(spec("other-reader", &["other"], &[]))
        .unwrap();
    let before = compile(&mut broker, &client);
    let stable = compile(&mut broker, &unaffected);
    let expected = BTreeMap::from([("a".into(), broker.host_source_revision("a").unwrap())]);
    let linked = broker
        .host_set_edge("a-id", "b-id", EdgeKind::Requires, true, &expected)
        .unwrap();
    assert_eq!(linked["a"].version, expected["a"].version + 1);
    assert_eq!(
        broker.host_set_edge("a-id", "b-id", EdgeKind::Requires, false, &expected),
        Err(BrokerError::Conflict)
    );
    let unchanged = broker
        .host_set_edge("a-id", "b-id", EdgeKind::Requires, true, &linked)
        .unwrap();
    assert_eq!(unchanged, linked);
    let removed = broker
        .host_set_edge("a-id", "b-id", EdgeKind::Requires, false, &linked)
        .unwrap();
    assert_eq!(removed["a"].version, expected["a"].version + 2);
    assert_eq!(
        broker.revalidate(&client, &before.ticket, &Utf8ByteCounter),
        Err(BrokerError::Stale)
    );
    broker
        .revalidate(&unaffected, &stable.ticket, &Utf8ByteCounter)
        .unwrap();
    assert!(broker.edge_nodes.is_empty());
    let both = BTreeMap::from([
        ("a".into(), broker.host_source_revision("a").unwrap()),
        ("b".into(), broker.host_source_revision("b").unwrap()),
    ]);
    assert_eq!(
        broker.host_set_edge("a-id", "b-id", EdgeKind::Contradicts, true, &removed),
        Err(BrokerError::InvalidInput)
    );
    let conflict = broker
        .host_set_edge("a-id", "b-id", EdgeKind::Contradicts, true, &both)
        .unwrap();
    assert_eq!(conflict["a"].version, both["a"].version + 1);
    assert_eq!(conflict["b"].version, both["b"].version + 1);
    let request = ContextRequest {
        required: BTreeSet::from(["a-id".into()]),
        ..request()
    };
    let with_counterevidence = broker.compile(&client, &request, &Utf8ByteCounter).unwrap();
    assert_eq!(with_counterevidence.context.snapshot().blocks().len(), 2);
    let narrow = broker.host_grant(spec("narrow", &["a"], &[])).unwrap();
    assert!(matches!(
        broker.compile(&narrow, &request, &Utf8ByteCounter),
        Err(BrokerError::Context(
            crate::ContextError::RequiredUnavailable
        ))
    ));
}

#[test]
fn dangling_edge_identity_cannot_be_rebound_through_another_source() {
    let mut broker = broker();
    ingest(&mut broker, "a", "a-id", "meaningful evidence a");
    let original_b = ingest(&mut broker, "b", "b-id", "meaningful evidence b");
    let expected = BTreeMap::from([("a".into(), broker.host_source_revision("a").unwrap())]);
    let linked = broker
        .host_set_edge("a-id", "b-id", EdgeKind::Requires, true, &expected)
        .unwrap();
    broker
        .host_replace_source(
            "b",
            &original_b.revision,
            Vec::new(),
            provenance("withdrawn"),
        )
        .unwrap();
    let writer = broker.host_grant(spec("writer", &["c"], &["c"])).unwrap();
    let empty = broker.source_revision(&writer, "c").unwrap();
    let substitute = vec![Document::new(
        "b-id",
        "c",
        "meaningful evidence substituted by another source",
    )];
    assert!(matches!(
        broker.propose_source(&writer, "substitution", "c", &empty, substitute.clone()),
        Err(BrokerError::AccessDenied)
    ));
    assert_eq!(
        broker.host_replace_source("c", &empty, substitute.clone(), provenance("substitution")),
        Err(BrokerError::AccessDenied)
    );
    assert_eq!(broker.edge_nodes["b-id"].source, "b");
    broker
        .host_set_edge("a-id", "b-id", EdgeKind::Requires, false, &linked)
        .unwrap();
    assert!(broker.edge_nodes.is_empty());
    // Once the host explicitly removes the old relation, the unused ID has no dangling meaning.
    broker
        .propose_source(&writer, "after-explicit-unlink", "c", &empty, substitute)
        .unwrap();
    assert_eq!(broker.graph.len(), 1);
}

#[test]
fn relation_identity_budget_rejects_before_graph_or_source_mutation() {
    let mut broker = ContextBroker::new(
        "bounded",
        GraphLimits::default(),
        BrokerLimits {
            max_relation_bytes: RECORD_ALLOWANCE,
            ..BrokerLimits::default()
        },
    )
    .unwrap();
    ingest(&mut broker, "a", "a-id", "meaningful evidence a");
    ingest(&mut broker, "b", "b-id", "meaningful evidence b");
    let expected = BTreeMap::from([("a".into(), broker.host_source_revision("a").unwrap())]);
    let revision = broker.graph.revision();
    assert_eq!(
        broker.host_set_edge("a-id", "b-id", EdgeKind::Requires, true, &expected),
        Err(BrokerError::Quota)
    );
    assert_eq!(broker.graph.revision(), revision);
    assert_eq!(broker.host_source_revision("a").unwrap(), expected["a"]);
    assert!(broker.edge_nodes.is_empty());
    assert!(broker.graph.edges.is_empty());
}
