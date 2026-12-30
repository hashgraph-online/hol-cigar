//! Evidence-only recovery. This codec does not write files or claim durable commit.
//! Applications must protect checkpoint bytes; a digest is not a publisher signature.

use super::{
    BrokerError, BrokerLimits, ContextBroker, EdgeNode, MAX_PROVENANCE_BYTES, SourceProvenance,
    SourceRecord, hex, measure, unix_ms, valid_label, valid_source,
};
use crate::{ContextError, Document, EdgeKind, GraphLimits, NetworkContextReviewRecord};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufWriter, Write};
use std::time::{Duration, Instant};

const SCHEMA: &str = "cigar.broker-checkpoint.v1";
const MAX_BYTES: usize = 512 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceImage {
    source: String,
    version: u64,
    provenance: SourceProvenance,
    // Preserve the remaining monotonic bound. Recovery also rejects a clock before capture.
    remaining_ms: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceRow {
    schema: String,
    domain: String,
    prior_epoch: String,
    captured_at_ms: u64,
    source: SourceImage,
    documents: Vec<Document>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelationRow {
    schema: String,
    domain: String,
    prior_epoch: String,
    captured_at_ms: u64,
    graph_revision: u64,
    edges: BTreeMap<String, BTreeSet<(EdgeKind, String)>>,
    edge_owners: BTreeMap<String, String>,
    // The global row is committed on every mutation, including package reviews.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    network_context: Vec<NetworkContextReviewRecord>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    domain: String,
    prior_epoch: String,
    captured_at_ms: u64,
    graph_revision: u64,
    sources: Vec<SourceImage>,
    documents: Vec<Document>,
    edges: BTreeMap<String, BTreeSet<(EdgeKind, String)>>,
    edge_owners: BTreeMap<String, String>,
    /// Network packages contain ciphertext and bounded metadata only. Older
    /// checkpoints omit this field and restore an empty quarantine.
    /// Preserve the difference between an omitted field and an explicit empty
    /// list when checking the exact bytes of an existing checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network_context: Option<Vec<NetworkContextReviewRecord>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: String,
    state: State,
    sha256: String,
}

/// Opaque, bounded evidence checkpoint. It contains source text and must be kept private.
/// It never contains grant secrets, tickets, proposals, drafts, verdicts or effect permissions.
/// Encoding/decoding alone does not provide atomic storage, encryption or authentication.
pub struct BrokerCheckpoint {
    envelope: Envelope,
}

impl std::fmt::Debug for BrokerCheckpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerCheckpoint").finish_non_exhaustive()
    }
}

impl BrokerCheckpoint {
    /// Copy the canonical private bytes, rejecting a caller limit outside 1..=512 MiB.
    pub fn encode(&self, max_bytes: usize) -> Result<Vec<u8>, BrokerError> {
        let mut bytes = Vec::new();
        self.encode_into(&mut bytes, max_bytes)?;
        Ok(bytes)
    }

    /// Replace a reusable private buffer with the canonical bytes. On error its length is zero;
    /// capacity may remain allocated. This is not memory zeroization. Limits match `encode`.
    pub fn encode_into(&self, bytes: &mut Vec<u8>, max_bytes: usize) -> Result<(), BrokerError> {
        bytes.clear();
        valid_bound(max_bytes)?;
        bounded_encode_into(&self.envelope, bytes, max_bytes)
    }

    /// Decode only exact versioned canonical bytes with a matching content digest. Restore
    /// performs domain, current limits and graph/lineage validation before exposing any graph.
    pub fn decode(bytes: &[u8], max_bytes: usize) -> Result<Self, BrokerError> {
        valid_bound(max_bytes)?;
        if bytes.len() > max_bytes {
            return Err(BrokerError::Quota);
        }
        let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| integrity())?;
        if envelope.schema != SCHEMA
            || envelope.sha256 != checkpoint_digest(&envelope.state)?
            || bounded_encode(&envelope, max_bytes)? != bytes
        {
            return Err(integrity());
        }
        Ok(Self { envelope })
    }
}

impl ContextBroker {
    /// Bounded host-only source inventory, including retained withdrawal tombstones.
    pub fn host_source_names(&self) -> Vec<&str> {
        self.sources.keys().map(String::as_str).collect()
    }
    /// Capture only one admitted source, including withdrawal state and its freshness cap.
    /// Private evidence bytes require an atomic, integrity-checked storage owner.
    pub fn host_source_image(
        &self,
        source: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, BrokerError> {
        self.source_image(source, max_bytes, true)
    }

    /// Private source metadata/freshness row without copying its document text.
    pub fn host_source_metadata_image(
        &self,
        source: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, BrokerError> {
        self.source_image(source, max_bytes, false)
    }

    /// Bounded host inventory for a single admitted source; withdrawal yields an empty list.
    pub fn host_source_document_ids(&self, source: &str) -> Result<Vec<&str>, BrokerError> {
        if !self.sources.contains_key(source) {
            return Err(BrokerError::AccessDenied);
        }
        Ok(self
            .graph
            .sources
            .get(source)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect())
    }

    /// One canonical private document. Missing documents yield None for durable withdrawal.
    pub fn host_document_image(
        &self,
        source: &str,
        id: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, BrokerError> {
        valid_bound(max_bytes)?;
        let Some(node) = self.graph.documents.get(id) else {
            return Ok(None);
        };
        if node.document.source != source {
            return Err(BrokerError::AccessDenied);
        }
        bounded_encode(&node.document, max_bytes).map(Some)
    }

    fn source_image(
        &self,
        source: &str,
        max_bytes: usize,
        include_documents: bool,
    ) -> Result<Vec<u8>, BrokerError> {
        valid_bound(max_bytes)?;
        let record = self.sources.get(source).ok_or(BrokerError::AccessDenied)?;
        self.graph
            .sources
            .get(source)
            .into_iter()
            .flatten()
            .filter(|_| include_documents)
            .filter_map(|id| self.graph.documents.get(id))
            .try_fold(0_usize, |bytes, node| {
                bytes
                    .checked_add(node.document.text.len())
                    .filter(|total| *total <= max_bytes)
                    .ok_or(BrokerError::Quota)
            })?;
        let instant = Instant::now();
        let row = SourceRow {
            schema: "cigar.broker-source-row.v1".into(),
            domain: self.graph.domain.clone(),
            prior_epoch: self.epoch.clone(),
            captured_at_ms: unix_ms()?,
            source: SourceImage {
                source: source.into(),
                version: record.version,
                provenance: record.provenance.clone(),
                remaining_ms: record.expires.map(|expiry| {
                    u64::try_from(expiry.saturating_duration_since(instant).as_millis())
                        .unwrap_or(u64::MAX)
                }),
            },
            documents: self
                .graph
                .sources
                .get(source)
                .into_iter()
                .flatten()
                .filter(|_| include_documents)
                .filter_map(|id| {
                    self.graph
                        .documents
                        .get(id)
                        .map(|node| node.document.clone())
                })
                .collect(),
        };
        bounded_encode(&row, max_bytes)
    }

    /// Capture the global relationship/ownership envelope, excluding source text and authority.
    pub fn host_relation_image(&self, max_bytes: usize) -> Result<Vec<u8>, BrokerError> {
        valid_bound(max_bytes)?;
        bounded_encode(
            &RelationRow {
                schema: "cigar.broker-relation-row.v1".into(),
                domain: self.graph.domain.clone(),
                prior_epoch: self.epoch.clone(),
                captured_at_ms: unix_ms()?,
                graph_revision: self.graph.revision,
                edges: self.graph.edges.clone(),
                network_context: self.network_context.snapshot(),
                edge_owners: self
                    .edge_nodes
                    .iter()
                    .map(|(id, node)| (id.clone(), node.source.clone()))
                    .collect(),
            },
            max_bytes,
        )
    }

    /// Restore split metadata/document rows through the same validated fresh-epoch codec.
    pub fn from_document_images(
        domain: impl Into<String>,
        graph: GraphLimits,
        limits: BrokerLimits,
        relation: &[u8],
        headers: &BTreeMap<String, Vec<u8>>,
        documents: &BTreeMap<(String, String), Vec<u8>>,
        max_bytes: usize,
    ) -> Result<Self, BrokerError> {
        valid_bound(max_bytes)?;
        if headers.len() > limits.max_sources || documents.len() > graph.max_documents {
            return Err(BrokerError::Quota);
        }
        headers
            .values()
            .chain(documents.values())
            .try_fold(relation.len(), |total, bytes| {
                total
                    .checked_add(bytes.len())
                    .filter(|total| *total <= max_bytes)
                    .ok_or(BrokerError::Quota)
            })?;
        let mut rows = BTreeMap::new();
        for (source, bytes) in headers {
            let row: SourceRow = serde_json::from_slice(bytes).map_err(|_| integrity())?;
            if !row.documents.is_empty()
                || row.source.source != *source
                || bounded_encode(&row, max_bytes)? != *bytes
            {
                return Err(integrity());
            }
            rows.insert(source.clone(), row);
        }
        for ((source, id), bytes) in documents {
            let document: Document = serde_json::from_slice(bytes).map_err(|_| integrity())?;
            if document.source != *source
                || document.id != *id
                || bounded_encode(&document, max_bytes)? != *bytes
            {
                return Err(integrity());
            }
            rows.get_mut(source)
                .ok_or_else(integrity)?
                .documents
                .push(document);
        }
        let images = rows
            .into_iter()
            .map(|(source, row)| bounded_encode(&row, max_bytes).map(|bytes| (source, bytes)))
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        Self::from_images(domain, graph, limits, relation, &images, max_bytes)
    }

    /// Restore independently captured source rows under one verified relation envelope.
    /// Every row has its own epoch and monotonic expiry cap; old authority is never restored.
    pub fn from_images(
        domain: impl Into<String>,
        graph_limits: GraphLimits,
        limits: BrokerLimits,
        relation: &[u8],
        rows: &BTreeMap<String, Vec<u8>>,
        max_bytes: usize,
    ) -> Result<Self, BrokerError> {
        valid_bound(max_bytes)?;
        let total = rows.values().try_fold(relation.len(), |total, row| {
            total
                .checked_add(row.len())
                .filter(|total| *total <= max_bytes)
                .ok_or(BrokerError::Quota)
        })?;
        if total > max_bytes || rows.len() > limits.max_sources {
            return Err(BrokerError::Quota);
        }
        let relation_bytes = relation;
        let relation: RelationRow =
            serde_json::from_slice(relation_bytes).map_err(|_| integrity())?;
        let valid_epoch = |value: &str| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if relation.schema != "cigar.broker-relation-row.v1"
            || !valid_epoch(&relation.prior_epoch)
            || bounded_encode(&relation, max_bytes)? != relation_bytes
        {
            return Err(integrity());
        }
        let now = unix_ms()?;
        if now < relation.captured_at_ms {
            return Err(BrokerError::Stale);
        }
        let mut state = State {
            domain: relation.domain,
            prior_epoch: relation.prior_epoch,
            captured_at_ms: now,
            graph_revision: relation.graph_revision,
            sources: Vec::new(),
            documents: Vec::new(),
            edges: relation.edges,
            edge_owners: relation.edge_owners,
            network_context: (!relation.network_context.is_empty())
                .then_some(relation.network_context),
        };
        for (source, bytes) in rows {
            let mut row: SourceRow = serde_json::from_slice(bytes).map_err(|_| integrity())?;
            if row.schema != "cigar.broker-source-row.v1"
                || row.domain != state.domain
                || &row.source.source != source
                || !valid_epoch(&row.prior_epoch)
                || bounded_encode(&row, max_bytes)? != *bytes
                || row.documents.iter().any(|doc| &doc.source != source)
            {
                return Err(integrity());
            }
            let elapsed = now
                .checked_sub(row.captured_at_ms)
                .ok_or(BrokerError::Stale)?;
            row.source.remaining_ms = row
                .source
                .remaining_ms
                .map(|remaining| remaining.saturating_sub(elapsed));
            for input in &mut row.source.provenance.derived_from {
                if input.revision.epoch != row.prior_epoch {
                    return Err(integrity());
                }
                input.revision.epoch.clone_from(&state.prior_epoch);
            }
            state.sources.push(row.source);
            state.documents.extend(row.documents);
        }
        let checkpoint = BrokerCheckpoint {
            envelope: Envelope {
                schema: SCHEMA.into(),
                sha256: checkpoint_digest(&state)?,
                state,
            },
        };
        measure(&checkpoint.envelope, max_bytes)?;
        Self::from_checkpoint(domain, graph_limits, limits, &checkpoint)
    }

    /// Capture current evidence and its freshness bounds. This is an explicit in-memory
    /// checkpoint, not a durable commit; credentials and all transient authority are excluded.
    pub fn host_checkpoint(&self, max_bytes: usize) -> Result<BrokerCheckpoint, BrokerError> {
        valid_bound(max_bytes)?;
        self.graph
            .documents
            .values()
            .try_fold(0_usize, |bytes, node| {
                bytes
                    .checked_add(node.document.text.len())
                    .filter(|total| *total <= max_bytes)
                    .ok_or(BrokerError::Quota)
            })?;
        let captured_at_ms = unix_ms()?;
        let instant = Instant::now();
        let state = State {
            domain: self.graph.domain.clone(),
            prior_epoch: self.epoch.clone(),
            captured_at_ms,
            graph_revision: self.graph.revision,
            sources: self
                .sources
                .iter()
                .map(|(source, record)| SourceImage {
                    source: source.clone(),
                    version: record.version,
                    provenance: record.provenance.clone(),
                    remaining_ms: record.expires.map(|expiry| {
                        u64::try_from(expiry.saturating_duration_since(instant).as_millis())
                            .unwrap_or(u64::MAX)
                    }),
                })
                .collect(),
            documents: self
                .graph
                .documents
                .values()
                .map(|node| node.document.clone())
                .collect(),
            edges: self.graph.edges.clone(),
            edge_owners: self
                .edge_nodes
                .iter()
                .map(|(id, node)| (id.clone(), node.source.clone()))
                .collect(),
            network_context: {
                let records = self.network_context.snapshot();
                (!records.is_empty()).then_some(records)
            },
        };
        measure(&state, max_bytes)?;
        let sha256 = checkpoint_digest(&state)?;
        let checkpoint = BrokerCheckpoint {
            envelope: Envelope {
                schema: SCHEMA.into(),
                state,
                sha256,
            },
        };
        measure(&checkpoint.envelope, max_bytes)?;
        Ok(checkpoint)
    }

    /// Restore evidence into a fresh authority epoch under explicit current limits. The host
    /// must reissue grants, recompile context and obtain new reviews. Old source CAS handles
    /// remain invalid even though each source's monotonic version and lineage are preserved.
    pub fn from_checkpoint(
        domain: impl Into<String>,
        graph_limits: GraphLimits,
        limits: BrokerLimits,
        checkpoint: &BrokerCheckpoint,
    ) -> Result<Self, BrokerError> {
        let mut broker = Self::new(domain, graph_limits, limits)?;
        let state = &checkpoint.envelope.state;
        let now_ms = unix_ms()?;
        let elapsed = now_ms
            .checked_sub(state.captured_at_ms)
            .ok_or(BrokerError::Stale)?;
        if state.domain != broker.graph.domain
            || state.prior_epoch.len() != 64
            || !state
                .prior_epoch
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || state.sources.len() > limits.max_sources
            || state.documents.len() > graph_limits.max_documents
            || (state.graph_revision == 0
                && (!state.documents.is_empty() || !state.edges.is_empty()))
        {
            return Err(integrity());
        }
        let mut provenance_bytes = 0_usize;
        for saved in &state.sources {
            valid_source(&saved.source)?;
            let mut provenance = saved.provenance.clone();
            if saved.version == 0
                || broker.sources.contains_key(&saved.source)
                || !valid_label(&provenance.authority)
                || !valid_label(&provenance.upstream_revision)
                || provenance.derived_from.len() > 32
                || provenance.valid_until_ms.is_some() != saved.remaining_ms.is_some()
                || provenance
                    .valid_until_ms
                    .is_some_and(|until| until <= provenance.observed_at_ms)
            {
                return Err(integrity());
            }
            let mut seen = BTreeSet::new();
            for dependency in &mut provenance.derived_from {
                valid_source(&dependency.source)?;
                if dependency.source == saved.source
                    || !seen.insert(&dependency.source)
                    || dependency.revision.epoch != state.prior_epoch
                    || dependency.revision.version == 0
                {
                    return Err(integrity());
                }
                // Only internal evidence lineage is re-bound. No external source handle is reused.
                dependency.revision.epoch.clone_from(&broker.epoch);
            }
            let bytes = measure(&(&saved.source, &provenance), MAX_PROVENANCE_BYTES)?;
            provenance_bytes = provenance_bytes
                .checked_add(bytes)
                .ok_or(BrokerError::Quota)?;
            if provenance_bytes > limits.max_provenance_bytes {
                return Err(BrokerError::Quota);
            }
            let expires = match (provenance.valid_until_ms, saved.remaining_ms) {
                (Some(until), Some(remaining)) => {
                    let lifetime = until
                        .saturating_sub(now_ms)
                        .min(remaining.saturating_sub(elapsed));
                    Some(
                        Instant::now()
                            .checked_add(Duration::from_millis(lifetime))
                            .ok_or(BrokerError::Unavailable)?,
                    )
                }
                _ => None,
            };
            broker.sources.insert(
                saved.source.clone(),
                SourceRecord {
                    version: saved.version,
                    provenance,
                    bytes,
                    expires,
                },
            );
        }
        for record in broker.sources.values() {
            for dependency in &record.provenance.derived_from {
                if broker
                    .sources
                    .get(&dependency.source)
                    .is_none_or(|input| input.version < dependency.revision.version)
                {
                    return Err(integrity());
                }
            }
        }
        validate_lineage(&broker.sources)?;
        for document in &state.documents {
            if !broker.sources.contains_key(&document.source)
                || broker.graph.documents.contains_key(&document.id)
            {
                return Err(integrity());
            }
            broker.graph.upsert(document.clone())?;
        }
        broker.graph.restore_relationships(state.edges.clone())?;
        broker.network_context = crate::network::NetworkContextQuarantine::restore(
            1024,
            state.network_context.clone().unwrap_or_default(),
        )
        .map_err(|_| integrity())?;
        let mut relation_bytes = 0_usize;
        for (from, outgoing) in &state.edges {
            for (kind, to) in outgoing {
                // Contradictions have two stored directions but one logical ownership reference.
                if *kind == EdgeKind::Contradicts && from > to {
                    continue;
                }
                for id in [from, to] {
                    let source = state.edge_owners.get(id).ok_or_else(integrity)?;
                    if !broker.sources.contains_key(source)
                        || broker
                            .graph
                            .documents
                            .get(id)
                            .is_some_and(|doc| &doc.document.source != source)
                    {
                        return Err(integrity());
                    }
                    if let Some(node) = broker.edge_nodes.get_mut(id) {
                        node.references =
                            node.references.checked_add(1).ok_or(BrokerError::Quota)?;
                    } else {
                        let bytes = measure(&(id, source), 8192)?;
                        relation_bytes = relation_bytes
                            .checked_add(bytes)
                            .ok_or(BrokerError::Quota)?;
                        if relation_bytes > limits.max_relation_bytes {
                            return Err(BrokerError::Quota);
                        }
                        broker.edge_nodes.insert(
                            id.clone(),
                            EdgeNode {
                                source: source.clone(),
                                references: 1,
                                bytes,
                            },
                        );
                    }
                }
            }
        }
        if broker.edge_nodes.len() != state.edge_owners.len() {
            return Err(integrity());
        }
        broker.graph.revision = state.graph_revision;
        Ok(broker)
    }
}

fn validate_lineage(sources: &BTreeMap<String, SourceRecord>) -> Result<(), BrokerError> {
    // Validate even stale historical lineage without recursion or checking current validity.
    let mut remaining = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut ready = Vec::new();
    for (source, record) in sources {
        remaining.insert(source.as_str(), record.provenance.derived_from.len());
        if record.provenance.derived_from.is_empty() {
            ready.push(source.as_str());
        }
        for dependency in &record.provenance.derived_from {
            dependents
                .entry(&dependency.source)
                .or_default()
                .push(source);
        }
    }
    let mut seen = 0;
    while let Some(source) = ready.pop() {
        seen += 1;
        for dependent in dependents.get(source).into_iter().flatten() {
            let count = remaining.get_mut(dependent).ok_or_else(integrity)?;
            *count = count.checked_sub(1).ok_or_else(integrity)?;
            if *count == 0 {
                ready.push(dependent);
            }
        }
    }
    if seen != sources.len() {
        return Err(integrity());
    }
    Ok(())
}

fn valid_bound(max_bytes: usize) -> Result<(), BrokerError> {
    if max_bytes == 0 || max_bytes > MAX_BYTES {
        Err(BrokerError::InvalidInput)
    } else {
        Ok(())
    }
}

fn integrity() -> BrokerError {
    BrokerError::Context(ContextError::Integrity)
}

fn checkpoint_digest(state: &State) -> Result<String, BrokerError> {
    struct Hasher(Sha256);
    impl Write for Hasher {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut hash = Hasher(Sha256::new());
    hash.0.update(SCHEMA.as_bytes());
    hash.0.update([0]);
    {
        // Match the existing domain-separated JSON digest without retaining another full image.
        // Buffer the many small serde writes so each field does not call SHA-256 independently.
        let mut writer = BufWriter::with_capacity(16 * 1024, &mut hash);
        serde_json::to_writer(&mut writer, state).map_err(|_| integrity())?;
        writer.flush().map_err(|_| integrity())?;
    }
    Ok(hex(&hash.0.finalize()))
}

fn bounded_encode(value: &impl Serialize, limit: usize) -> Result<Vec<u8>, BrokerError> {
    let mut bytes = Vec::new();
    bounded_encode_into(value, &mut bytes, limit)?;
    Ok(bytes)
}

fn bounded_encode_into(
    value: &impl Serialize,
    bytes: &mut Vec<u8>,
    limit: usize,
) -> Result<(), BrokerError> {
    struct Writer<'a> {
        bytes: &'a mut Vec<u8>,
        limit: usize,
    }
    impl Write for Writer<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
                return Err(std::io::Error::other("checkpoint limit"));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Writer { bytes, limit };
    if serde_json::to_writer(&mut writer, value).is_err() {
        writer.bytes.clear();
        return Err(BrokerError::Quota);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
