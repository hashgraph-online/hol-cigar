//! Content-bound identities for explicit host mutation reconciliation.
use super::*;
use serde::{Deserialize, Serialize};

/// Opaque host-only key bound to normalized delta intent and broker domain.
/// It is not admission authority; applying the delta still requires exact source CAS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceDeltaIdentity {
    /// Domain-separated digest of domain, operation, nonce and payload digest.
    pub request_key: String,
    /// Caller-generated 256-bit hexadecimal nonce; never a broker credential.
    pub nonce: String,
    /// SHA-256 of normalized operation, source precondition, documents and provenance.
    pub payload_sha256: String,
}

#[derive(Serialize)]
struct Intent<'a> {
    operation: &'static str,
    domain: &'a str,
    source: &'a str,
    expected: &'a SourceRevision,
    documents: BTreeMap<&'a str, &'a Document>,
    removed: BTreeSet<&'a str>,
    provenance: SourceProvenance,
}

impl ContextBroker {
    /// Identify an exact delta without admitting evidence; ordering is normalized by ID.
    /// Duplicate/disjointness and provenance/precondition checks match mutation semantics.
    pub fn host_source_delta_identity(
        &self,
        source: &str,
        expected: &SourceRevision,
        documents: &[Document],
        removed: &[String],
        provenance: &SourceProvenance,
        nonce: &str,
    ) -> Result<SourceDeltaIdentity, BrokerError> {
        valid_source(source)?;
        if !valid_hex(nonce) {
            return Err(BrokerError::InvalidInput);
        }
        if self.revision(source) != *expected {
            return Err(BrokerError::Conflict);
        }
        self.validate_provenance(source, provenance)?;
        let mut upserts = BTreeMap::new();
        let mut deletions = BTreeSet::new();
        for document in documents {
            if document.source != source
                || !valid_document_id(&document.id)
                || upserts.insert(document.id.as_str(), document).is_some()
            {
                return Err(BrokerError::InvalidInput);
            }
        }
        for id in removed {
            if !valid_document_id(id)
                || upserts.contains_key(id.as_str())
                || !deletions.insert(id.as_str())
            {
                return Err(BrokerError::InvalidInput);
            }
        }
        let mut provenance = provenance.clone();
        provenance
            .derived_from
            .sort_by(|left, right| left.source.cmp(&right.source));
        let intent = Intent {
            operation: "patch_source.v1",
            domain: &self.graph.domain,
            source,
            expected,
            documents: upserts,
            removed: deletions,
            provenance,
        };
        measure(&intent, protocol::MAX_HOST_FRAME)?;
        let bytes = serde_json::to_vec(&intent).map_err(|_| BrokerError::InvalidInput)?;
        let payload_sha256 = hex_digest(b"cigar.source-delta-intent.v1\0", &bytes);
        Ok(SourceDeltaIdentity {
            request_key: self.delta_request_key(nonce, &payload_sha256)?,
            nonce: nonce.into(),
            payload_sha256,
        })
    }

    /// Validate a content-bound key without inferring or repeating the mutation.
    pub fn host_validate_source_delta_identity(
        &self,
        identity: &SourceDeltaIdentity,
    ) -> Result<(), BrokerError> {
        if !valid_hex(&identity.nonce)
            || !valid_hex(&identity.payload_sha256)
            || !valid_hex(&identity.request_key)
            || self.delta_request_key(&identity.nonce, &identity.payload_sha256)?
                != identity.request_key
        {
            return Err(BrokerError::InvalidInput);
        }
        Ok(())
    }

    fn delta_request_key(&self, nonce: &str, payload: &str) -> Result<String, BrokerError> {
        let bytes = serde_json::to_vec(&(&self.graph.domain, "patch_source.v1", nonce, payload))
            .map_err(|_| BrokerError::InvalidInput)?;
        Ok(hex_digest(b"cigar.source-delta-request-key.v1\0", &bytes))
    }
}

fn valid_document_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|byte| byte.is_ascii_graphic())
}
fn valid_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn hex_digest(domain: &[u8], bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::broker::tests::{broker, provenance};

    #[test]
    fn normalized_intent_binds_content_precondition_nonce_domain_and_operation() {
        let broker = broker();
        let expected = broker.host_source_revision("docs").unwrap();
        let a = Document::new("a", "docs", "one");
        let b = Document::new("b", "docs", "two");
        let nonce = "01".repeat(32);
        let first = broker
            .host_source_delta_identity(
                "docs",
                &expected,
                &[a.clone(), b.clone()],
                &[],
                &provenance("one"),
                &nonce,
            )
            .unwrap();
        let reordered = broker
            .host_source_delta_identity(
                "docs",
                &expected,
                &[b.clone(), a.clone()],
                &[],
                &provenance("one"),
                &nonce,
            )
            .unwrap();
        assert_eq!(first, reordered);
        let changed = broker
            .host_source_delta_identity(
                "docs",
                &expected,
                &[a.clone(), Document::new("b", "docs", "changed")],
                &[],
                &provenance("one"),
                &nonce,
            )
            .unwrap();
        assert_ne!(first.payload_sha256, changed.payload_sha256);
        assert_ne!(first.request_key, changed.request_key);
        let another_nonce = broker
            .host_source_delta_identity(
                "docs",
                &expected,
                &[a.clone(), b],
                &[],
                &provenance("one"),
                &"02".repeat(32),
            )
            .unwrap();
        assert_eq!(first.payload_sha256, another_nonce.payload_sha256);
        assert_ne!(first.request_key, another_nonce.request_key);
        let other = ContextBroker::new(
            "different-domain",
            GraphLimits::default(),
            BrokerLimits::default(),
        )
        .unwrap();
        assert!(other.host_validate_source_delta_identity(&first).is_err());
        let substituted = SourceDeltaIdentity {
            payload_sha256: changed.payload_sha256,
            ..first.clone()
        };
        assert!(
            broker
                .host_validate_source_delta_identity(&substituted)
                .is_err()
        );
        assert!(
            broker
                .host_source_delta_identity(
                    "docs",
                    &expected,
                    &[a.clone(), a.clone()],
                    &[],
                    &provenance("one"),
                    &nonce
                )
                .is_err()
        );
        assert!(
            broker
                .host_source_delta_identity(
                    "docs",
                    &expected,
                    &[a],
                    &["a".into()],
                    &provenance("one"),
                    &nonce
                )
                .is_err()
        );
        let mut stale = expected;
        stale.version += 1;
        assert!(matches!(
            broker.host_source_delta_identity("docs", &stale, &[], &[], &provenance("one"), &nonce),
            Err(BrokerError::Conflict)
        ));
    }
}
