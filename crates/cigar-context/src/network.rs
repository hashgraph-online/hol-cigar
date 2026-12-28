//! Opaque Agent Network context proposals for the local CIGAR authority.
//!
//! CIGAR receives package metadata and ciphertext only. Decryption belongs to
//! the Guard endpoint that owns the MLS keys. This quarantine state machine
//! lets the host review provenance and disclosure metadata without ever
//! treating the Network broker as a source of admitted evidence.

#![allow(missing_docs)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const NETWORK_CONTEXT_PACKAGE_SCHEMA_V1: &str = "guard-agent-network-context-package/v1";

/// Bind reviewed evidence in document ID order without the recipient's local source locator.
pub fn network_context_source_digest(
    documents: &[crate::Document],
) -> Result<String, crate::ContextError> {
    let mut exact: Vec<_> = documents
        .iter()
        .map(|document| (&document.id, &document.text, document.start_line))
        .collect();
    exact.sort_unstable_by_key(|(id, _, _)| *id);
    if exact
        .windows(2)
        .any(|pair| matches!(pair, [left, right] if left.0 == right.0))
    {
        return Err(crate::ContextError::InvalidInput);
    }
    crate::digest("guard-agent-network-context-source/v1", &exact)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedNetworkContextPackage {
    pub schema_version: String,
    pub package_id: String,
    pub network_id: String,
    pub source_digest: String,
    pub revision: u64,
    pub disclosure_class: String,
    pub expires_at: String,
    pub ciphertext: String,
    pub provenance_signature: String,
}

impl EncryptedNetworkContextPackage {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.validate_shape()? <= time::OffsetDateTime::now_utc() {
            return Err("invalid_network_context_package");
        }
        Ok(())
    }

    fn validate_shape(&self) -> Result<time::OffsetDateTime, &'static str> {
        if self.schema_version != NETWORK_CONTEXT_PACKAGE_SCHEMA_V1
            || !bounded_token(&self.package_id, 128)
            || self.network_id.is_empty()
            || self.source_digest.len() != 64
            || !self
                .source_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || !bounded_token(&self.network_id, 128)
            || !bounded_token(&self.disclosure_class, 64)
            || self.ciphertext.len() > 96 * 1024
            || !bounded_base64url(&self.ciphertext, 96 * 1024)
            || self.provenance_signature.len() > 4096
            || !bounded_base64url(&self.provenance_signature, 4096)
        {
            return Err("invalid_network_context_package");
        }
        self.expiry()
    }

    pub(crate) fn expiry(&self) -> Result<time::OffsetDateTime, &'static str> {
        time::OffsetDateTime::parse(
            &self.expires_at,
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|_| "invalid_network_context_package")
    }
}

fn bounded_token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'_' | b'-'))
}

fn bounded_base64url(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'='))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkContextReview {
    Quarantined,
    Admitted,
    Rejected,
    Reported { reason: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkContextReviewRecord {
    pub package: EncryptedNetworkContextPackage,
    pub review: NetworkContextReview,
}

pub struct NetworkContextQuarantine {
    max_entries: usize,
    entries: BTreeMap<String, NetworkContextReviewRecord>,
}

impl NetworkContextQuarantine {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, 4096),
            entries: BTreeMap::new(),
        }
    }

    pub fn submit(&mut self, package: EncryptedNetworkContextPackage) -> Result<(), &'static str> {
        if let Some(record) = self.entries.get(&package.package_id) {
            return if record.package == package {
                Ok(())
            } else {
                Err("network_context_package_conflict")
            };
        }
        package.validate()?;
        let now = time::OffsetDateTime::now_utc();
        self.entries
            .retain(|_, record| record.package.expiry().is_ok_and(|expiry| expiry > now));
        if self.entries.len() >= self.max_entries {
            return Err("network_context_quota");
        }
        let package_id = package.package_id.clone();
        self.entries.insert(
            package_id,
            NetworkContextReviewRecord {
                package,
                review: NetworkContextReview::Quarantined,
            },
        );
        Ok(())
    }

    pub fn admit(&mut self, package_id: &str) -> Result<(), &'static str> {
        self.transition(package_id, NetworkContextReview::Admitted)
    }

    pub fn reject(&mut self, package_id: &str) -> Result<(), &'static str> {
        self.transition(package_id, NetworkContextReview::Rejected)
    }

    pub fn report(&mut self, package_id: &str, reason: &str) -> Result<(), &'static str> {
        let reason = reason.trim();
        if reason.is_empty() || reason.len() > 256 || !reason.is_ascii() {
            return Err("invalid_network_context_reason");
        }
        self.transition(
            package_id,
            NetworkContextReview::Reported {
                reason: reason.to_owned(),
            },
        )
    }

    pub fn get(&self, package_id: &str) -> Option<&NetworkContextReviewRecord> {
        self.entries.get(package_id)
    }

    pub fn snapshot(&self) -> Vec<NetworkContextReviewRecord> {
        self.entries.values().cloned().collect()
    }

    pub fn restore(
        max_entries: usize,
        records: Vec<NetworkContextReviewRecord>,
    ) -> Result<Self, &'static str> {
        let mut quarantine = Self::new(max_entries);
        for record in records {
            record.package.validate_shape()?;
            if quarantine.entries.len() >= quarantine.max_entries
                || quarantine
                    .entries
                    .insert(record.package.package_id.clone(), record)
                    .is_some()
            {
                return Err("network_context_restore_invalid");
            }
        }
        Ok(quarantine)
    }

    fn transition(
        &mut self,
        package_id: &str,
        review: NetworkContextReview,
    ) -> Result<(), &'static str> {
        let record = self
            .entries
            .get_mut(package_id)
            .ok_or("network_context_not_found")?;
        if !matches!(record.review, NetworkContextReview::Quarantined) {
            return Err("network_context_terminal");
        }
        if matches!(review, NetworkContextReview::Admitted) {
            record.package.validate()?;
        }
        record.review = review;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn package(id: &str) -> EncryptedNetworkContextPackage {
        EncryptedNetworkContextPackage {
            schema_version: NETWORK_CONTEXT_PACKAGE_SCHEMA_V1.into(),
            package_id: id.into(),
            network_id: "network-1".into(),
            source_digest: "a".repeat(64),
            revision: 1,
            disclosure_class: "summary".into(),
            expires_at: "2099-01-01T00:00:00Z".into(),
            ciphertext: "opaque-ciphertext".into(),
            provenance_signature: "signature".into(),
        }
    }

    #[test]
    fn quarantine_admit_reject_report_are_terminal_and_content_free() {
        let mut quarantine = NetworkContextQuarantine::new(4);
        quarantine.submit(package("p1")).unwrap();
        quarantine.admit("p1").unwrap();
        assert_eq!(
            quarantine.report("p1", "late_report"),
            Err("network_context_terminal")
        );
        assert!(
            serde_json::to_string(quarantine.get("p1").unwrap())
                .unwrap()
                .contains("ciphertext")
        );
        assert!(
            !serde_json::to_string(quarantine.get("p1").unwrap())
                .unwrap()
                .contains("plaintext")
        );
    }

    #[test]
    fn invalid_package_and_unbounded_reason_are_rejected() {
        let mut quarantine = NetworkContextQuarantine::new(1);
        let mut invalid = package("p1");
        invalid.source_digest = "Z".repeat(64);
        assert_eq!(
            quarantine.submit(invalid),
            Err("invalid_network_context_package")
        );
        quarantine.submit(package("p1")).unwrap();
        assert_eq!(
            quarantine.report("p1", &"x".repeat(257)),
            Err("invalid_network_context_reason")
        );
    }

    #[test]
    fn snapshot_restore_preserves_terminal_review_without_plaintext() {
        let mut quarantine = NetworkContextQuarantine::new(4);
        quarantine.submit(package("p1")).unwrap();
        quarantine.report("p1", "provenance_mismatch").unwrap();
        let mut restored = NetworkContextQuarantine::restore(4, quarantine.snapshot()).unwrap();
        assert_eq!(
            restored.get("p1").unwrap().review,
            NetworkContextReview::Reported {
                reason: "provenance_mismatch".into()
            }
        );
        assert!(restored.admit("p1").is_err());
    }

    #[test]
    fn only_the_same_package_can_reuse_a_quarantine_receipt() {
        let mut quarantine = NetworkContextQuarantine::new(1);
        let original = package("p1");
        quarantine.submit(original.clone()).unwrap();
        quarantine.reject("p1").unwrap();
        quarantine.submit(original.clone()).unwrap();
        let mut changed = original.clone();
        changed.ciphertext = "other-ciphertext".into();
        assert_eq!(
            quarantine.submit(changed),
            Err("network_context_package_conflict")
        );
        let receipt = quarantine.get("p1").unwrap();
        assert_eq!(receipt.package, original);
        assert_eq!(receipt.review, NetworkContextReview::Rejected);
    }

    #[test]
    fn expired_checkpoint_records_do_not_block_recovery_or_new_package_admission() {
        let mut expired = package("expired");
        expired.expires_at = "2000-01-01T00:00:00Z".into();
        let mut quarantine = NetworkContextQuarantine::restore(
            1,
            vec![NetworkContextReviewRecord {
                package: expired.clone(),
                review: NetworkContextReview::Quarantined,
            }],
        )
        .unwrap();
        assert!(quarantine.admit("expired").is_err());
        assert!(quarantine.submit(expired.clone()).is_ok());
        assert!(quarantine.reject("expired").is_ok());
        assert_eq!(
            quarantine.get("expired").unwrap().review,
            NetworkContextReview::Rejected
        );
        expired.package_id = "new-expired".into();
        assert!(quarantine.submit(expired).is_err());
        quarantine.submit(package("current")).unwrap();
        assert!(quarantine.get("expired").is_none());
        assert!(quarantine.get("current").is_some());
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn package_validation_rejects_each_untrusted_boundary() {
        let cases: &[(&str, fn(&mut EncryptedNetworkContextPackage))] = &[
            ("schema", |value: &mut EncryptedNetworkContextPackage| {
                value.schema_version = "other".into()
            }),
            (
                "package_id",
                |value: &mut EncryptedNetworkContextPackage| value.package_id = "bad id".into(),
            ),
            (
                "network_id",
                |value: &mut EncryptedNetworkContextPackage| value.network_id = "bad id".into(),
            ),
            (
                "source_length",
                |value: &mut EncryptedNetworkContextPackage| value.source_digest = "a".repeat(63),
            ),
            (
                "source_alphabet",
                |value: &mut EncryptedNetworkContextPackage| value.source_digest = "A".repeat(64),
            ),
            (
                "disclosure",
                |value: &mut EncryptedNetworkContextPackage| {
                    value.disclosure_class = "bad class".into()
                },
            ),
            ("expiry", |value: &mut EncryptedNetworkContextPackage| {
                value.expires_at = "not-a-time".into()
            }),
            (
                "ciphertext_empty",
                |value: &mut EncryptedNetworkContextPackage| value.ciphertext.clear(),
            ),
            (
                "ciphertext_alphabet",
                |value: &mut EncryptedNetworkContextPackage| value.ciphertext = "not opaque".into(),
            ),
            (
                "signature_empty",
                |value: &mut EncryptedNetworkContextPackage| value.provenance_signature.clear(),
            ),
            (
                "signature_alphabet",
                |value: &mut EncryptedNetworkContextPackage| {
                    value.provenance_signature = "not signed".into()
                },
            ),
        ];
        for (name, mutate) in cases {
            let mut value = package("p1");
            mutate(&mut value);
            assert_eq!(
                value.validate(),
                Err("invalid_network_context_package"),
                "{name}"
            );
        }

        let mut value = package(&"p".repeat(129));
        assert_eq!(value.validate(), Err("invalid_network_context_package"));
        value = package("p1");
        value.ciphertext = "a".repeat(96 * 1024 + 1);
        assert_eq!(value.validate(), Err("invalid_network_context_package"));
        value = package("p1");
        value.provenance_signature = "a".repeat(4097);
        assert_eq!(value.validate(), Err("invalid_network_context_package"));
        value = package("p1");
        value.expires_at = "2000-01-01T00:00:00Z".into();
        assert_eq!(value.validate(), Err("invalid_network_context_package"));
    }

    #[test]
    fn quarantine_bounds_duplicates_transitions_and_restore_inputs() {
        let mut quarantine = NetworkContextQuarantine::new(0);
        quarantine.submit(package("p1")).unwrap();
        assert_eq!(quarantine.submit(package("p1")), Ok(()));
        assert_eq!(
            quarantine.submit(package("p2")),
            Err("network_context_quota")
        );
        assert_eq!(
            quarantine.admit("missing"),
            Err("network_context_not_found")
        );
        assert_eq!(quarantine.reject("p1"), Ok(()));
        assert_eq!(quarantine.reject("p1"), Err("network_context_terminal"));
        assert_eq!(
            quarantine.report("p1", ""),
            Err("invalid_network_context_reason")
        );
        assert_eq!(
            quarantine.report("p1", &"x".repeat(257)),
            Err("invalid_network_context_reason")
        );
        assert_eq!(
            quarantine.report("p1", "é"),
            Err("invalid_network_context_reason")
        );

        let mut pending = NetworkContextQuarantine::new(2);
        pending.submit(package("p1")).unwrap();
        pending.submit(package("p2")).unwrap();
        assert_eq!(pending.reject("p1"), Ok(()));
        assert_eq!(pending.report("p2", "review"), Ok(()));
        let snapshot = pending.snapshot();
        assert_eq!(snapshot.len(), 2);
        assert!(matches!(
            NetworkContextQuarantine::restore(1, snapshot.clone()),
            Err("network_context_restore_invalid")
        ));
        let mut duplicate = snapshot;
        duplicate.push(duplicate.first().cloned().unwrap());
        assert!(matches!(
            NetworkContextQuarantine::restore(4, duplicate),
            Err("network_context_restore_invalid")
        ));
        let mut invalid = vec![NetworkContextReviewRecord {
            package: package("invalid"),
            review: NetworkContextReview::Quarantined,
        }];
        invalid.first_mut().unwrap().package.expires_at = "not-a-time".into();
        assert!(matches!(
            NetworkContextQuarantine::restore(4, invalid),
            Err("invalid_network_context_package")
        ));
    }
}
