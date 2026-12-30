//! The worker owns durability. No mutable broker reference escapes this process owner.
use crate::GraphLimits;
use crate::broker::protocol::HostCommand;
use crate::broker::{
    BrokerError, BrokerLimits, BrokerStorageOptions, ContextBroker, SourceRevision,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
mod receipts;
use receipts::{MemoryReceipts, MutationReceipt, ReceiptClock};

#[cfg(all(feature = "broker-persistence", any(unix, windows)))]
mod sqlite;

#[derive(Default)]
pub(super) struct Persistence {
    active: bool,
    last_mutation_and_index_us: u64,
    pending_delta: Option<(String, Vec<String>)>,
    pending_receipt: Option<(crate::broker::SourceDeltaIdentity, u64)>,
    memory_receipts: MemoryReceipts,
    receipt_clock: ReceiptClock,
    #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
    store: Option<sqlite::Store>,
    #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
    rows: Option<sqlite::rows::Rows>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Initialize,
    Resume,
    ReplaceSource,
    PatchSource,
    SetEdge,
    AdmitProposal,
    NetworkContextSubmit,
    NetworkContextReview,
}

/// Receipts deliberately omit command text, proposals, credentials and review content.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Event {
    operation: Operation,
    epoch: String,
    expected: BTreeMap<String, SourceRevision>,
    resulting: BTreeMap<String, SourceRevision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<MutationReceipt>,
}

impl Persistence {
    pub(super) fn compact_copy(bytes: &[u8]) -> Result<serde_json::Value, BrokerError> {
        #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
        {
            sqlite::maintenance::compact_copy(bytes)
        }
        #[cfg(not(all(feature = "broker-persistence", any(unix, windows))))]
        {
            let _ = bytes;
            Err(BrokerError::Unavailable)
        }
    }
    pub(super) fn maintenance(bytes: &[u8]) -> Result<serde_json::Value, BrokerError> {
        #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
        {
            let request = serde_json::from_slice(bytes).map_err(|_| BrokerError::InvalidInput)?;
            sqlite::maintenance::execute(request)
        }
        #[cfg(not(all(feature = "broker-persistence", any(unix, windows))))]
        {
            let _ = bytes;
            Err(BrokerError::Unavailable)
        }
    }
    pub(super) fn open(
        domain: String,
        graph: GraphLimits,
        limits: BrokerLimits,
        options: Option<BrokerStorageOptions>,
    ) -> Result<(ContextBroker, Self, bool), BrokerError> {
        if let Some(options) = options {
            #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
            {
                let (broker, store, restored) =
                    sqlite::Store::open(domain, graph, limits, options)?;
                return Ok((
                    broker,
                    Self {
                        active: true,
                        last_mutation_and_index_us: 0,
                        pending_delta: None,
                        pending_receipt: None,
                        memory_receipts: MemoryReceipts::default(),
                        receipt_clock: ReceiptClock::default(),
                        store: Some(store),
                        rows: None,
                    },
                    restored,
                ));
            }
            #[cfg(not(all(feature = "broker-persistence", any(unix, windows))))]
            {
                let _ = options;
                // Never silently downgrade a requested persistent broker to memory-only mode.
                return Err(BrokerError::Unavailable);
            }
        }
        Ok((
            ContextBroker::new(domain, graph, limits)?,
            Self::default(),
            false,
        ))
    }

    pub(super) fn open_rows(
        domain: String,
        graph: GraphLimits,
        limits: BrokerLimits,
        options: BrokerStorageOptions,
    ) -> Result<(ContextBroker, Self, bool), BrokerError> {
        #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
        {
            let (broker, rows, restored) =
                sqlite::rows::Rows::open(domain, graph, limits, options)?;
            Ok((
                broker,
                Self {
                    active: true,
                    last_mutation_and_index_us: 0,
                    pending_delta: None,
                    pending_receipt: None,
                    memory_receipts: MemoryReceipts::default(),
                    receipt_clock: ReceiptClock::default(),
                    store: None,
                    rows: Some(rows),
                },
                restored,
            ))
        }
        #[cfg(not(all(feature = "broker-persistence", any(unix, windows))))]
        {
            let _ = (domain, graph, limits, options);
            Err(BrokerError::Unavailable)
        }
    }

    pub(super) fn mode(&self) -> &'static str {
        #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
        if self.rows.is_some() {
            return "sqlite-rows.v1";
        }
        if self.active {
            "sqlite-checkpoint.v1"
        } else {
            "memory"
        }
    }

    pub(super) fn diagnostics(&self) -> serde_json::Value {
        #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
        let last_commit = self
            .rows
            .as_ref()
            .map(sqlite::rows::Rows::diagnostics)
            .unwrap_or_else(|| {
                self.store
                    .as_ref()
                    .map_or(serde_json::Value::Null, sqlite::Store::diagnostics)
            });
        #[cfg(not(all(feature = "broker-persistence", any(unix, windows))))]
        let last_commit = serde_json::Value::Null;
        serde_json::json!({"schema":"cigar.storage-diagnostics.v1",
            "mode": self.mode(),
            "mutation_and_index_us":self.last_mutation_and_index_us,
            "last_commit":last_commit})
    }

    fn lookup_receipt(
        &mut self,
        broker: &ContextBroker,
        identity: &crate::broker::SourceDeltaIdentity,
    ) -> Result<Option<MutationReceipt>, BrokerError> {
        broker.host_validate_source_delta_identity(identity)?;
        #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
        if let Some(rows) = &self.rows {
            return match rows.mutation_receipt(identity)? {
                Some(receipt) if self.receipt_clock.live(&receipt)? => Ok(Some(receipt)),
                _ => Ok(None),
            };
        }
        #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
        if let Some(store) = &self.store {
            return match store.mutation_receipt(identity)? {
                Some(receipt) if self.receipt_clock.live(&receipt)? => Ok(Some(receipt)),
                _ => Ok(None),
            };
        }
        match self.memory_receipts.get(identity)? {
            Some(receipt) if self.receipt_clock.live(&receipt)? => Ok(Some(receipt)),
            _ => Ok(None),
        }
    }

    pub(super) fn source_delta_receipt(
        &mut self,
        broker: &ContextBroker,
        identity: &crate::broker::SourceDeltaIdentity,
    ) -> Result<serde_json::Value, BrokerError> {
        Ok(match self.lookup_receipt(broker, identity)? {
            Some(receipt) => {
                serde_json::json!({"schema":"cigar.source-delta-receipt.v1","status":"admitted","receipt":receipt})
            }
            None => {
                serde_json::json!({"schema":"cigar.source-delta-receipt.v1","status":"unknown"})
            }
        })
    }

    /// Capture the exact CAS inputs before mutation. Rejected commands produce no receipt.
    pub(super) fn prepare(
        &mut self,
        broker: &ContextBroker,
        command: &HostCommand,
    ) -> Result<Option<Event>, BrokerError> {
        self.pending_receipt = None;
        if let HostCommand::PatchSourceChecked {
            identity,
            source,
            expected,
            documents,
            removed,
            provenance,
            receipt_lifetime_ms,
        } = command
        {
            if !(1..=receipts::MAX_LIFETIME_MS).contains(receipt_lifetime_ms) {
                return Err(BrokerError::InvalidInput);
            }
            broker.host_validate_source_delta_identity(identity)?;
            let actual = broker.host_source_delta_identity(
                source,
                expected,
                documents,
                removed,
                provenance,
                &identity.nonce,
            )?;
            if actual != *identity {
                return Err(BrokerError::Conflict);
            }
            if self.lookup_receipt(broker, identity)?.is_some() {
                return Err(BrokerError::Conflict);
            }
            if !self.active {
                self.memory_receipts.reserve()?;
            }
            self.pending_receipt = Some((identity.clone(), *receipt_lifetime_ms));
        }
        self.pending_delta = match command {
            HostCommand::PatchSourceChecked {
                source,
                documents,
                removed,
                ..
            }
            | HostCommand::PatchSource {
                source,
                documents,
                removed,
                ..
            } => Some((
                source.clone(),
                documents
                    .iter()
                    .map(|document| document.id.clone())
                    .chain(removed.iter().cloned())
                    .collect(),
            )),
            _ => None,
        };
        if !self.active && self.pending_receipt.is_none() {
            return Ok(None);
        }
        let (operation, expected) = match command {
            HostCommand::ReplaceSource {
                source, expected, ..
            }
            | HostCommand::NetworkContextInstallSource {
                source, expected, ..
            } => (
                Operation::ReplaceSource,
                BTreeMap::from([(source.clone(), expected.clone())]),
            ),
            HostCommand::PatchSourceChecked {
                source, expected, ..
            }
            | HostCommand::PatchSource {
                source, expected, ..
            } => (
                Operation::PatchSource,
                BTreeMap::from([(source.clone(), expected.clone())]),
            ),
            HostCommand::SetEdge { expected, .. } => (Operation::SetEdge, expected.clone()),
            HostCommand::CommitSourceReplace { transaction } => {
                let (source, expected, _) = broker.host_staged_source(transaction)?;
                (
                    Operation::ReplaceSource,
                    BTreeMap::from([(source.into(), expected.clone())]),
                )
            }
            HostCommand::AdmitProposal { proposal_id, .. } => {
                let (source, expected, _) = broker.host_proposal(proposal_id)?;
                (
                    Operation::AdmitProposal,
                    BTreeMap::from([(source.into(), expected.clone())]),
                )
            }
            HostCommand::NetworkContextSubmit { .. } => {
                (Operation::NetworkContextSubmit, BTreeMap::new())
            }
            HostCommand::NetworkContextReview { .. } => {
                (Operation::NetworkContextReview, BTreeMap::new())
            }
            _ => return Ok(None),
        };
        Ok(Some(Event {
            operation,
            epoch: broker.epoch().into(),
            expected,
            resulting: BTreeMap::new(),
            receipt: None,
        }))
    }

    /// Any failure here follows an in-memory mutation and must terminate the owner without a
    /// success or definite-failure reply. A commit may have reached storage before an I/O error.
    pub(super) fn commit(
        &mut self,
        broker: &ContextBroker,
        mut event: Event,
        mutation_and_index_us: u64,
    ) -> Result<(), BrokerError> {
        for source in event.expected.keys() {
            event
                .resulting
                .insert(source.clone(), broker.host_source_revision(source)?);
        }
        if let Some((identity, lifetime_ms)) = self.pending_receipt.take() {
            let recorded_at_ms = receipts::now_ms()?;
            let admitted_revision = event
                .resulting
                .values()
                .next()
                .ok_or(BrokerError::Context(crate::ContextError::Integrity))?
                .clone();
            event.receipt = Some(MutationReceipt {
                identity,
                admitted_revision,
                recorded_at_ms,
                expires_at_ms: recorded_at_ms
                    .checked_add(lifetime_ms)
                    .ok_or(BrokerError::Quota)?,
            });
            self.receipt_clock.remember(
                event.receipt.as_ref().ok_or(BrokerError::Unavailable)?,
                lifetime_ms,
            )?;
        }
        #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
        if let Some(rows) = &mut self.rows {
            rows.commit_delta(broker, &event, self.pending_delta.as_ref())?;
            self.last_mutation_and_index_us = mutation_and_index_us;
            return Ok(());
        }
        #[cfg(all(feature = "broker-persistence", any(unix, windows)))]
        if let Some(store) = &mut self.store {
            store.commit(broker, &event)?;
            self.last_mutation_and_index_us = mutation_and_index_us;
            return Ok(());
        }
        let _ = mutation_and_index_us;
        if !self.active
            && let Some(receipt) = event.receipt
        {
            self.memory_receipts.insert(receipt)?;
            return Ok(());
        }
        Err(BrokerError::Unavailable)
    }
}
