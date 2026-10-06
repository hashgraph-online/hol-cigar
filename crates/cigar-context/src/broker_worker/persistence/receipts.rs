//! Fixed-size, content-free proof. Missing/expired/pruned proof is always unknown.
use super::*;
use cigar_context::broker::SourceDeltaIdentity;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_MEMORY_RECEIPTS: usize = 256;
pub(super) const MAX_LIFETIME_MS: u64 = 300_000;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MutationReceipt {
    pub identity: SourceDeltaIdentity,
    pub admitted_revision: SourceRevision,
    pub recorded_at_ms: u64,
    pub expires_at_ms: u64,
}

impl MutationReceipt {
    pub(super) fn validate(&self) -> Result<(), BrokerError> {
        if self.expires_at_ms <= self.recorded_at_ms
            || self.expires_at_ms - self.recorded_at_ms > MAX_LIFETIME_MS
            || !valid_hex(&self.identity.request_key)
            || !valid_hex(&self.identity.nonce)
            || !valid_hex(&self.identity.payload_sha256)
            || !valid_hex(&self.admitted_revision.epoch)
        {
            return Err(BrokerError::Context(cigar_context::ContextError::Integrity));
        }
        Ok(())
    }
    pub(super) fn live_at(&self, now: u64) -> bool {
        self.recorded_at_ms <= now && now < self.expires_at_ms
    }
}

#[derive(Default)]
pub(super) struct MemoryReceipts {
    entries: BTreeMap<String, (MutationReceipt, Instant)>,
}

/// Metadata-only monotonic caps. A live owner's wall-clock changes cannot renew proof.
pub(super) struct ReceiptClock {
    born: Instant,
    born_wall: Option<u64>,
    deadlines: BTreeMap<String, (u64, u64, Instant)>,
}
impl Default for ReceiptClock {
    fn default() -> Self {
        Self {
            born: Instant::now(),
            born_wall: now_ms().ok(),
            deadlines: BTreeMap::new(),
        }
    }
}
impl ReceiptClock {
    pub(super) fn remember(
        &mut self,
        receipt: &MutationReceipt,
        lifetime_ms: u64,
    ) -> Result<(), BrokerError> {
        let now = Instant::now();
        self.deadlines.retain(|_, (_, _, expiry)| *expiry > now);
        if self.deadlines.len() >= 4096 {
            let oldest = self
                .deadlines
                .iter()
                .min_by_key(|(_, (_, _, expiry))| *expiry)
                .map(|(key, _)| key.clone());
            if let Some(key) = oldest {
                self.deadlines.remove(&key);
            }
        }
        let expiry = now
            .checked_add(Duration::from_millis(lifetime_ms))
            .ok_or(BrokerError::Quota)?;
        self.deadlines.insert(
            receipt.identity.request_key.clone(),
            (receipt.recorded_at_ms, receipt.expires_at_ms, expiry),
        );
        Ok(())
    }
    pub(super) fn live(&mut self, receipt: &MutationReceipt) -> Result<bool, BrokerError> {
        if !receipt.live_at(now_ms()?) {
            return Ok(false);
        }
        if let Some((recorded, expires, deadline)) =
            self.deadlines.get(&receipt.identity.request_key)
        {
            return Ok(*recorded == receipt.recorded_at_ms
                && *expires == receipt.expires_at_ms
                && Instant::now() < *deadline);
        }
        let Some(born_wall) = self.born_wall else {
            return Ok(false);
        };
        // An evicted current-owner clock is unknown; do not reconstruct a renewed lifetime.
        if receipt.recorded_at_ms > born_wall || receipt.expires_at_ms <= born_wall {
            return Ok(false);
        }
        let Some(expiry) = self
            .born
            .checked_add(Duration::from_millis(receipt.expires_at_ms - born_wall))
        else {
            return Ok(false);
        };
        Ok(Instant::now() < expiry)
    }
}
impl MemoryReceipts {
    fn prune(&mut self) {
        let now = Instant::now();
        self.entries.retain(|_, (_, expiry)| *expiry > now);
    }
    pub(super) fn reserve(&mut self) -> Result<(), BrokerError> {
        self.prune();
        if self.entries.len() >= MAX_MEMORY_RECEIPTS {
            return Err(BrokerError::Quota);
        }
        Ok(())
    }
    pub(super) fn get(
        &mut self,
        identity: &SourceDeltaIdentity,
    ) -> Result<Option<MutationReceipt>, BrokerError> {
        self.prune();
        let Some((receipt, _)) = self.entries.get(&identity.request_key) else {
            return Ok(None);
        };
        if receipt.identity != *identity {
            return Err(BrokerError::Conflict);
        }
        Ok(receipt.live_at(now_ms()?).then(|| receipt.clone()))
    }
    pub(super) fn insert(&mut self, receipt: MutationReceipt) -> Result<(), BrokerError> {
        receipt.validate()?;
        let now = now_ms()?;
        if receipt.live_at(now) {
            let expiry = Instant::now()
                .checked_add(Duration::from_millis(receipt.expires_at_ms - now))
                .ok_or(BrokerError::Quota)?;
            self.entries
                .insert(receipt.identity.request_key.clone(), (receipt, expiry));
        }
        Ok(())
    }
}

pub(super) fn now_ms() -> Result<u64, BrokerError> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| BrokerError::Unavailable)?
            .as_millis(),
    )
    .map_err(|_| BrokerError::Unavailable)
}
fn valid_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn memory_receipts_reject_pressure_and_expired_or_rolled_back_time_is_unknown() {
        let now = now_ms().unwrap();
        let mut memory = MemoryReceipts::default();
        for index in 0..MAX_MEMORY_RECEIPTS {
            memory.reserve().unwrap();
            memory
                .insert(MutationReceipt {
                    identity: SourceDeltaIdentity {
                        request_key: format!("{index:064x}"),
                        nonce: "01".repeat(32),
                        payload_sha256: "02".repeat(32),
                    },
                    admitted_revision: SourceRevision {
                        epoch: "03".repeat(32),
                        version: 1,
                    },
                    recorded_at_ms: now,
                    expires_at_ms: now + MAX_LIFETIME_MS,
                })
                .unwrap();
        }
        assert!(matches!(memory.reserve(), Err(BrokerError::Quota)));
        let (receipt, expiry) = memory.entries.values_mut().next().unwrap();
        assert!(!receipt.live_at(now - 1));
        assert!(!receipt.live_at(receipt.expires_at_ms));
        let identity = receipt.identity.clone();
        *expiry = Instant::now();
        assert!(memory.get(&identity).unwrap().is_none());
        memory.reserve().unwrap();
    }

    #[test]
    fn current_owner_monotonic_cap_cannot_be_renewed_by_a_live_wall_timestamp() {
        let now = now_ms().unwrap();
        let receipt = MutationReceipt {
            identity: SourceDeltaIdentity {
                request_key: "01".repeat(32),
                nonce: "02".repeat(32),
                payload_sha256: "03".repeat(32),
            },
            admitted_revision: SourceRevision {
                epoch: "04".repeat(32),
                version: 1,
            },
            recorded_at_ms: now,
            expires_at_ms: now + 300_000,
        };
        let mut clock = ReceiptClock::default();
        clock.remember(&receipt, 300_000).unwrap();
        assert!(clock.live(&receipt).unwrap());
        clock
            .deadlines
            .get_mut(&receipt.identity.request_key)
            .unwrap()
            .2 = Instant::now();
        assert!(receipt.live_at(now_ms().unwrap()));
        assert!(!clock.live(&receipt).unwrap());
        clock.deadlines.clear();
        clock.born_wall = Some(now.saturating_sub(1));
        assert!(!clock.live(&receipt).unwrap());
    }
}
