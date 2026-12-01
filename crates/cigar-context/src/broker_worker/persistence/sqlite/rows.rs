//! Opt-in source-row evidence store. Text serialization is limited to affected sources.
//! Receipt/root hashes detect inconsistent bytes, not privileged whole-store replacement.
use super::*;

const ROW_META: &str = "CREATE TABLE row_meta (id INTEGER PRIMARY KEY CHECK(id=1), sequence INTEGER NOT NULL, anchor_sequence INTEGER NOT NULL, anchor_digest TEXT NOT NULL, head_digest TEXT NOT NULL, root_digest TEXT NOT NULL, relation BLOB NOT NULL) STRICT";
const SOURCE_ROWS: &str = "CREATE TABLE source_rows (source TEXT PRIMARY KEY, digest TEXT NOT NULL, evidence BLOB NOT NULL) STRICT";
const DOCUMENT_ROWS: &str = "CREATE TABLE document_rows (source TEXT NOT NULL, id TEXT NOT NULL, digest TEXT NOT NULL, evidence BLOB NOT NULL, PRIMARY KEY(source,id)) STRICT";
const ROW_JOURNAL: &str = "CREATE TABLE row_journal (sequence INTEGER PRIMARY KEY, previous TEXT NOT NULL, digest TEXT NOT NULL, root_digest TEXT NOT NULL, event BLOB NOT NULL) STRICT";

type DocumentKey = (String, String);
type RowDigest = (String, usize);
type DocumentUpdates = BTreeMap<DocumentKey, Option<(RowDigest, Vec<u8>)>>;

pub(crate) struct Rows {
    connection: Connection,
    path: PrivatePath,
    options: BrokerStorageOptions,
    sequence: i64,
    anchor_sequence: i64,
    anchor: String,
    head: String,
    // Content-free hashes and lengths bound transient retention; source text stays in SQLite.
    sources: BTreeMap<String, (String, usize)>,
    documents: BTreeMap<DocumentKey, RowDigest>,
    last_commit: Option<serde_json::Value>,
}

impl Rows {
    #[cfg(windows)]
    pub(super) fn retained_hash_file(&self) -> Result<std::fs::File, BrokerError> {
        self.path.retained_hash_file()
    }
    pub(super) fn offline_connection_ref(&self) -> &Connection {
        &self.connection
    }
    pub(crate) fn mutation_receipt(
        &self,
        identity: &cigar_context::broker::SourceDeltaIdentity,
    ) -> Result<Option<super::super::MutationReceipt>, BrokerError> {
        self.path.verify(&self.options)?;
        journal_receipt(
            &self.connection,
            "SELECT event FROM row_journal ORDER BY sequence DESC",
            self.options.max_journal_records,
            identity,
        )
    }
    pub(super) fn database(&self) -> &std::path::Path {
        &self.path.database
    }
    pub(super) fn verify_path(&self) -> Result<(), BrokerError> {
        self.path.verify(&self.options)
    }
    pub(super) fn offline(
        domain: String,
        graph: GraphLimits,
        limits: BrokerLimits,
        options: BrokerStorageOptions,
    ) -> Result<(ContextBroker, Self), BrokerError> {
        let (connection, path) = offline_connection(&options)?;
        schema(&connection)?;
        let mut store = Self {
            connection,
            path,
            options,
            sequence: 0,
            anchor_sequence: 0,
            anchor: ZERO.into(),
            head: ZERO.into(),
            sources: BTreeMap::new(),
            documents: BTreeMap::new(),
            last_commit: None,
        };
        let broker = store.load(domain, graph, limits)?;
        Ok((broker, store))
    }
    pub(crate) fn open(
        domain: String,
        graph: GraphLimits,
        limits: BrokerLimits,
        options: BrokerStorageOptions,
    ) -> Result<(ContextBroker, Self, bool), BrokerError> {
        Self::open_seeded(domain, graph, limits, options, None)
    }

    pub(super) fn open_seeded(
        domain: String,
        graph: GraphLimits,
        limits: BrokerLimits,
        options: BrokerStorageOptions,
        seed: Option<ContextBroker>,
    ) -> Result<(ContextBroker, Self, bool), BrokerError> {
        validate_options(&options)?;
        let fresh = ContextBroker::new(domain.clone(), graph, limits)?;
        let (path, created) = PrivatePath::prepare(&options)?;
        if seed.is_some() && !created {
            return Err(BrokerError::InvalidInput);
        }
        let mut connection = Connection::open_with_flags(
            &path.database,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(unavailable)?;
        path.verify(&options)?;
        if !created {
            schema(&connection)?;
        }
        configure(&connection, &options)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(unavailable)?;
        if created {
            for definition in [ROW_META, SOURCE_ROWS, DOCUMENT_ROWS, ROW_JOURNAL] {
                tx.execute_batch(definition).map_err(unavailable)?;
            }
            tx.pragma_update(None, "application_id", APPLICATION_ID)
                .map_err(unavailable)?;
            tx.pragma_update(None, "user_version", 3)
                .map_err(unavailable)?;
        } else {
            schema(&tx)?;
        }
        tx.commit().map_err(unavailable)?;
        let mut store = Self {
            connection,
            path,
            options,
            sequence: 0,
            anchor_sequence: 0,
            anchor: ZERO.into(),
            head: ZERO.into(),
            sources: BTreeMap::new(),
            documents: BTreeMap::new(),
            last_commit: None,
        };
        let broker = if created {
            seed.unwrap_or(fresh)
        } else {
            store.load(domain, graph, limits)?
        };
        store.commit(
            &broker,
            &Event {
                receipt: None,
                operation: if created {
                    Operation::Initialize
                } else {
                    Operation::Resume
                },
                epoch: broker.epoch().into(),
                expected: BTreeMap::new(),
                resulting: BTreeMap::new(),
            },
        )?;
        store.path.sync_creation()?;
        Ok((broker, store, !created))
    }

    fn load(
        &mut self,
        domain: String,
        graph: GraphLimits,
        limits: BrokerLimits,
    ) -> Result<ContextBroker, BrokerError> {
        let quick: String = self
            .connection
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(unavailable)?;
        let count: i64 = self
            .connection
            .query_row("SELECT count(*) FROM row_meta", [], |row| row.get(0))
            .map_err(unavailable)?;
        if quick != "ok" || count != 1 {
            return Err(integrity());
        }
        let (sequence, anchor_sequence, anchor, head, root, relation): (i64, i64, String, String, String, Vec<u8>) = self.connection.query_row("SELECT sequence,anchor_sequence,anchor_digest,head_digest,root_digest,relation FROM row_meta WHERE id=1", [], |row| Ok((row.get(0)?, row.get(1)?, read_hash(row, 2)?, read_hash(row, 3)?, read_hash(row, 4)?, read_blob(row, 5, self.options.max_checkpoint_bytes)?))).map_err(unavailable)?;
        if sequence <= 0
            || sequence == i64::MAX
            || anchor_sequence < 0
            || anchor_sequence >= sequence
            || sequence - anchor_sequence > self.options.max_journal_records as i64
            || (anchor_sequence == 0 && anchor != ZERO)
        {
            return Err(integrity());
        }
        let mut sources = BTreeMap::new();
        let mut hashes = BTreeMap::new();
        let mut total = relation.len();
        let mut statement = self
            .connection
            .prepare("SELECT source,digest,evidence FROM source_rows ORDER BY source")
            .map_err(unavailable)?;
        let mut rows = statement.query([]).map_err(unavailable)?;
        while let Some(row) = rows.next().map_err(unavailable)? {
            if sources.len() >= limits.max_sources {
                return Err(BrokerError::Quota);
            }
            let source = row
                .get_ref(0)
                .map_err(unavailable)?
                .as_str()
                .map_err(|_| integrity())?;
            if source.len() > 2048 {
                return Err(integrity());
            }
            let source = source.to_owned();
            let digest = read_hash(row, 1).map_err(unavailable)?;
            let body = read_blob(row, 2, self.options.max_checkpoint_bytes).map_err(unavailable)?;
            total = total
                .checked_add(body.len())
                .filter(|n| *n <= self.options.max_checkpoint_bytes)
                .ok_or(BrokerError::Quota)?;
            if sha(&body) != digest || sources.contains_key(&source) {
                return Err(integrity());
            }
            hashes.insert(source.clone(), (digest, body.len()));
            sources.insert(source, body);
        }
        drop(rows);
        drop(statement);
        let mut documents = BTreeMap::new();
        let mut document_hashes = BTreeMap::new();
        let mut statement = self
            .connection
            .prepare("SELECT source,id,digest,evidence FROM document_rows ORDER BY source,id")
            .map_err(unavailable)?;
        let mut rows = statement.query([]).map_err(unavailable)?;
        while let Some(row) = rows.next().map_err(unavailable)? {
            if documents.len() >= graph.max_documents {
                return Err(BrokerError::Quota);
            }
            let source = row
                .get_ref(0)
                .map_err(unavailable)?
                .as_str()
                .map_err(|_| integrity())?;
            let id = row
                .get_ref(1)
                .map_err(unavailable)?
                .as_str()
                .map_err(|_| integrity())?;
            if source.len() > 2048 || id.len() > 128 || !sources.contains_key(source) {
                return Err(integrity());
            }
            let digest = read_hash(row, 2).map_err(unavailable)?;
            let body = read_blob(row, 3, self.options.max_checkpoint_bytes).map_err(unavailable)?;
            total = total
                .checked_add(body.len())
                .filter(|n| *n <= self.options.max_checkpoint_bytes)
                .ok_or(BrokerError::Quota)?;
            if sha(&body) != digest {
                return Err(integrity());
            }
            let key = (source.to_owned(), id.to_owned());
            document_hashes.insert(key.clone(), (digest, body.len()));
            documents.insert(key, body);
        }
        drop(rows);
        drop(statement);
        if root_hash(
            &relation,
            &hashes,
            &document_hashes,
            &BTreeMap::new(),
            self.options.max_checkpoint_bytes,
        )? != root
        {
            return Err(integrity());
        }
        let mut statement = self.connection.prepare("SELECT sequence,previous,digest,root_digest,event FROM row_journal ORDER BY sequence").map_err(unavailable)?;
        let mut rows = statement.query([]).map_err(unavailable)?;
        let mut next = anchor_sequence + 1;
        let mut previous = anchor.clone();
        let mut last_root = String::new();
        while let Some(row) = rows.next().map_err(unavailable)? {
            let current: i64 = row.get(0).map_err(unavailable)?;
            let parent = read_hash(row, 1).map_err(unavailable)?;
            let stored = read_hash(row, 2).map_err(unavailable)?;
            let root = read_hash(row, 3).map_err(unavailable)?;
            let body = read_blob(row, 4, EVENT_BYTES).map_err(unavailable)?;
            let event: Event = serde_json::from_slice(&body).map_err(|_| integrity())?;
            if current != next
                || next > sequence
                || parent != previous
                || body != event_bytes(&event)?
                || receipt_hash(current, &parent, &root, &body) != stored
            {
                return Err(integrity());
            }
            next += 1;
            previous = stored;
            last_root = root;
        }
        if next != sequence + 1 || previous != head || last_root != root {
            return Err(integrity());
        }
        let broker = ContextBroker::from_document_images(
            domain,
            graph,
            limits,
            &relation,
            &sources,
            &documents,
            self.options.max_checkpoint_bytes,
        )?;
        self.sequence = sequence;
        self.anchor_sequence = anchor_sequence;
        self.anchor = anchor;
        self.head = head;
        self.sources = hashes;
        self.documents = document_hashes;
        Ok(broker)
    }

    pub(crate) fn diagnostics(&self) -> serde_json::Value {
        self.last_commit.clone().unwrap_or(serde_json::Value::Null)
    }

    pub(crate) fn commit(
        &mut self,
        broker: &ContextBroker,
        event: &Event,
    ) -> Result<(), BrokerError> {
        self.commit_with_hook(broker, event, |_| {})
    }

    pub(crate) fn commit_delta(
        &mut self,
        broker: &ContextBroker,
        event: &Event,
        delta: Option<&(String, Vec<String>)>,
    ) -> Result<(), BrokerError> {
        self.commit_inner(broker, event, delta, |_| {})
    }

    fn commit_with_hook(
        &mut self,
        broker: &ContextBroker,
        event: &Event,
        boundary: impl FnMut(u8),
    ) -> Result<(), BrokerError> {
        self.commit_inner(broker, event, None, boundary)
    }

    fn commit_inner(
        &mut self,
        broker: &ContextBroker,
        event: &Event,
        delta: Option<&(String, Vec<String>)>,
        mut boundary: impl FnMut(u8),
    ) -> Result<(), BrokerError> {
        let start = Instant::now();
        let body = event_bytes(event)?;
        if event.epoch != broker.epoch() {
            return Err(integrity());
        }
        let encode_start = Instant::now();
        let relation = broker.host_relation_image(self.options.max_checkpoint_bytes)?;
        let mut updates = Vec::new();
        let mut sources = self.sources.clone();
        let mut document_updates = DocumentUpdates::new();
        let mut application_bytes = relation.len() + body.len();
        let affected = if matches!(event.operation, Operation::Initialize) {
            broker
                .host_source_names()
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        } else {
            event.expected.keys().cloned().collect::<Vec<_>>()
        };
        for source in &affected {
            let bytes =
                broker.host_source_metadata_image(source, self.options.max_checkpoint_bytes)?;
            application_bytes = application_bytes
                .checked_add(bytes.len())
                .ok_or(BrokerError::Quota)?;
            sources.insert(source.clone(), (sha(&bytes), bytes.len()));
            updates.push((source, bytes));
            let ids = if let Some((delta_source, ids)) = delta {
                if delta_source != source || !matches!(event.operation, Operation::PatchSource) {
                    return Err(integrity());
                }
                ids.clone()
            } else {
                broker
                    .host_source_document_ids(source)?
                    .into_iter()
                    .map(str::to_owned)
                    .chain(
                        self.documents
                            .keys()
                            .filter(|(owner, _)| owner == source)
                            .map(|(_, id)| id.clone()),
                    )
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect()
            };
            for id in ids {
                let key = (source.clone(), id.clone());
                let bytes =
                    broker.host_document_image(source, &id, self.options.max_checkpoint_bytes)?;
                if let Some(bytes) = bytes {
                    let value = (sha(&bytes), bytes.len());
                    if self.documents.get(&key) == Some(&value) {
                        continue;
                    }
                    application_bytes = application_bytes
                        .checked_add(bytes.len())
                        .ok_or(BrokerError::Quota)?;
                    document_updates.insert(key, Some((value, bytes)));
                } else if self.documents.contains_key(&key) {
                    document_updates.insert(key, None);
                }
            }
        }
        let root = root_hash(
            &relation,
            &sources,
            &self.documents,
            &document_updates,
            self.options.max_checkpoint_bytes,
        )?;
        let encoding_us = super::super::super::micros(encode_start.elapsed());
        let sequence = self
            .sequence
            .checked_add(1)
            .filter(|n| *n < i64::MAX)
            .ok_or(BrokerError::Quota)?;
        let head = receipt_hash(sequence, &self.head, &root, &body);
        self.path.verify(&self.options)?;
        boundary(0);
        let statements_start = Instant::now();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(unavailable)?;
        for (source, bytes) in &updates {
            let digest = &sources.get(*source).ok_or_else(integrity)?.0;
            tx.execute("INSERT INTO source_rows(source,digest,evidence) VALUES(?1,?2,?3) ON CONFLICT(source) DO UPDATE SET digest=excluded.digest,evidence=excluded.evidence", params![source, digest, bytes]).map_err(unavailable)?;
        }
        for ((source, id), update) in &document_updates {
            if let Some(((digest, _), bytes)) = update {
                tx.execute("INSERT INTO document_rows(source,id,digest,evidence) VALUES(?1,?2,?3,?4) ON CONFLICT(source,id) DO UPDATE SET digest=excluded.digest,evidence=excluded.evidence", params![source,id,digest,bytes]).map_err(unavailable)?;
            } else {
                tx.execute(
                    "DELETE FROM document_rows WHERE source=?1 AND id=?2",
                    params![source, id],
                )
                .map_err(unavailable)?;
            }
        }
        tx.execute("INSERT INTO row_journal(sequence,previous,digest,root_digest,event) VALUES(?1,?2,?3,?4,?5)", params![sequence, self.head, head, root, body]).map_err(unavailable)?;
        boundary(1);
        // Retention may grow on reopen; previously pruned history stays anchored.
        let anchor_sequence =
            (sequence - self.options.max_journal_records as i64).max(self.anchor_sequence);
        let anchor = if anchor_sequence == self.anchor_sequence {
            self.anchor.clone()
        } else {
            tx.query_row(
                "SELECT digest FROM row_journal WHERE sequence=?1",
                [anchor_sequence],
                |row| row.get::<_, String>(0),
            )
            .map_err(unavailable)?
        };
        tx.execute("INSERT INTO row_meta(id,sequence,anchor_sequence,anchor_digest,head_digest,root_digest,relation) VALUES(1,?1,?2,?3,?4,?5,?6) ON CONFLICT(id) DO UPDATE SET sequence=excluded.sequence,anchor_sequence=excluded.anchor_sequence,anchor_digest=excluded.anchor_digest,head_digest=excluded.head_digest,root_digest=excluded.root_digest,relation=excluded.relation", params![sequence, anchor_sequence, anchor, head, root, relation]).map_err(unavailable)?;
        tx.execute(
            "DELETE FROM row_journal WHERE sequence<=?1",
            [anchor_sequence],
        )
        .map_err(unavailable)?;
        boundary(2);
        let statements_us = super::super::super::micros(statements_start.elapsed());
        let commit_start = Instant::now();
        tx.commit().map_err(unavailable)?;
        let commit_us = super::super::super::micros(commit_start.elapsed());
        boundary(3);
        self.path.verify(&self.options)?;
        self.sequence = sequence;
        self.anchor_sequence = anchor_sequence;
        self.anchor = anchor;
        self.head = head;
        self.sources = sources;
        let updated_count = document_updates.len();
        for (key, update) in document_updates {
            if let Some((digest, _)) = update {
                self.documents.insert(key, digest);
            } else {
                self.documents.remove(&key);
            }
        }
        let total_us = super::super::super::micros(start.elapsed());
        let attributed_us = encoding_us
            .saturating_add(statements_us)
            .saturating_add(commit_us);
        self.last_commit = Some(
            serde_json::json!({"row_encode_and_hash_us":encoding_us,"sqlite_statements_us":statements_us,"durable_commit_us":commit_us,"application_bytes":application_bytes,"source_rows_updated":updates.len(),"document_rows_updated":updated_count,"receipt_bytes":body.len(),"total_commit_path_us":total_us,"unattributed_us":total_us.saturating_sub(attributed_us)}),
        );
        Ok(())
    }
}

fn root_hash<'a>(
    relation: &[u8],
    sources: &BTreeMap<String, RowDigest>,
    documents: &'a BTreeMap<DocumentKey, RowDigest>,
    updates: &'a DocumentUpdates,
    max_bytes: usize,
) -> Result<String, BrokerError> {
    use std::ops::Bound::{Excluded, Unbounded};

    // Preserve the v1 sorted root image while borrowing untouched entries. The
    // caller publishes only the staged keys after SQLite commits successfully.
    let mut document_hashes = Vec::with_capacity(documents.len());
    let mut append = |((source, id), (digest, length)): (&'a DocumentKey, &'a RowDigest)| {
        document_hashes.push((source, id, digest, *length));
    };
    let mut lower = Unbounded;
    for (key, update) in updates {
        documents
            .range((lower, Excluded(key)))
            .for_each(&mut append);
        if let Some((digest, _)) = update {
            append((key, digest));
        }
        lower = Excluded(key);
    }
    documents.range((lower, Unbounded)).for_each(append);
    sources
        .values()
        .map(|row| row.1)
        .chain(document_hashes.iter().map(|row| row.3))
        .try_fold(relation.len(), |total, length| {
            total
                .checked_add(length)
                .filter(|n| *n <= max_bytes)
                .ok_or(BrokerError::Quota)
        })?;
    let bytes =
        serde_json::to_vec(&(sha(relation), sources, document_hashes)).map_err(|_| integrity())?;
    let mut digest = Sha256::new();
    digest.update(b"cigar.sqlite-document-rows.v1\0");
    digest.update(bytes);
    Ok(hex_bytes(&digest.finalize()))
}

fn schema(connection: &Connection) -> Result<(), BrokerError> {
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(unavailable)?;
    let application: i64 = connection
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(unavailable)?;
    let mut statement = connection
        .prepare("SELECT name,COALESCE(sql, char(0)) FROM sqlite_schema ORDER BY name")
        .map_err(unavailable)?;
    let objects = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(unavailable)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(unavailable)?;
    if version != 3
        || application != APPLICATION_ID
        || objects
            != [
                ("document_rows".into(), DOCUMENT_ROWS.into()),
                ("row_journal".into(), ROW_JOURNAL.into()),
                ("row_meta".into(), ROW_META.into()),
                ("source_rows".into(), SOURCE_ROWS.into()),
                ("sqlite_autoindex_document_rows_1".into(), "\0".into()),
                ("sqlite_autoindex_source_rows_1".into(), "\0".into()),
            ]
    {
        return Err(integrity());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;
    use crate::broker_worker::persistence::{MutationReceipt, receipts};
    use cigar_context::Document;
    use cigar_context::broker::{SourceOrigin, SourceProvenance, SourceRevision};

    fn options(root: &std::path::Path) -> BrokerStorageOptions {
        let mut options = BrokerStorageOptions::new(root.join("private-store"));
        options.create_directory = true;
        options.max_journal_records = 2;
        options
    }

    fn replace(broker: &mut ContextBroker, source: &str, text: &str) -> Event {
        let expected = broker.host_source_revision(source).unwrap();
        broker
            .host_replace_source(
                source,
                &expected,
                vec![Document::new(source, source, text)],
                SourceProvenance {
                    authority: "host".into(),
                    upstream_revision: text.into(),
                    observed_at_ms: 1,
                    valid_until_ms: None,
                    origin: SourceOrigin::Host,
                    derived_from: vec![],
                },
            )
            .unwrap();
        Event {
            receipt: None,
            operation: Operation::ReplaceSource,
            epoch: broker.epoch().into(),
            expected: BTreeMap::from([(source.into(), expected)]),
            resulting: BTreeMap::from([(
                source.into(),
                broker.host_source_revision(source).unwrap(),
            )]),
        }
    }

    #[test]
    fn one_percent_delta_writes_one_document_and_restores_exact_state() {
        let root = tempfile::tempdir().unwrap();
        let options = options(root.path());
        let (mut broker, mut rows, _) = Rows::open(
            "rows".into(),
            GraphLimits::default(),
            BrokerLimits::default(),
            options.clone(),
        )
        .unwrap();
        let provenance = SourceProvenance {
            authority: "host".into(),
            upstream_revision: "one".into(),
            observed_at_ms: 1,
            valid_until_ms: None,
            origin: SourceOrigin::Host,
            derived_from: vec![],
        };
        let expected = broker.host_source_revision("large").unwrap();
        let documents = (0..100)
            .map(|id| Document::new(format!("doc-{id:03}"), "large", "evidence ".repeat(100)))
            .collect();
        broker
            .host_replace_source("large", &expected, documents, provenance.clone())
            .unwrap();
        let event = Event {
            receipt: None,
            operation: Operation::ReplaceSource,
            epoch: broker.epoch().into(),
            expected: BTreeMap::from([("large".into(), expected)]),
            resulting: BTreeMap::from([(
                "large".into(),
                broker.host_source_revision("large").unwrap(),
            )]),
        };
        rows.commit(&broker, &event).unwrap();
        let initial_bytes = rows.diagnostics()["application_bytes"].as_u64().unwrap();
        let untouched: Vec<u8> = rows
            .connection
            .query_row(
                "SELECT evidence FROM document_rows WHERE source='large' AND id='doc-099'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let expected = broker.host_source_revision("large").unwrap();
        broker
            .host_patch_source(
                "large",
                &expected,
                vec![Document::new(
                    "doc-000",
                    "large",
                    "replacement ".repeat(100),
                )],
                vec![],
                provenance,
            )
            .unwrap();
        let revision = broker.host_source_revision("large").unwrap();
        let event = Event {
            receipt: None,
            operation: Operation::PatchSource,
            epoch: broker.epoch().into(),
            expected: BTreeMap::from([("large".into(), expected)]),
            resulting: BTreeMap::from([("large".into(), revision.clone())]),
        };
        rows.commit_delta(
            &broker,
            &event,
            Some(&("large".into(), vec!["doc-000".into()])),
        )
        .unwrap();
        assert_eq!(rows.diagnostics()["document_rows_updated"], 1);
        assert!(rows.diagnostics()["application_bytes"].as_u64().unwrap() < initial_bytes / 20);
        let actual: Vec<u8> = rows
            .connection
            .query_row(
                "SELECT evidence FROM document_rows WHERE source='large' AND id='doc-099'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(actual, untouched);
        drop(rows);
        let (restored, rows, _) = Rows::open(
            "rows".into(),
            GraphLimits::default(),
            BrokerLimits::default(),
            options.clone(),
        )
        .unwrap();
        assert_eq!(
            restored.host_source_revision("large").unwrap().version,
            revision.version
        );
        assert_ne!(restored.epoch(), revision.epoch);
        assert_eq!(
            restored.host_source_document_ids("large").unwrap().len(),
            100
        );
        assert_eq!(
            restored
                .host_document_image("large", "doc-099", options.max_checkpoint_bytes)
                .unwrap()
                .unwrap(),
            untouched
        );
        assert_eq!(
            restored
                .host_document_image("large", "doc-000", options.max_checkpoint_bytes)
                .unwrap(),
            broker
                .host_document_image("large", "doc-000", options.max_checkpoint_bytes)
                .unwrap()
        );
        rows.connection
            .execute(
                "UPDATE document_rows SET evidence=x'00' WHERE id='doc-000'",
                [],
            )
            .unwrap();
        drop(rows);
        assert!(
            Rows::open(
                "rows".into(),
                GraphLimits::default(),
                BrokerLimits::default(),
                options
            )
            .is_err()
        );
    }

    #[test]
    fn changed_source_only_and_fresh_epoch_restore() {
        let root = tempfile::tempdir().unwrap();
        let options = options(root.path());
        let (mut broker, mut rows, restored) = Rows::open(
            "rows".into(),
            GraphLimits::default(),
            BrokerLimits::default(),
            options.clone(),
        )
        .unwrap();
        assert!(!restored);
        for source in ["a", "b"] {
            let event = replace(&mut broker, source, "one");
            rows.commit(&broker, &event).unwrap();
        }
        let untouched: Vec<u8> = rows
            .connection
            .query_row(
                "SELECT evidence FROM source_rows WHERE source='b'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let old_epoch = broker.epoch().to_owned();
        let event = replace(&mut broker, "a", "two");
        rows.commit(&broker, &event).unwrap();
        let actual: Vec<u8> = rows
            .connection
            .query_row(
                "SELECT evidence FROM source_rows WHERE source='b'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(untouched, actual);
        assert_eq!(rows.diagnostics()["source_rows_updated"], 1);
        drop(rows);
        let (restored, rows, resumed) = Rows::open(
            "rows".into(),
            GraphLimits::default(),
            BrokerLimits::default(),
            options.clone(),
        )
        .unwrap();
        assert!(resumed);
        assert_ne!(restored.epoch(), old_epoch);
        assert_eq!(restored.host_source_revision("a").unwrap().version, 2);
        assert_eq!(restored.host_source_revision("b").unwrap().version, 1);
        drop(rows);
        assert!(
            Store::open(
                "rows".into(),
                GraphLimits::default(),
                BrokerLimits::default(),
                options
            )
            .is_err()
        );
    }

    #[test]
    #[ignore = "invoked by the bounded process-kill receipt parent"]
    fn receipt_crash_child() {
        use std::io::Write;
        let root = std::path::PathBuf::from(std::env::var_os("CIGAR_RECEIPT_KILL_ROOT").unwrap());
        let target = std::env::var("CIGAR_RECEIPT_KILL_BOUNDARY")
            .unwrap()
            .parse::<u8>()
            .unwrap();
        let options = options(&root);
        let (mut broker, mut rows, _) = Rows::open(
            "receipt-kill".into(),
            GraphLimits::default(),
            BrokerLimits::default(),
            options,
        )
        .unwrap();
        let event = replace(&mut broker, "a", "one");
        rows.commit(&broker, &event).unwrap();
        let expected = broker.host_source_revision("a").unwrap();
        let provenance = broker.host_provenance("a").unwrap().clone();
        let documents = vec![Document::new("a", "a", "two")];
        let identity = broker
            .host_source_delta_identity(
                "a",
                &expected,
                &documents,
                &[],
                &provenance,
                &"01".repeat(32),
            )
            .unwrap();
        broker
            .host_patch_source("a", &expected, documents, vec![], provenance)
            .unwrap();
        let recorded_at_ms = receipts::now_ms().unwrap();
        let admitted_revision = broker.host_source_revision("a").unwrap();
        let mut plan = std::fs::File::create(root.join("plan.json")).unwrap();
        plan.write_all(
            &serde_json::to_vec(
                &serde_json::json!({"identity":identity,"planned_revision":admitted_revision}),
            )
            .unwrap(),
        )
        .unwrap();
        plan.sync_all().unwrap();
        let event = Event {
            operation: Operation::PatchSource,
            epoch: broker.epoch().into(),
            expected: BTreeMap::from([("a".into(), expected)]),
            resulting: BTreeMap::from([("a".into(), admitted_revision.clone())]),
            receipt: Some(MutationReceipt {
                identity,
                admitted_revision,
                recorded_at_ms,
                expires_at_ms: recorded_at_ms + 300_000,
            }),
        };
        rows.commit_inner(
            &broker,
            &event,
            Some(&("a".into(), vec!["a".into()])),
            |boundary| {
                if boundary == target {
                    let mut marker = std::fs::File::create(root.join("boundary")).unwrap();
                    marker.write_all(&[boundary]).unwrap();
                    marker.sync_all().unwrap();
                    loop {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
            },
        )
        .unwrap();
    }

    #[test]
    fn killed_owner_before_or_after_commit_preserves_matching_receipt_and_evidence() {
        for boundary in 0..=3 {
            let root = tempfile::tempdir().unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "broker_worker::persistence::sqlite::rows::tests::receipt_crash_child",
                ])
                .env("CIGAR_RECEIPT_KILL_ROOT", root.path())
                .env("CIGAR_RECEIPT_KILL_BOUNDARY", boundary.to_string())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::inherit())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !root.path().join("boundary").exists() {
                if Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("receipt child did not reach its registered boundary");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            child.kill().unwrap();
            assert!(!child.wait().unwrap().success());
            let plan: serde_json::Value =
                serde_json::from_slice(&std::fs::read(root.path().join("plan.json")).unwrap())
                    .unwrap();
            let identity = serde_json::from_value(plan["identity"].clone()).unwrap();
            let planned: SourceRevision =
                serde_json::from_value(plan["planned_revision"].clone()).unwrap();
            let (broker, rows, _) = Rows::open(
                "receipt-kill".into(),
                GraphLimits::default(),
                BrokerLimits::default(),
                options(root.path()),
            )
            .unwrap();
            let proof = rows.mutation_receipt(&identity).unwrap();
            assert_eq!(proof.is_some(), boundary == 3);
            assert_eq!(
                broker.host_source_revision("a").unwrap().version,
                if boundary == 3 { 2 } else { 1 }
            );
            if let Some(proof) = proof {
                assert_eq!(proof.admitted_revision, planned);
                assert_ne!(proof.admitted_revision.epoch, broker.epoch());
            }
        }
    }

    #[test]
    fn delta_transaction_boundaries_restore_whole_prior_or_committed_state() {
        for interrupted in 0..=3 {
            let root = tempfile::tempdir().unwrap();
            let options = options(root.path());
            let (mut broker, mut rows, _) = Rows::open(
                "fault".into(),
                GraphLimits::default(),
                BrokerLimits::default(),
                options.clone(),
            )
            .unwrap();
            let event = replace(&mut broker, "a", "one");
            rows.commit(&broker, &event).unwrap();
            let expected = broker.host_source_revision("a").unwrap();
            let provenance = broker.host_provenance("a").unwrap().clone();
            let identity = broker
                .host_source_delta_identity(
                    "a",
                    &expected,
                    &[Document::new("b", "a", "two")],
                    &["a".into()],
                    &provenance,
                    &"01".repeat(32),
                )
                .unwrap();
            broker
                .host_patch_source(
                    "a",
                    &expected,
                    vec![Document::new("b", "a", "two")],
                    vec!["a".into()],
                    provenance,
                )
                .unwrap();
            let recorded_at_ms = receipts::now_ms().unwrap();
            let admitted_revision = broker.host_source_revision("a").unwrap();
            let event = Event {
                receipt: Some(MutationReceipt {
                    identity: identity.clone(),
                    admitted_revision: admitted_revision.clone(),
                    recorded_at_ms,
                    expires_at_ms: recorded_at_ms + 300_000,
                }),
                operation: Operation::PatchSource,
                epoch: broker.epoch().into(),
                expected: BTreeMap::from([("a".into(), expected)]),
                resulting: BTreeMap::from([(
                    "a".into(),
                    broker.host_source_revision("a").unwrap(),
                )]),
            };
            let delta = ("a".into(), vec!["a".into(), "b".into()]);
            let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                rows.commit_inner(&broker, &event, Some(&delta), |boundary| {
                    if boundary == interrupted {
                        panic!("injected boundary")
                    }
                })
            }));
            assert!(failed.is_err());
            drop(rows);
            let (restored, rows, _) = Rows::open(
                "fault".into(),
                GraphLimits::default(),
                BrokerLimits::default(),
                options,
            )
            .unwrap();
            assert_eq!(
                restored.host_source_revision("a").unwrap().version,
                if interrupted == 3 { 2 } else { 1 }
            );
            assert_eq!(
                restored.host_source_document_ids("a").unwrap(),
                vec![if interrupted == 3 { "b" } else { "a" }]
            );
            restored
                .host_validate_source_delta_identity(&identity)
                .unwrap();
            let proof = rows.mutation_receipt(&identity).unwrap();
            assert_eq!(proof.is_some(), interrupted == 3);
            if let Some(proof) = proof {
                assert_eq!(proof.admitted_revision, admitted_revision);
                assert_ne!(proof.admitted_revision.epoch, restored.epoch());
            }
        }
    }

    #[test]
    fn corruption_missing_rows_and_wrong_domain_fail_without_reset() {
        for corruption in [
            "UPDATE source_rows SET evidence=x'00'",
            "DELETE FROM source_rows",
            "UPDATE row_meta SET root_digest=printf('%064d',0)",
        ] {
            let root = tempfile::tempdir().unwrap();
            let options = options(root.path());
            let (mut broker, mut rows, _) = Rows::open(
                "rows".into(),
                GraphLimits::default(),
                BrokerLimits::default(),
                options.clone(),
            )
            .unwrap();
            let event = replace(&mut broker, "a", "one");
            rows.commit(&broker, &event).unwrap();
            rows.connection.execute_batch(corruption).unwrap();
            drop(rows);
            assert!(
                Rows::open(
                    "rows".into(),
                    GraphLimits::default(),
                    BrokerLimits::default(),
                    options
                )
                .is_err()
            );
        }
        let root = tempfile::tempdir().unwrap();
        let options = options(root.path());
        let (_, rows, _) = Rows::open(
            "rows".into(),
            GraphLimits::default(),
            BrokerLimits::default(),
            options.clone(),
        )
        .unwrap();
        drop(rows);
        assert!(
            Rows::open(
                "wrong".into(),
                GraphLimits::default(),
                BrokerLimits::default(),
                options
            )
            .is_err()
        );
    }

    #[test]
    fn source_payload_bound_failure_preserves_last_durable_state() {
        let root = tempfile::tempdir().unwrap();
        let mut options = options(root.path());
        options.max_checkpoint_bytes = 2048;
        let (mut broker, mut rows, _) = Rows::open(
            "rows".into(),
            GraphLimits::default(),
            BrokerLimits::default(),
            options.clone(),
        )
        .unwrap();
        let event = replace(&mut broker, "a", "one");
        rows.commit(&broker, &event).unwrap();
        let expected = broker.host_source_revision("a").unwrap();
        let mut metadata = SourceProvenance {
            authority: "host".into(),
            upstream_revision: "two".into(),
            observed_at_ms: 1,
            valid_until_ms: None,
            origin: SourceOrigin::Host,
            derived_from: vec![],
        };
        metadata.upstream_revision = "two".into();
        broker
            .host_replace_source(
                "a",
                &expected,
                vec![Document::new("a", "a", "x".repeat(4096))],
                metadata,
            )
            .unwrap();
        let event = Event {
            receipt: None,
            operation: Operation::ReplaceSource,
            epoch: broker.epoch().into(),
            expected: BTreeMap::from([("a".into(), expected)]),
            resulting: BTreeMap::from([("a".into(), broker.host_source_revision("a").unwrap())]),
        };
        assert!(matches!(
            rows.commit(&broker, &event),
            Err(BrokerError::Quota)
        ));
        drop(rows);
        let (restored, _, _) = Rows::open(
            "rows".into(),
            GraphLimits::default(),
            BrokerLimits::default(),
            options,
        )
        .unwrap();
        assert_eq!(restored.host_source_revision("a").unwrap().version, 1);
    }
}
