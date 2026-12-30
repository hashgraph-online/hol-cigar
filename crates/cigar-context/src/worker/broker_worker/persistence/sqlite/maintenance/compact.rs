//! A separate opt-in protocol. Source ownership and its read transaction remain intact.
use super::*;
use rusqlite::types::ValueRef;
use std::time::Instant;

pub(crate) const CAPABILITY: &str = "storage.compact-copy.v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompactRequest {
    schema: String,
    required_capability: String,
    domain: String,
    mode: String,
    source: BrokerStorageOptions,
    destination: BrokerStorageOptions,
    #[serde(default)]
    graph: GraphOptions,
    #[serde(default)]
    retention: BrokerLimits,
    timeout_seconds: u32,
    max_cells: usize,
    max_proof_bytes: usize,
}

fn deadline(at: Instant) -> Result<(), BrokerError> {
    if Instant::now() >= at {
        Err(BrokerError::Unavailable)
    } else {
        Ok(())
    }
}

fn statistics(connection: &Connection) -> Result<(u64, u64, u64), BrokerError> {
    let query = |name| {
        let value = connection
            .pragma_query_value(None, name, |row| row.get::<_, i64>(0))
            .map_err(unavailable)?;
        u64::try_from(value).map_err(|_| integrity())
    };
    let page = query("page_size")?;
    let pages = query("page_count")?;
    let free = query("freelist_count")?;
    if page != 4096 || free > pages {
        return Err(integrity());
    }
    Ok((page, pages, free))
}

/// Unnormalized typed cells, with row/query boundaries and exact BLOB bytes. Physical
/// root-page numbers are deliberately excluded; every persisted application cell remains.
fn cells(
    connection: &Connection,
    mode: &str,
    request: &CompactRequest,
    at: Instant,
) -> Result<(String, usize, usize), BrokerError> {
    let common = [
        "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name",
        "PRAGMA user_version",
        "PRAGMA application_id",
    ];
    let checkpoint = [
        "SELECT * FROM broker_meta ORDER BY id",
        "SELECT * FROM broker_journal ORDER BY sequence",
    ];
    let rows = [
        "SELECT * FROM row_meta ORDER BY id",
        "SELECT * FROM source_rows ORDER BY source",
        "SELECT * FROM document_rows ORDER BY source,id",
        "SELECT * FROM row_journal ORDER BY sequence",
    ];
    let queries: &[&str] = match mode {
        "sqlite-checkpoint.v1" => &checkpoint,
        "sqlite-rows.v1" => &rows,
        _ => return Err(BrokerError::InvalidInput),
    };
    let mut hash = Sha256::new();
    hash.update(b"cigar.compact-typed-cells.v1\0");
    let mut count = 0_usize;
    let mut bytes = 0_usize;
    for query in common.iter().chain(queries.iter()) {
        deadline(at)?;
        hash.update(query.as_bytes());
        hash.update([0]);
        let mut statement = connection.prepare(query).map_err(unavailable)?;
        let columns = statement.column_count();
        let mut data = statement.query([]).map_err(unavailable)?;
        while let Some(row) = data.next().map_err(unavailable)? {
            deadline(at)?;
            hash.update([0xff]);
            for index in 0..columns {
                count = count
                    .checked_add(1)
                    .filter(|n| *n <= request.max_cells)
                    .ok_or(BrokerError::Quota)?;
                let value = row.get_ref(index).map_err(unavailable)?;
                let (tag, body): (u8, &[u8]);
                let fixed;
                match value {
                    ValueRef::Null => {
                        tag = 0;
                        body = &[];
                    }
                    ValueRef::Integer(value) => {
                        fixed = value.to_le_bytes();
                        tag = 1;
                        body = &fixed;
                    }
                    ValueRef::Real(value) => {
                        fixed = value.to_bits().to_le_bytes();
                        tag = 2;
                        body = &fixed;
                    }
                    ValueRef::Text(value) => {
                        tag = 3;
                        body = value;
                    }
                    ValueRef::Blob(value) => {
                        tag = 4;
                        body = value;
                    }
                }
                bytes = bytes
                    .checked_add(body.len())
                    .filter(|n| *n <= request.max_proof_bytes)
                    .ok_or(BrokerError::Quota)?;
                hash.update([tag]);
                hash.update((body.len() as u64).to_le_bytes());
                hash.update(body);
            }
        }
        hash.update([0xfe]);
    }
    Ok((hex_bytes(&hash.finalize()), count, bytes))
}

pub(crate) fn execute(request: CompactRequest) -> Result<serde_json::Value, BrokerError> {
    execute_with_hook(request, |_| {})
}

fn execute_with_hook(
    request: CompactRequest,
    mut boundary: impl FnMut(u8),
) -> Result<serde_json::Value, BrokerError> {
    if request.schema != "cigar.storage-compact-request.v1"
        || request.required_capability != CAPABILITY
        || request.source.create_directory
        || !request.destination.create_directory
        || !(1..=300).contains(&request.timeout_seconds)
        || !(1..=4_000_000).contains(&request.max_cells)
        || !(65536..=4 * 1024 * 1024 * 1024_usize).contains(&request.max_proof_bytes)
        || std::fs::symlink_metadata(&request.destination.directory).is_ok()
    {
        return Err(BrokerError::InvalidInput);
    }
    validate_options(&request.source)?;
    validate_options(&request.destination)?;
    let at = Instant::now() + Duration::from_secs(u64::from(request.timeout_seconds));
    let graph = request.graph.graph_limits();
    let (broker, owner) = open(
        request.domain.clone(),
        &request.mode,
        graph,
        request.retention,
        request.source.clone(),
    )?;
    let mut source = FileOwner::new(owner)?;
    source.verify()?;
    if source
        .raw
        .metadata()
        .map_err(|_| BrokerError::Unavailable)?
        .len()
        > request.destination.max_database_bytes as u64
    {
        return Err(BrokerError::Quota);
    }
    let source_hash = source.hash(request.source.max_database_bytes, Some(at))?;
    let semantic = evidence(&broker, request.source.max_checkpoint_bytes)?;
    drop(broker);
    let before = cells(source.owner.connection(), &request.mode, &request, at)?;
    let (page_size, before_pages, before_free) = statistics(source.owner.connection())?;
    source.verify()?;
    boundary(0);
    let (target, created) = PrivatePath::prepare(&request.destination)?;
    if !created {
        return Err(BrokerError::InvalidInput);
    }
    // Separate read-only main connection, outside the original query_only+BEGIN owner.
    // SQLite manages its own shared inode descriptors; no raw source descriptor is closed.
    let mut connection = Connection::open_with_flags(
        source.owner.database(),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(unavailable)?;
    connection
        .busy_timeout(Duration::ZERO)
        .map_err(unavailable)?;
    connection
        .set_limit(
            Limit::SQLITE_LIMIT_LENGTH,
            (request.source.max_checkpoint_bytes + 65536) as i32,
        )
        .map_err(unavailable)?;
    if !connection
        .set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(unavailable)?
    {
        return Err(integrity());
    }
    connection
        .execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-4096;",
        )
        .map_err(unavailable)?;
    connection
        .progress_handler(1000, Some(move || Instant::now() >= at))
        .map_err(unavailable)?;
    target.verify(&request.destination)?;
    let target_name = target.database.to_str().ok_or(BrokerError::InvalidInput)?;
    connection
        .execute("VACUUM main INTO ?1", [target_name])
        .map_err(unavailable)?;
    drop(connection);
    deadline(at)?;
    target.verify(&request.destination)?;
    // Windows sync_creation flushes the retained writable database handle.
    #[cfg(unix)]
    protected_open(&target.database, false)?
        .sync_all()
        .map_err(|_| BrokerError::Unavailable)?;
    target.sync_creation()?;
    let mut options = request.destination.clone();
    options.create_directory = false;
    let (copy, copy_owner) = open(
        request.domain.clone(),
        &request.mode,
        graph,
        request.retention,
        options,
    )?;
    let mut verified_target = FileOwner::new(copy_owner)?;
    verified_target.verify()?;
    boundary(1);
    let after = cells(
        verified_target.owner.connection(),
        &request.mode,
        &request,
        at,
    )?;
    let (_, after_pages, after_free) = statistics(verified_target.owner.connection())?;
    if after_free != 0
        || after_pages > before_pages
        || before_pages
            .checked_mul(page_size)
            .ok_or(BrokerError::Quota)?
            != source
                .raw
                .metadata()
                .map_err(|_| BrokerError::Unavailable)?
                .len()
        || after_pages
            .checked_mul(page_size)
            .ok_or(BrokerError::Quota)?
            != verified_target
                .raw
                .metadata()
                .map_err(|_| BrokerError::Unavailable)?
                .len()
    {
        return Err(integrity());
    }
    if before != after
        || evidence(&copy, request.destination.max_checkpoint_bytes)? != semantic
        || source_hash != source.hash(request.source.max_database_bytes, Some(at))?
    {
        return Err(integrity());
    }
    drop(copy);
    source.verify()?;
    verified_target.verify()?;
    if after_pages > before_pages {
        return Err(integrity());
    }
    boundary(2);
    let destination_hash =
        verified_target.hash(request.destination.max_database_bytes, Some(at))?;
    let manifest = Manifest {
        schema: "cigar.storage-backup.v1".into(),
        mode: request.mode.clone(),
        domain: request.domain.clone(),
        database_sha256: destination_hash.clone(),
        evidence_sha256: semantic.clone(),
        required_capabilities: vec![
            if request.mode == "sqlite-rows.v1" {
                "storage.sqlite-rows.v1"
            } else {
                "storage.sqlite-checkpoint.v1"
            }
            .into(),
        ],
    };
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(|_| integrity())?;
    if manifest_bytes.len() > 65536 {
        return Err(BrokerError::Quota);
    }
    let marker_path = verified_target.database().with_file_name("manifest.json");
    let mut marker = protected_open(&marker_path, true)?;
    marker
        .write_all(&manifest_bytes)
        .map_err(|_| BrokerError::Unavailable)?;
    marker.sync_all().map_err(|_| BrokerError::Unavailable)?;
    let marker_hash = retained_hash(&mut marker, 65536, Some(at))?;
    target.sync_creation()?;
    source.verify()?;
    verified_target.verify()?;
    deadline(at)?;
    boundary(3);
    source.verify()?;
    verified_target.verify()?;
    if source_hash != source.hash(request.source.max_database_bytes, Some(at))?
        || destination_hash
            != verified_target.hash(request.destination.max_database_bytes, Some(at))?
        || marker_hash != retained_hash(&mut marker, 65536, Some(at))?
    {
        return Err(integrity());
    }
    let retained_marker = marker.metadata().map_err(|_| BrokerError::Unavailable)?;
    let visible_marker =
        std::fs::symlink_metadata(&marker_path).map_err(|_| BrokerError::Unavailable)?;
    if !visible_marker.is_file() || retained_marker.len() != visible_marker.len() {
        return Err(integrity());
    }
    #[cfg(unix)]
    if retained_marker.dev() != visible_marker.dev()
        || retained_marker.ino() != visible_marker.ino()
        || retained_marker.uid() != rustix::process::geteuid().as_raw()
        || visible_marker.uid() != rustix::process::geteuid().as_raw()
        || retained_marker.mode() & 0o7777 != 0o600
        || visible_marker.mode() & 0o7777 != 0o600
        || retained_marker.nlink() != 1
        || visible_marker.nlink() != 1
    {
        return Err(integrity());
    }
    Ok(
        serde_json::json!({"schema":"cigar.storage-compact-result.v1","capability":CAPABILITY,"mode":request.mode,"verified":true,"source_modified":false,"source_database_sha256":source_hash,"output_database_sha256":destination_hash,"full_cells_sha256":before.0,"cell_count":before.1,"cell_bytes":before.2,"evidence_sha256":semantic,"page_size":page_size,"source_page_count":before_pages,"source_freelist_count":before_free,"output_page_count":after_pages,"output_freelist_count":after_free,"source_file_bytes":source.raw.metadata().map_err(|_| BrokerError::Unavailable)?.len(),"output_file_bytes":verified_target.raw.metadata().map_err(|_| BrokerError::Unavailable)?.len(),"activation":"explicit","failed_output_policy":"retain and reject until verified"}),
    )
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;
    use crate::Document;
    use crate::broker::SourceRevision;
    use crate::worker::broker_worker::persistence::receipts;
    use crate::worker::broker_worker::persistence::sqlite::tests::private_tempdir;
    use std::io::{Seek, SeekFrom};

    fn request(root: &Path, source: &str, output: &str, mode: &str) -> CompactRequest {
        serde_json::from_value(serde_json::json!({"schema":"cigar.storage-compact-request.v1","required_capability":CAPABILITY,"domain":"offline","mode":mode,"source":{"directory":root.join(source)},"destination":{"directory":root.join(output),"create_directory":true},"timeout_seconds":30,"max_cells":4000000,"max_proof_bytes":2147483648_u64})).unwrap()
    }

    fn seed(
        root: &Path,
        mode: &str,
        grow: bool,
    ) -> (
        String,
        SourceRevision,
        super::super::super::super::MutationReceipt,
    ) {
        use crate::worker::broker_worker::persistence::{MutationReceipt, Operation};
        let (mut broker, mut store) = super::super::tests::original(root);
        let before = broker.host_source_revision("docs").unwrap();
        let provenance = broker.host_provenance("docs").unwrap().clone();
        if grow {
            broker
                .host_replace_source(
                    "docs",
                    &before,
                    vec![
                        Document::new("a", "docs", "Retained original."),
                        Document::new("discarded", "docs", "x".repeat(128 * 1024)),
                    ],
                    provenance.clone(),
                )
                .unwrap();
            store
                .commit(
                    &broker,
                    &Event {
                        operation: Operation::ReplaceSource,
                        epoch: broker.epoch().into(),
                        expected: BTreeMap::from([("docs".into(), before)]),
                        resulting: BTreeMap::from([(
                            "docs".into(),
                            broker.host_source_revision("docs").unwrap(),
                        )]),
                        receipt: None,
                    },
                )
                .unwrap();
        }
        let before = broker.host_source_revision("docs").unwrap();
        let documents = vec![Document::new("a", "docs", "Retained Café receipt.\r\n")];
        let removed = if grow {
            vec!["discarded".into()]
        } else {
            vec![]
        };
        let identity = broker
            .host_source_delta_identity(
                "docs",
                &before,
                &documents,
                &removed,
                &provenance,
                &"01".repeat(32),
            )
            .unwrap();
        broker
            .host_patch_source("docs", &before, documents, removed, provenance)
            .unwrap();
        let revision = broker.host_source_revision("docs").unwrap();
        let recorded_at_ms = receipts::now_ms().unwrap();
        let receipt = MutationReceipt {
            identity,
            admitted_revision: revision.clone(),
            recorded_at_ms,
            expires_at_ms: recorded_at_ms + 300000,
        };
        store
            .commit(
                &broker,
                &Event {
                    operation: Operation::PatchSource,
                    epoch: broker.epoch().into(),
                    expected: BTreeMap::from([("docs".into(), before)]),
                    resulting: BTreeMap::from([("docs".into(), revision.clone())]),
                    receipt: Some(receipt.clone()),
                },
            )
            .unwrap();
        drop(store);
        if mode == "sqlite-checkpoint.v1" {
            return ("source".into(), revision, receipt);
        }
        // Seed a rows fixture, then add its own retained receipt; migration intentionally
        // does not promise preservation of checkpoint receipt history.
        super::super::execute(super::super::tests::request(
            "backup",
            root,
            "source",
            Some("backup"),
            "sqlite-checkpoint.v1",
        ))
        .unwrap();
        super::super::execute(super::super::tests::request(
            "migrate_to_rows",
            root,
            "backup",
            Some("rows"),
            "sqlite-checkpoint.v1",
        ))
        .unwrap();
        let (mut broker, mut rows, _) = rows::Rows::open(
            "offline".into(),
            GraphLimits::default(),
            BrokerLimits::default(),
            BrokerStorageOptions::new(root.join("rows")),
        )
        .unwrap();
        let before = broker.host_source_revision("docs").unwrap();
        let provenance = broker.host_provenance("docs").unwrap().clone();
        let mut documents = vec![Document::new("a", "docs", "Rows receipt.")];
        if grow {
            documents.push(Document::new("discarded", "docs", "z".repeat(128 * 1024)));
        }
        let identity = broker
            .host_source_delta_identity(
                "docs",
                &before,
                &documents,
                &[],
                &provenance,
                &"02".repeat(32),
            )
            .unwrap();
        broker
            .host_patch_source("docs", &before, documents, vec![], provenance.clone())
            .unwrap();
        let large = broker.host_source_revision("docs").unwrap();
        rows.commit(
            &broker,
            &Event {
                operation: Operation::PatchSource,
                epoch: broker.epoch().into(),
                expected: BTreeMap::from([("docs".into(), before)]),
                resulting: BTreeMap::from([("docs".into(), large.clone())]),
                receipt: None,
            },
        )
        .unwrap();
        let documents = vec![Document::new("a", "docs", "Retained rows Café.\r\n")];
        let removed = if grow {
            vec!["discarded".into()]
        } else {
            vec![]
        };
        let identity = broker
            .host_source_delta_identity(
                "docs",
                &large,
                &documents,
                &removed,
                &provenance,
                &identity.nonce,
            )
            .unwrap();
        broker
            .host_patch_source("docs", &large, documents, removed, provenance)
            .unwrap();
        let revision = broker.host_source_revision("docs").unwrap();
        let receipt = MutationReceipt {
            identity,
            admitted_revision: revision.clone(),
            recorded_at_ms,
            expires_at_ms: recorded_at_ms + 300000,
        };
        rows.commit(
            &broker,
            &Event {
                operation: Operation::PatchSource,
                epoch: broker.epoch().into(),
                expected: BTreeMap::from([("docs".into(), large)]),
                resulting: BTreeMap::from([("docs".into(), revision.clone())]),
                receipt: Some(receipt.clone()),
            },
        )
        .unwrap();
        drop(rows);
        ("rows".into(), revision, receipt)
    }

    #[test]
    fn compact_both_layouts_preserves_exact_cells_receipts_and_backup_restore() {
        for mode in ["sqlite-checkpoint.v1", "sqlite-rows.v1"] {
            let root = private_tempdir();
            let (source, revision, receipt) = seed(root.path(), mode, true);
            let before = file_hash(
                &root.path().join(&source).join("broker.sqlite3"),
                usize::MAX,
            )
            .unwrap();
            let result = execute(request(root.path(), &source, "compacted", mode)).unwrap();
            assert!(result["source_freelist_count"].as_u64().unwrap() > 0);
            assert_eq!(result["output_freelist_count"], 0);
            assert!(
                result["output_file_bytes"].as_u64().unwrap()
                    < result["source_file_bytes"].as_u64().unwrap()
            );
            assert_eq!(
                before,
                file_hash(
                    &root.path().join(&source).join("broker.sqlite3"),
                    usize::MAX
                )
                .unwrap()
            );
            super::super::execute(super::super::tests::request(
                "restore",
                root.path(),
                "compacted",
                Some("restored"),
                mode,
            ))
            .unwrap();
            let options = BrokerStorageOptions::new(root.path().join("restored"));
            if mode == "sqlite-checkpoint.v1" {
                let (broker, store, _) = Store::open(
                    "offline".into(),
                    GraphLimits::default(),
                    BrokerLimits::default(),
                    options,
                )
                .unwrap();
                assert_eq!(
                    store
                        .mutation_receipt(&receipt.identity)
                        .unwrap()
                        .unwrap()
                        .admitted_revision,
                    receipt.admitted_revision
                );
                let fresh = broker.host_source_revision("docs").unwrap();
                assert_eq!(fresh.version, revision.version);
                assert_ne!(fresh.epoch, revision.epoch);
            } else {
                let (broker, rows, _) = rows::Rows::open(
                    "offline".into(),
                    GraphLimits::default(),
                    BrokerLimits::default(),
                    options,
                )
                .unwrap();
                assert_eq!(
                    rows.mutation_receipt(&receipt.identity)
                        .unwrap()
                        .unwrap()
                        .admitted_revision,
                    receipt.admitted_revision
                );
                let fresh = broker.host_source_revision("docs").unwrap();
                assert_eq!(fresh.version, revision.version);
                assert_ne!(fresh.epoch, revision.epoch);
            }
        }
    }

    #[test]
    fn already_compacted_store_accepts_zero_savings_without_claiming_reduction() {
        let root = private_tempdir();
        let (source, _, _) = seed(root.path(), "sqlite-checkpoint.v1", false);
        execute(request(
            root.path(),
            &source,
            "first",
            "sqlite-checkpoint.v1",
        ))
        .unwrap();
        let result = execute(request(
            root.path(),
            "first",
            "second",
            "sqlite-checkpoint.v1",
        ))
        .unwrap();
        assert_eq!(result["source_freelist_count"], 0);
        assert_eq!(result["source_file_bytes"], result["output_file_bytes"]);
        assert_eq!(result["source_database_sha256"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn competing_owners_are_excluded_at_hash_proof_and_manifest_boundaries() {
        for mode in ["sqlite-checkpoint.v1", "sqlite-rows.v1"] {
            let root = private_tempdir();
            let (source, _, _) = seed(root.path(), mode, false);
            execute_with_hook(request(root.path(), &source, "target", mode), |boundary| {
                super::super::tests::probe_owner(&root.path().join(&source), mode, true);
                if boundary > 0 {
                    super::super::tests::probe_owner(&root.path().join("target"), mode, true);
                }
            })
            .unwrap();
            super::super::tests::probe_owner(&root.path().join(&source), mode, false);
            super::super::tests::probe_owner(&root.path().join("target"), mode, false);
        }
    }

    #[test]
    fn interrupted_outputs_are_retained_and_source_is_never_retried_or_modified() {
        for boundary in 0..=3 {
            let root = private_tempdir();
            let (source, _, _) = seed(root.path(), "sqlite-checkpoint.v1", false);
            let path = root.path().join(&source).join("broker.sqlite3");
            let original = file_hash(&path, usize::MAX).unwrap();
            let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                execute_with_hook(
                    request(root.path(), &source, "partial", "sqlite-checkpoint.v1"),
                    |stage| {
                        if stage == boundary {
                            panic!("registered interruption");
                        }
                    },
                )
            }));
            assert!(interrupted.is_err());
            assert_eq!(original, file_hash(&path, usize::MAX).unwrap());
            if boundary > 0 {
                assert!(root.path().join("partial/broker.sqlite3").exists());
            }
            if boundary < 3 {
                assert!(!root.path().join("partial/manifest.json").exists());
            }
        }
    }

    #[test]
    fn final_boundary_same_size_source_change_is_detected_after_manifest() {
        let root = private_tempdir();
        let (source, _, _) = seed(root.path(), "sqlite-checkpoint.v1", false);
        let path = root.path().join(&source).join("broker.sqlite3");
        let result = execute_with_hook(
            request(root.path(), &source, "partial", "sqlite-checkpoint.v1"),
            |stage| {
                if stage == 3 {
                    let mut file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&path)
                        .unwrap();
                    file.seek(SeekFrom::Start(100)).unwrap();
                    let mut original = [0_u8];
                    file.read_exact(&mut original).unwrap();
                    file.seek(SeekFrom::Start(100)).unwrap();
                    file.write_all(&[original[0] ^ 0xff]).unwrap();
                    file.sync_all().unwrap();
                }
            },
        );
        assert!(result.is_err());
        assert!(root.path().join("partial/manifest.json").exists());
    }

    #[test]
    fn final_boundary_target_and_marker_changes_are_rejected() {
        for (name, mutation) in [
            ("broker.sqlite3", "bytes"),
            ("manifest.json", "bytes"),
            ("manifest.json", "mode"),
            ("manifest.json", "hardlink"),
        ] {
            let root = private_tempdir();
            let (source, _, _) = seed(root.path(), "sqlite-checkpoint.v1", false);
            let result = execute_with_hook(
                request(root.path(), &source, "partial", "sqlite-checkpoint.v1"),
                |stage| {
                    if stage == 3 {
                        let path = root.path().join("partial").join(name);
                        if mutation == "mode" {
                            use std::os::unix::fs::PermissionsExt;
                            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))
                                .unwrap();
                            return;
                        }
                        if mutation == "hardlink" {
                            std::fs::hard_link(&path, root.path().join("marker-alias")).unwrap();
                            return;
                        }
                        let mut file = OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(root.path().join("partial").join(name))
                            .unwrap();
                        let mut byte = [0_u8];
                        file.read_exact(&mut byte).unwrap();
                        file.seek(SeekFrom::Start(0)).unwrap();
                        file.write_all(&[byte[0] ^ 0xff]).unwrap();
                        file.sync_all().unwrap();
                    }
                },
            );
            assert!(result.is_err());
            assert!(root.path().join("partial/manifest.json").exists());
        }
    }

    #[test]
    fn unsupported_capability_and_finite_bounds_refuse_before_output() {
        let root = private_tempdir();
        let (source, _, _) = seed(root.path(), "sqlite-checkpoint.v1", false);
        let mut wrong = request(root.path(), &source, "never", "sqlite-checkpoint.v1");
        wrong.required_capability = "unknown".into();
        assert!(execute(wrong).is_err());
        let mut small = request(root.path(), &source, "never", "sqlite-checkpoint.v1");
        small.max_cells = 1;
        assert!(execute(small).is_err());
        assert!(!root.path().join("never").exists());
    }
}
