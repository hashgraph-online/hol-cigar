//! Offline verified copies. No source resume, migration in place or automatic activation.
use super::*;
use cigar_context::broker::protocol::GraphOptions;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Verify,
    Backup,
    Restore,
    MigrateToRows,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    operation: Operation,
    domain: String,
    mode: String,
    source: BrokerStorageOptions,
    destination: Option<BrokerStorageOptions>,
    #[serde(default)]
    graph: GraphOptions,
    #[serde(default)]
    retention: BrokerLimits,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    mode: String,
    domain: String,
    database_sha256: String,
    evidence_sha256: String,
    required_capabilities: Vec<String>,
}

enum Owner {
    Checkpoint(Store),
    Rows(rows::Rows),
}
impl Owner {
    fn database(&self) -> &Path {
        match self {
            Self::Checkpoint(store) => &store.path.database,
            Self::Rows(store) => store.database(),
        }
    }
    fn verify(&self) -> Result<(), BrokerError> {
        match self {
            Self::Checkpoint(store) => store.path.verify(&store.options),
            Self::Rows(store) => store.verify_path(),
        }
    }
}

fn open(
    domain: String,
    mode: &str,
    graph: GraphLimits,
    retention: BrokerLimits,
    options: BrokerStorageOptions,
) -> Result<(ContextBroker, Owner), BrokerError> {
    match mode {
        "sqlite-checkpoint.v1" => Store::offline(domain, graph, retention, options)
            .map(|(broker, store)| (broker, Owner::Checkpoint(store))),
        "sqlite-rows.v1" => rows::Rows::offline(domain, graph, retention, options)
            .map(|(broker, store)| (broker, Owner::Rows(store))),
        _ => Err(BrokerError::InvalidInput),
    }
}

fn evidence(broker: &ContextBroker, bound: usize) -> Result<String, BrokerError> {
    let checkpoint = broker.host_checkpoint(bound)?.encode(bound)?;
    let mut value: serde_json::Value =
        serde_json::from_slice(&checkpoint).map_err(|_| integrity())?;
    let state = value
        .get_mut("state")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(integrity)?;
    state.insert("prior_epoch".into(), serde_json::json!(ZERO));
    state.insert("captured_at_ms".into(), serde_json::json!(0));
    for source in state
        .get_mut("sources")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(integrity)?
    {
        *source.get_mut("remaining_ms").ok_or_else(integrity)? = serde_json::Value::Null;
        for input in source
            .get_mut("provenance")
            .and_then(|value| value.get_mut("derived_from"))
            .and_then(serde_json::Value::as_array_mut)
            .ok_or_else(integrity)?
        {
            *input
                .get_mut("revision")
                .and_then(|value| value.get_mut("epoch"))
                .ok_or_else(integrity)? = serde_json::json!(ZERO);
        }
    }
    // Canonical evidence/source versions exclude fresh authority and moving monotonic caps.
    Ok(sha(&serde_json::to_vec(state).map_err(|_| integrity())?))
}

fn protected_open(path: &Path, write_new: bool) -> Result<File, BrokerError> {
    #[cfg(windows)]
    {
        return if write_new {
            cigar_windows_ipc::create_owner_only_credential_file(path)
        } else {
            cigar_windows_ipc::open_owner_only_credential_file(path)
        }
        .map_err(|_| BrokerError::Unavailable);
    }
    #[cfg(unix)]
    {
        let mut options = OpenOptions::new();
        options
            .read(!write_new)
            .write(write_new)
            .create_new(write_new);
        #[cfg(unix)]
        {
            options
                .mode(0o600)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        }
        let file = options.open(path).map_err(|_| BrokerError::Unavailable)?;
        let metadata = file.metadata().map_err(|_| BrokerError::Unavailable)?;
        if !metadata.is_file() {
            return Err(BrokerError::Unavailable);
        }
        #[cfg(unix)]
        if metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.mode() & 0o7777 != 0o600
            || metadata.nlink() != 1
        {
            return Err(BrokerError::Unavailable);
        }
        Ok(file)
    }
}

fn file_hash(path: &Path, bound: usize) -> Result<String, BrokerError> {
    let mut file = protected_open(path, false)?;
    if file.metadata().map_err(|_| BrokerError::Unavailable)?.len() > bound as u64 {
        return Err(BrokerError::Quota);
    }
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 65536];
    let mut total = 0_usize;
    loop {
        let bytes = file
            .read(&mut buffer)
            .map_err(|_| BrokerError::Unavailable)?;
        if bytes == 0 {
            break;
        }
        total = total
            .checked_add(bytes)
            .filter(|n| *n <= bound)
            .ok_or(BrokerError::Quota)?;
        digest.update(buffer.get(..bytes).ok_or_else(integrity)?);
    }
    Ok(hex_bytes(&digest.finalize()))
}

fn verify_manifest(request: &Request, database: &Path, identity: &str) -> Result<(), BrokerError> {
    let mut bytes = Vec::new();
    protected_open(&request.source.directory.join("manifest.json"), false)?
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| BrokerError::Unavailable)?;
    if bytes.len() > 65536 {
        return Err(BrokerError::Quota);
    }
    let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| integrity())?;
    let capability = if request.mode == "sqlite-rows.v1" {
        "storage.sqlite-rows.v1"
    } else {
        "storage.sqlite-checkpoint.v1"
    };
    if manifest.schema != "cigar.storage-backup.v1"
        || manifest.mode != request.mode
        || manifest.domain != request.domain
        || manifest.evidence_sha256 != identity
        || manifest.required_capabilities != [capability]
        || manifest.database_sha256 != file_hash(database, request.source.max_database_bytes)?
    {
        return Err(integrity());
    }
    Ok(())
}

pub(crate) fn execute(request: Request) -> Result<serde_json::Value, BrokerError> {
    execute_with_hook(request, |_| {})
}

fn execute_with_hook(
    request: Request,
    mut boundary: impl FnMut(u8),
) -> Result<serde_json::Value, BrokerError> {
    if request.source.create_directory {
        return Err(BrokerError::InvalidInput);
    }
    let graph = request.graph.graph_limits();
    let (broker, owner) = open(
        request.domain.clone(),
        &request.mode,
        graph,
        request.retention,
        request.source.clone(),
    )?;
    let identity = evidence(&broker, request.source.max_checkpoint_bytes)?;
    owner.verify()?;
    boundary(0);
    if matches!(request.operation, Operation::Verify) {
        if request.destination.is_some() {
            return Err(BrokerError::InvalidInput);
        }
        return Ok(
            serde_json::json!({"schema":"cigar.storage-maintenance.v1","mode":request.mode,"verified":true,"evidence_sha256":identity,"source_modified":false}),
        );
    }
    if matches!(
        request.operation,
        Operation::Restore | Operation::MigrateToRows
    ) {
        verify_manifest(&request, owner.database(), &identity)?;
    }
    if matches!(request.operation, Operation::MigrateToRows)
        && request.mode != "sqlite-checkpoint.v1"
    {
        return Err(BrokerError::InvalidInput);
    }
    let destination = request
        .destination
        .as_ref()
        .ok_or(BrokerError::InvalidInput)?
        .clone();
    validate_options(&destination)?;
    if !destination.create_directory || std::fs::symlink_metadata(&destination.directory).is_ok() {
        return Err(BrokerError::InvalidInput);
    }
    if evidence(&broker, destination.max_checkpoint_bytes)? != identity {
        return Err(integrity());
    }
    let mode = if matches!(request.operation, Operation::MigrateToRows) {
        "sqlite-rows.v1"
    } else {
        &request.mode
    };
    if matches!(request.operation, Operation::MigrateToRows) {
        let (_, store, _) = rows::Rows::open_seeded(
            request.domain.clone(),
            graph,
            request.retention,
            destination.clone(),
            Some(broker),
        )?;
        drop(store);
    } else {
        let (target, created) = PrivatePath::prepare(&destination)?;
        if !created {
            return Err(BrokerError::InvalidInput);
        }
        let mut input = protected_open(owner.database(), false)?;
        let mut output_options = OpenOptions::new();
        output_options.write(true);
        #[cfg(unix)]
        output_options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
        target.verify(&destination)?;
        let mut output = output_options
            .open(&target.database)
            .map_err(|_| BrokerError::Unavailable)?;
        let length = input
            .metadata()
            .map_err(|_| BrokerError::Unavailable)?
            .len();
        if length > destination.max_database_bytes as u64 {
            return Err(BrokerError::Quota);
        }
        if std::io::copy(
            &mut std::io::Read::by_ref(&mut input).take(destination.max_database_bytes as u64 + 1),
            &mut output,
        )
        .map_err(|_| BrokerError::Unavailable)?
            != length
        {
            return Err(integrity());
        }
        output.sync_all().map_err(|_| BrokerError::Unavailable)?;
        target.verify(&destination)?;
        target.sync_creation()?;
    }
    boundary(1);
    owner.verify()?;
    let mut verify_options = destination.clone();
    verify_options.create_directory = false;
    let (copy, copy_owner) = open(
        request.domain.clone(),
        mode,
        graph,
        request.retention,
        verify_options,
    )?;
    if evidence(&copy, destination.max_checkpoint_bytes)? != identity {
        return Err(integrity());
    }
    boundary(2);
    let manifest = Manifest {
        schema: "cigar.storage-backup.v1".into(),
        mode: mode.into(),
        domain: request.domain,
        database_sha256: file_hash(copy_owner.database(), destination.max_database_bytes)?,
        evidence_sha256: identity.clone(),
        required_capabilities: vec![if mode == "sqlite-rows.v1" {
            "storage.sqlite-rows.v1".into()
        } else {
            "storage.sqlite-checkpoint.v1".into()
        }],
    };
    let bytes = serde_json::to_vec(&manifest).map_err(|_| integrity())?;
    if bytes.len() > 65536 {
        return Err(BrokerError::Quota);
    }
    let mut marker = protected_open(&destination.directory.join("manifest.json"), true)?;
    marker
        .write_all(&bytes)
        .map_err(|_| BrokerError::Unavailable)?;
    marker.sync_all().map_err(|_| BrokerError::Unavailable)?;
    #[cfg(unix)]
    File::open(&destination.directory)
        .map_err(|_| BrokerError::Unavailable)?
        .sync_all()
        .map_err(|_| BrokerError::Unavailable)?;
    copy_owner.verify()?;
    boundary(3);
    Ok(
        serde_json::json!({"schema":"cigar.storage-maintenance.v1","mode":mode,"verified":true,"evidence_sha256":identity,"source_modified":false,"activation":"explicit","failed_output_policy":"retain and reject until verified"}),
    )
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
    use super::*;
    use cigar_context::ContextViewSpec;
    use cigar_context::broker::{AgentGrantSpec, AgentLimits, SourceOrigin, SourceProvenance};
    use cigar_context::{ContextRequest, Document, Utf8ByteCounter};

    fn request(
        operation: &str,
        root: &Path,
        source: &str,
        destination: Option<&str>,
        mode: &str,
    ) -> Request {
        serde_json::from_value(serde_json::json!({"operation":operation,"domain":"offline","mode":mode,"source":{"directory":root.join(source)},"destination":destination.map(|name| serde_json::json!({"directory":root.join(name),"create_directory":true}))})).unwrap()
    }

    fn original(root: &Path) -> (ContextBroker, Store) {
        let mut options = BrokerStorageOptions::new(root.join("source"));
        options.create_directory = true;
        let (mut broker, mut store, _) = Store::open(
            "offline".into(),
            GraphLimits::default(),
            BrokerLimits::default(),
            options,
        )
        .unwrap();
        let before = broker.host_source_revision("docs").unwrap();
        broker
            .host_replace_source(
                "docs",
                &before,
                vec![Document::new("a", "docs", "private offline evidence")],
                SourceProvenance {
                    authority: "host".into(),
                    upstream_revision: "one".into(),
                    observed_at_ms: 1,
                    valid_until_ms: None,
                    origin: SourceOrigin::Host,
                    derived_from: vec![],
                },
            )
            .unwrap();
        store
            .commit(
                &broker,
                &Event {
                    receipt: None,
                    operation: super::super::Operation::ReplaceSource,
                    epoch: broker.epoch().into(),
                    expected: BTreeMap::from([("docs".into(), before)]),
                    resulting: BTreeMap::from([(
                        "docs".into(),
                        broker.host_source_revision("docs").unwrap(),
                    )]),
                },
            )
            .unwrap();
        (broker, store)
    }

    #[test]
    fn verify_backup_restore_migrate_are_read_only_and_preserve_evidence() {
        let root = tempfile::tempdir().unwrap();
        let (_, store) = original(root.path());
        drop(store);
        let path = root.path().join("source/broker.sqlite3");
        let before = file_hash(&path, usize::MAX).unwrap();
        let verified = execute(request(
            "verify",
            root.path(),
            "source",
            None,
            "sqlite-checkpoint.v1",
        ))
        .unwrap();
        execute(request(
            "backup",
            root.path(),
            "source",
            Some("backup"),
            "sqlite-checkpoint.v1",
        ))
        .unwrap();
        execute(request(
            "restore",
            root.path(),
            "backup",
            Some("restored"),
            "sqlite-checkpoint.v1",
        ))
        .unwrap();
        let migrated = execute(request(
            "migrate_to_rows",
            root.path(),
            "backup",
            Some("migrated"),
            "sqlite-checkpoint.v1",
        ))
        .unwrap();
        assert_eq!(migrated["evidence_sha256"], verified["evidence_sha256"]);
        assert_eq!(before, file_hash(&path, usize::MAX).unwrap());
        let options = BrokerStorageOptions::new(root.path().join("migrated"));
        let (mut broker, _store, _) = rows::Rows::open(
            "offline".into(),
            GraphLimits::default(),
            BrokerLimits::default(),
            options,
        )
        .unwrap();
        assert_eq!(broker.host_source_revision("docs").unwrap().version, 1);
        let credential = broker
            .host_grant(AgentGrantSpec {
                view: ContextViewSpec {
                    id: "agent".into(),
                    allowed_sources: std::collections::BTreeSet::from(["docs".into()]),
                    writable_sources: std::collections::BTreeSet::new(),
                    policy_revision: "one".into(),
                },
                limits: AgentLimits::default(),
                lease_ms: 60000,
            })
            .unwrap();
        assert!(
            broker
                .compile(
                    &credential,
                    &ContextRequest {
                        query: "evidence".into(),
                        ..ContextRequest::default()
                    },
                    &Utf8ByteCounter
                )
                .unwrap()
                .rendered
                .contains("private offline evidence")
        );
    }

    #[test]
    fn active_owner_crossdomain_existing_output_and_missing_sources_fail() {
        let root = tempfile::tempdir().unwrap();
        let (_, store) = original(root.path());
        assert!(
            execute(request(
                "verify",
                root.path(),
                "source",
                None,
                "sqlite-checkpoint.v1"
            ))
            .is_err()
        );
        drop(store);
        let mut wrong = request(
            "verify",
            root.path(),
            "source",
            None,
            "sqlite-checkpoint.v1",
        );
        wrong.domain = "wrong".into();
        assert!(execute(wrong).is_err());
        assert!(
            execute(request(
                "backup",
                root.path(),
                "source",
                Some("source"),
                "sqlite-checkpoint.v1"
            ))
            .is_err()
        );
        assert!(
            execute(request(
                "verify",
                root.path(),
                "absent",
                None,
                "sqlite-checkpoint.v1"
            ))
            .is_err()
        );
        assert!(!root.path().join("absent").exists());
    }

    #[test]
    fn missing_corrupt_manifest_or_truncated_store_never_activates_output() {
        let root = tempfile::tempdir().unwrap();
        let (_, store) = original(root.path());
        drop(store);
        assert!(
            execute(request(
                "restore",
                root.path(),
                "source",
                Some("rejected"),
                "sqlite-checkpoint.v1"
            ))
            .is_err()
        );
        assert!(!root.path().join("rejected").exists());
        execute(request(
            "backup",
            root.path(),
            "source",
            Some("backup"),
            "sqlite-checkpoint.v1",
        ))
        .unwrap();
        std::fs::write(root.path().join("backup/manifest.json"), b"{}").unwrap();
        assert!(
            execute(request(
                "restore",
                root.path(),
                "backup",
                Some("rejected"),
                "sqlite-checkpoint.v1"
            ))
            .is_err()
        );
        assert!(!root.path().join("rejected").exists());
        let file = OpenOptions::new()
            .write(true)
            .open(root.path().join("backup/broker.sqlite3"))
            .unwrap();
        file.set_len(128).unwrap();
        assert!(
            execute(request(
                "verify",
                root.path(),
                "backup",
                None,
                "sqlite-checkpoint.v1"
            ))
            .is_err()
        );
    }

    #[test]
    fn interrupted_migration_outputs_remain_unverified_and_source_bytes_unchanged() {
        for interrupted in 0..=3 {
            let root = tempfile::tempdir().unwrap();
            let (_, store) = original(root.path());
            drop(store);
            execute(request(
                "backup",
                root.path(),
                "source",
                Some("backup"),
                "sqlite-checkpoint.v1",
            ))
            .unwrap();
            let before = file_hash(&root.path().join("backup/broker.sqlite3"), usize::MAX).unwrap();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                execute_with_hook(
                    request(
                        "migrate_to_rows",
                        root.path(),
                        "backup",
                        Some("migrated"),
                        "sqlite-checkpoint.v1",
                    ),
                    |at| {
                        if at == interrupted {
                            panic!("migration boundary")
                        }
                    },
                )
            }));
            assert!(result.is_err());
            assert_eq!(
                before,
                file_hash(&root.path().join("backup/broker.sqlite3"), usize::MAX).unwrap()
            );
            if interrupted < 3 {
                assert!(!root.path().join("migrated/manifest.json").exists());
                assert!(
                    execute(request(
                        "restore",
                        root.path(),
                        "migrated",
                        Some("recovered"),
                        "sqlite-rows.v1"
                    ))
                    .is_err()
                );
            } else {
                execute(request(
                    "restore",
                    root.path(),
                    "migrated",
                    Some("recovered"),
                    "sqlite-rows.v1",
                ))
                .unwrap();
            }
        }
    }
}
