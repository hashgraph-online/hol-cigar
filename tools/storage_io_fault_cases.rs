// Appended only to the hashed copy of sqlite/tests.rs in the explicit test build.
#[test]
#[ignore = "run only via the registered isolated storage I/O fault harness"]
fn explicit_io_fault_child() {
    use super::super::Persistence;
    crate::fault_vfs::install();
    let rows = std::env::var("CIGAR_EXPLICIT_TEST_CODEC").unwrap() == "rows";
    let phase = std::env::var("CIGAR_EXPLICIT_TEST_PHASE").unwrap();
    let phase = match phase.as_str() {
        "off" => "off",
        "journal-write" => "journal-write",
        "database-write" => "database-write",
        "journal-sync" => "journal-sync",
        "database-sync" => "database-sync",
        _ => panic!("unregistered phase"),
    };
    let directory = PathBuf::from(std::env::var("CIGAR_EXPLICIT_TEST_DIRECTORY").unwrap());
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    let mut opts = BrokerStorageOptions::new(&directory);
    opts.max_checkpoint_bytes = 4 * 1024 * 1024;
    opts.max_database_bytes = 16 * 1024 * 1024;
    opts.max_journal_records = 3;
    let start = |opts| {
        if rows {
            Persistence::open_rows(
                "durable-test".into(),
                GraphLimits::default(),
                BrokerLimits::default(),
                opts,
            )
        } else {
            Persistence::open(
                "durable-test".into(),
                GraphLimits::default(),
                BrokerLimits::default(),
                Some(opts),
            )
        }
    };
    let (mut broker, mut store, _) = start(opts.clone()).unwrap();
    let baseline = change(&mut broker, "old evidence: café\r\nsecond line");
    store.commit(&broker, baseline, 0).unwrap();
    let request = ContextRequest {
        query: "evidence".into(),
        ..ContextRequest::default()
    };
    let credential = grant(&mut broker);
    let old_blocks = broker
        .compile(&credential, &request, &Utf8ByteCounter)
        .unwrap()
        .context
        .snapshot()
        .blocks()
        .to_vec();
    let old_epoch = broker.epoch().to_owned();
    let prior = broker.host_source_revision("docs").unwrap();
    let mutation = change(&mut broker, "new unacknowledged evidence");
    let new_blocks = broker
        .compile(&credential, &request, &Utf8ByteCounter)
        .unwrap()
        .context
        .snapshot()
        .blocks()
        .to_vec();
    crate::fault_vfs::arm(phase);
    let outcome = store.commit(&broker, mutation, 0);
    let (calls, injected) = crate::fault_vfs::disarm();
    if phase == "off" {
        assert!(outcome.is_ok());
        assert_eq!(injected, 0);
    } else {
        assert!(outcome.is_err(), "fault did not fail commit");
        assert_eq!(injected, 1);
    }
    drop(store);
    drop(broker);
    let snapshot = |name: &str| {
        let destination = directory.join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&destination)
            .unwrap();
        for file in ["broker.sqlite3", "broker.sqlite3-journal"] {
            let source = directory.join(file);
            if source.exists() {
                assert!(fs::symlink_metadata(&source).unwrap().is_file());
                fs::copy(source, destination.join(file)).unwrap();
            }
        }
    };
    snapshot("before-recovery");
    let (mut recovered, store, restored) = start(opts).unwrap();
    assert!(restored);
    assert_ne!(old_epoch, recovered.epoch());
    let revision = recovered.host_source_revision("docs").unwrap();
    assert_eq!(
        revision.version,
        if phase == "off" {
            prior.version + 1
        } else {
            prior.version
        }
    );
    let credential = grant(&mut recovered);
    let context = recovered
        .compile(
            &credential,
            &ContextRequest {
                query: "evidence".into(),
                ..ContextRequest::default()
            },
            &Utf8ByteCounter,
        )
        .unwrap();
    assert_eq!(context.rendered.contains("old evidence"), phase != "off");
    assert_eq!(
        context.rendered.contains("new unacknowledged evidence"),
        phase == "off"
    );
    let expected = if phase == "off" {
        &new_blocks
    } else {
        &old_blocks
    };
    assert_eq!(context.context.snapshot().blocks(), expected.as_slice());
    assert_eq!(expected.len(), 1);
    assert_eq!(
        expected[0].text,
        if phase == "off" {
            "new unacknowledged evidence"
        } else {
            "old evidence: café\r\nsecond line"
        }
    );
    assert_eq!(expected[0].citations.len(), 1);
    assert_eq!(expected[0].citations[0].node_id, "fact");
    assert_eq!(expected[0].citations[0].source, "docs");
    drop(store);
    drop(recovered);
    snapshot("after-recovery");
    println!(
        "IO_FAULT_RESULT {}",
        serde_json::json!({
            "codec": if rows { "rows" } else { "checkpoint" }, "phase": phase,
            "callback_order": ["journal-write", "database-write", "journal-sync", "database-sync"],
            "calls": calls, "injected": injected, "commit_ok": outcome.is_ok(),
            "prior_version": prior.version.to_string(), "recovered_version": revision.version.to_string(),
            "fresh_epoch": true, "direct_core_test": true, "protocol_ack_witness": false,
            "physical_power_loss": false
        })
    );
}
