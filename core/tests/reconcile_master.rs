use arborsync_core::LoadedMaster;
use arborsync_core::LocalEvent;
use arborsync_core::hash::DirNode;
use arborsync_core::master::{Master, Reply};
use arborsync_core::merkle::{DirChild, dir_node, empty_dir_node, file_node};
use arborsync_core::meta::{EntryKind, hash_bytes};
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::recovery::{
    EpochId, MasterRecoveryMark, SealedEpoch, WireRecoveryKind,
};
use arborsync_core::test_support::{
    self, ALICE, MemoryContent, SyncSandbox, TestMaster, master_send as send, mem_store, name, p,
    slave_acl,
};

fn alice_master(sandbox: &SyncSandbox) -> TestMaster {
    test_support::alice_master(sandbox, MemoryContent::new())
}

fn subscribe() -> ProtocolMessage {
    test_support::subscribe("dev-alice", &[("src", "/src")])
}

#[test]
fn root_report_matching_empty_src_is_acked() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    send(master.handle(ALICE, subscribe()).unwrap());

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    root: empty_dir_node().into(),
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::RootAck {
            checkout_id,
            path,
            matched,
            master_root,
        } => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src"));
            assert!(matched);
            assert_eq!(master_root, empty_dir_node().into());
        }
        other => panic!("expected RootAck, got {other:?}"),
    }
}

#[test]
fn root_report_wrong_root_after_file_is_unmatched() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    send(master.handle(ALICE, subscribe()).unwrap());

    sandbox
        .tree(&sandbox.central_root())
        .file("src/hello.txt", b"hello");
    master
        .note_local(LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let live = master.meta(&p("/src/hello.txt")).unwrap().unwrap();
    let subtree = dir_node(&[DirChild::File {
        name: name("hello.txt"),
        node: file_node(&live),
    }]);

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    root: empty_dir_node().into(),
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::RootAck {
            matched,
            master_root,
            ..
        } => {
            assert!(!matched);
            assert_eq!(master_root, subtree.into());
        }
        other => panic!("expected RootAck, got {other:?}"),
    }
}

#[test]
fn dir_list_request_returns_only_direct_children() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    send(master.handle(ALICE, subscribe()).unwrap());

    sandbox
        .tree(&sandbox.central_root())
        .file("src/a/b.rs", b"nested");
    master
        .note_local(LocalEvent::Changed(p("/src/a/b.rs")))
        .unwrap();

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::DirListRequest {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    after: None,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::DirListResponse {
            checkout_id,
            path,
            entries,
            more,
            ..
        } => {
            assert!(!more);
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src"));
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].name().as_str(), "a");
            assert!(!entries.iter().any(|child| child.name().as_str() == "b.rs"));
        }
        other => panic!("expected DirListResponse, got {other:?}"),
    }
}

#[test]
fn dir_list_request_on_a_file_returns_file_announce() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    send(master.handle(ALICE, subscribe()).unwrap());

    sandbox
        .tree(&sandbox.central_root())
        .file("src/hello.txt", b"hello");
    master
        .note_local(LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let live = master.meta(&p("/src/hello.txt")).unwrap().unwrap();

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::DirListRequest {
                    checkout_id: "src".into(),
                    path: p("/src/hello.txt"),
                    after: None,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::FileAnnounce {
            checkout_id,
            path,
            new,
            basis,
            ..
        } => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src/hello.txt"));
            assert_eq!(new, live);
            assert_eq!(new.kind(), EntryKind::File);
            assert_eq!(new.content_hash(), hash_bytes(b"hello"));
            assert_eq!(basis, None);
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    }
}

#[test]
fn subscribe_with_a_stored_epoch_sends_epochs_before_ack() {
    let sandbox = SyncSandbox::new();
    let store = mem_store();
    let epoch_id = EpochId::random();
    store
        .put_recovery_mark(
            &p("/src"),
            &MasterRecoveryMark::Sealed(SealedEpoch {
                seq: 4,
                epoch_id,
                sealed_root: Some(arborsync_core::SubtreeRoot::from(DirNode::ZERO)),
                sealed_at_unix: 100,
            }),
        )
        .unwrap();
    let cfg_path = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let mut master = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap();
    match master.handle(ALICE, subscribe()).unwrap() {
        Reply::SendMany(msgs) => match &msgs[..] {
            [
                ProtocolMessage::RecoveryState { entries },
                ProtocolMessage::SubscribeAck { .. },
            ] => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].prefix, p("/src"));
                assert_eq!(entries[0].seq, 4);
                assert_eq!(entries[0].epoch_id, epoch_id);
                assert!(matches!(entries[0].kind, WireRecoveryKind::Sealed { .. }));
            }
            other => panic!("expected RecoveryState then SubscribeAck, got {other:?}"),
        },
        other => panic!("expected SendMany, got {other:?}"),
    }
}

#[test]
fn subscribe_without_an_epoch_returns_only_subscribe_ack() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    match master.handle(ALICE, subscribe()).unwrap() {
        Reply::Send(ProtocolMessage::SubscribeAck { .. }) => {}
        other => panic!("expected only SubscribeAck, got {other:?}"),
    }
}

#[test]
fn root_report_under_the_checkout_is_acked_and_a_sibling_is_rejected() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    send(master.handle(ALICE, subscribe()).unwrap());

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/src/nested"),
                    root: empty_dir_node().into(),
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::RootAck {
            checkout_id,
            path,
            matched,
            ..
        } => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src/nested"));
            assert!(matched);
        }
        other => panic!("expected RootAck, got {other:?}"),
    }

    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/other"),
                    root: empty_dir_node().into(),
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::Error { code, .. } => assert_eq!(code, "outside_central"),
        other => panic!("expected outside_central, got {other:?}"),
    }
}

#[test]
fn root_report_without_subscribe_is_an_error() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::RootReport {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    root: empty_dir_node().into(),
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::Error { code, .. } => assert_eq!(code, "not_subscribed"),
        other => panic!("expected not_subscribed, got {other:?}"),
    }
}

#[test]
fn dir_list_request_without_subscribe_is_an_error() {
    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    match send(
        master
            .handle(
                ALICE,
                ProtocolMessage::DirListRequest {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    after: None,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::Error { code, .. } => assert_eq!(code, "not_subscribed"),
        other => panic!("expected not_subscribed, got {other:?}"),
    }
}

#[test]
fn master_on_dir_list_paginates_wide_directory_with_cursor() {
    use arborsync_core::meta::FileMetadata;
    use arborsync_core::protocol::{MAX_DIR_LIST_PAYLOAD, encode_control};
    use arborsync_core::storage::CheckoutId;

    let sandbox = SyncSandbox::new();
    let mut master = alice_master(&sandbox);
    send(master.handle(ALICE, subscribe()).unwrap());

    let pad = "x".repeat(180);
    let count = 1_600usize;
    let store = master.storage_handle();
    let ck = CheckoutId::master();
    let meta = FileMetadata::file(1, 0, 0o100644, hash_bytes(b"a"));
    let expected: Vec<String> = (0..count).map(|i| format!("f{i:04}_{pad}")).collect();
    store
        .write_batch(|batch| {
            batch.put_meta(&ck, &p("/src"), &FileMetadata::directory(0, 0o040755))?;
            for entry in &expected {
                batch.put_meta(&ck, &p(&format!("/src/{entry}")), &meta)?;
            }
            Ok(())
        })
        .unwrap();

    let mut after = None;
    let mut seen = Vec::new();
    let mut pages = 0usize;
    loop {
        let resp = send(
            master
                .handle(
                    ALICE,
                    ProtocolMessage::DirListRequest {
                        checkout_id: "src".into(),
                        path: p("/src"),
                        after: after.clone(),
                    },
                )
                .unwrap(),
        );
        let wire = encode_control(&resp).expect("each page must fit control frame");
        assert!(wire.len() - 4 <= MAX_DIR_LIST_PAYLOAD);
        let ProtocolMessage::DirListResponse {
            entries,
            more,
            after: echoed,
            ..
        } = resp
        else {
            panic!("expected DirListResponse, got {resp:?}");
        };
        assert_eq!(echoed, after);
        assert!(!entries.is_empty());
        pages += 1;
        seen.extend(entries.iter().map(|e| e.name().as_str().to_string()));
        if !more {
            break;
        }
        after = Some(entries.last().unwrap().name().clone());
    }
    assert!(pages >= 2, "expected multiple pages, got {pages}");
    assert_eq!(seen, expected);

    // Cursor past the final entry returns an empty final page.
    let tail = send(
        master
            .handle(
                ALICE,
                ProtocolMessage::DirListRequest {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    after: Some(name("zzz_after_all")),
                },
            )
            .unwrap(),
    );
    match tail {
        ProtocolMessage::DirListResponse { entries, more, .. } => {
            assert!(entries.is_empty());
            assert!(!more);
        }
        other => panic!("expected empty DirListResponse, got {other:?}"),
    }
}
