use arborsync_core::LoadedSlave;
use arborsync_core::LocalEvent;
use arborsync_core::config::CheckoutConfig;
use arborsync_core::keys::format_hex_key;
use arborsync_core::merkle::{DirChild, dir_node, empty_dir_node, file_node};
use arborsync_core::meta::{self, FileMetadata, hash_bytes};
use arborsync_core::path::{RESERVED_TMP, conflict_sidecar_path};
use arborsync_core::protocol::{CheckoutAck, ProtocolMessage};
use arborsync_core::recovery::{
    AppliedEpochRecord, ClearedEpoch, EpochId, RecoveryEntry, WireRecoveryKind,
};

fn sealed_epoch(prefix: &str, epoch_id: EpochId, seq: u64) -> ProtocolMessage {
    ProtocolMessage::RecoveryState {
        entries: vec![RecoveryEntry {
            prefix: p(prefix),
            epoch_id,
            seq,
            kind: WireRecoveryKind::Sealed {
                sealed_root: Some(empty_dir_node().into()),
            },
        }],
    }
}
use arborsync_core::slave::{RescanStat, Slave};
use arborsync_core::storage::CheckoutId;
use arborsync_core::test_support::{
    MASTER_PIN, MTIME, MemoryContent, SyncSandbox, TestSlave, alice_slave, mem_store, name, p,
    slave_send as send, slave_send_and_drain as send_and_drain,
};

fn subscribe_ack() -> ProtocolMessage {
    ProtocolMessage::SubscribeAck {
        checkouts: vec![CheckoutAck {
            id: "src".into(),
            central: p("/src"),
            master_root: empty_dir_node().into(),
        }],
    }
}

#[test]
fn subscribe_ack_on_empty_checkout_reports_empty_dir() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    match &send(slave.handle(subscribe_ack()).unwrap())[..] {
        [
            ProtocolMessage::RootReport {
                checkout_id,
                path,
                root,
            },
        ] => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, &p("/src"));
            assert_eq!(*root, empty_dir_node().into());
        }
        other => panic!("expected one RootReport, got {other:?}"),
    }
}

#[test]
fn subscribe_ack_rescans_leftover_disk_file_into_meta() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("leftover.txt", b"mine");

    let reply = slave.handle(subscribe_ack()).unwrap();
    let first = send_and_drain(&mut slave, reply);
    assert!(
        first.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::RootReport { path, .. } if path == &p("/src")
        )),
        "expected RootReport, got {first:?}"
    );
    assert!(
        first.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/leftover.txt")
        )),
        "expected leftover FileAnnounce, got {first:?}"
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/leftover.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"mine")
    );
}

#[test]
fn take_rescan_stats_batches_unstated_names_before_apply() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("leftover.txt", b"mine");

    slave.request_rescan("src").unwrap();
    let batch = slave.take_rescan_stats().unwrap();
    assert!(
        batch
            .iter()
            .any(|need| need.host().file_name().and_then(|n| n.to_str()) == Some("leftover.txt")),
        "expected leftover.txt in batch, got {:?}",
        batch.iter().map(|n| n.host()).collect::<Vec<_>>()
    );
    assert!(slave.take_rescan_stats().unwrap().is_empty());
    assert!(
        slave
            .meta("src", &p("/src/leftover.txt"))
            .unwrap()
            .is_none()
    );

    let stated = batch.into_iter().map(RescanStat::inspect).collect();
    slave.apply_rescan_stats(stated).unwrap();
    let hashed = slave.drain_hashes().unwrap();
    assert!(
        hashed.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/leftover.txt")
        )),
        "expected leftover FileAnnounce, got {hashed:?}"
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/leftover.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"mine")
    );
    match &slave.crawl_step().unwrap()[..] {
        [
            ProtocolMessage::RootReport {
                checkout_id, path, ..
            },
        ] => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, &p("/src"));
        }
        other => panic!("expected RootReport after hash, got {other:?}"),
    }
}

#[test]
fn take_rescan_stats_announces_every_file_in_a_wide_directory() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    for i in 0..200 {
        sandbox.tree(&local).file(&format!("f{i:03}"), b"x");
    }

    slave.request_rescan("src").unwrap();
    let mut announced = 0;
    loop {
        let batch = slave.take_rescan_stats().unwrap();
        if batch.is_empty() {
            break;
        }
        let stated = batch.into_iter().map(RescanStat::inspect).collect();
        slave.apply_rescan_stats(stated).unwrap();
        announced += slave
            .drain_hashes()
            .unwrap()
            .iter()
            .filter(|msg| {
                matches!(msg, ProtocolMessage::FileAnnounce { path, .. } if path.as_str().contains("/f"))
            })
            .count();
    }
    let _ = slave.crawl_step().unwrap();
    assert_eq!(announced, 200);
    for i in 0..200 {
        assert!(
            slave
                .meta("src", &p(&format!("/src/f{i:03}")))
                .unwrap()
                .is_some(),
            "missing /src/f{i:03}"
        );
    }
}

#[test]
fn dir_list_does_not_delete_while_rescan_is_still_walking() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: None,
            })
            .unwrap(),
    );
    slave.request_rescan("src").unwrap();
    assert!(
        send(
            slave
                .handle(ProtocolMessage::DirListResponse {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    after: None,
                    entries: vec![],
                    more: false,
                })
                .unwrap()
        )
        .iter()
        .all(|msg| !matches!(msg, ProtocolMessage::Delete { .. })),
        "dir list deleted while rescan was still walking"
    );
    assert!(slave.meta("src", &p("/src/hello.txt")).unwrap().is_some());

    loop {
        let batch = slave.take_rescan_stats().unwrap();
        if batch.is_empty() {
            break;
        }
        let stated = batch.into_iter().map(RescanStat::inspect).collect();
        slave.apply_rescan_stats(stated).unwrap();
        let _ = slave.drain_hashes().unwrap();
    }
    let _ = slave.crawl_step().unwrap();

    match &send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![],
                more: false,
            })
            .unwrap(),
    )[..]
    {
        [ProtocolMessage::FileAnnounce { path, basis, .. }] => {
            assert_eq!(path, &p("/src/hello.txt"));
            assert_eq!(*basis, None);
        }
        other => panic!("expected FileAnnounce after the walk, got {other:?}"),
    }
}

#[test]
fn dir_list_skips_delete_when_cas_accept_landed_after_the_request() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: None,
            })
            .unwrap(),
    );
    send(
        slave
            .handle(ProtocolMessage::RootAck {
                checkout_id: "src".into(),
                path: p("/src"),
                matched: false,
                master_root: empty_dir_node().into(),
            })
            .unwrap(),
    );
    send(
        slave
            .handle(ProtocolMessage::CasAccept {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                file_node: Some(file_node(&new)),
            })
            .unwrap(),
    );
    assert!(
        send(
            slave
                .handle(ProtocolMessage::DirListResponse {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    after: None,
                    entries: vec![],
                    more: false,
                })
                .unwrap()
        )
        .iter()
        .all(|msg| !matches!(msg, ProtocolMessage::Delete { .. }))
    );
    assert!(slave.meta("src", &p("/src/hello.txt")).unwrap().is_some());

    send(
        slave
            .handle(ProtocolMessage::RootAck {
                checkout_id: "src".into(),
                path: p("/src"),
                matched: false,
                master_root: empty_dir_node().into(),
            })
            .unwrap(),
    );
    match &send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![],
                more: false,
            })
            .unwrap(),
    )[..]
    {
        [ProtocolMessage::FileAnnounce { path, basis, .. }] => {
            assert_eq!(path, &p("/src/hello.txt"));
            assert_eq!(*basis, None);
        }
        other => panic!("expected FileAnnounce on a fresh listing, got {other:?}"),
    }
}

#[test]
fn root_ack_matched_true_emits_no_dir_list() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    send(slave.handle(subscribe_ack()).unwrap());
    assert_eq!(
        send(
            slave
                .handle(ProtocolMessage::RootAck {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    matched: true,
                    master_root: empty_dir_node().into(),
                })
                .unwrap()
        ),
        Vec::new()
    );
}

#[test]
fn root_ack_matched_false_requests_central_listing() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    send(slave.handle(subscribe_ack()).unwrap());
    match &send(
        slave
            .handle(ProtocolMessage::RootAck {
                checkout_id: "src".into(),
                path: p("/src"),
                matched: false,
                master_root: empty_dir_node().into(),
            })
            .unwrap(),
    )[..]
    {
        [
            ProtocolMessage::DirListRequest {
                checkout_id, path, ..
            },
        ] => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, &p("/src"));
        }
        other => panic!("expected DirListRequest, got {other:?}"),
    }
}

#[test]
fn dir_list_master_only_file_pulls_without_conflict_sidecar() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    send(slave.handle(subscribe_ack()).unwrap());

    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    match &send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![DirChild::File {
                    name: name("hello.txt"),
                    node: file_node(&new),
                }],
                more: false,
            })
            .unwrap(),
    )[..]
    {
        [
            ProtocolMessage::DirListRequest {
                checkout_id, path, ..
            },
        ] => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, &p("/src/hello.txt"));
        }
        other => panic!("expected pull DirListRequest, got {other:?}"),
    }

    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: None,
            })
            .unwrap(),
    );

    let local = slave.checkout_local("src").unwrap().join("hello.txt");
    assert_eq!(std::fs::read(&local).unwrap(), hello);
    let sidecar = conflict_sidecar_path(
        slave.checkout_local("src").unwrap(),
        &p("/src/hello.txt"),
        &hash,
    );
    assert!(!sidecar.exists());
}

#[test]
fn dir_list_kind_change_file_to_dir_replaces_the_local_file() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new,
                basis: None,
            })
            .unwrap(),
    );

    match &send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![DirChild::Directory {
                    name: name("hello.txt"),
                    node: empty_dir_node(),
                }],
                more: false,
            })
            .unwrap(),
    )[..]
    {
        [ProtocolMessage::DirListRequest { path, .. }] => {
            assert_eq!(path, &p("/src/hello.txt"));
        }
        other => panic!("expected DirListRequest, got {other:?}"),
    }

    let host = slave.checkout_local("src").unwrap().join("hello.txt");
    assert!(host.is_dir(), "kind change must replace the live file");
    assert!(std::fs::read(&host).is_err());
}

#[test]
fn dir_list_slave_only_leftover_announces_create() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("leftover.txt", b"mine");
    slave
        .note_local("src", LocalEvent::Changed(p("/src/leftover.txt")))
        .unwrap();

    match &send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![],
                more: false,
            })
            .unwrap(),
    )[..]
    {
        [
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new,
                basis,
            },
        ] => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, &p("/src/leftover.txt"));
            assert_eq!(new.content_hash(), hash_bytes(b"mine"));
            assert_eq!(*basis, None);
        }
        other => panic!("expected create FileAnnounce, got {other:?}"),
    }
}

#[test]
fn dir_list_slave_only_nested_dir_announces_the_nested_file() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("photos/album/shot.jpg", b"img");
    send(slave.handle(subscribe_ack()).unwrap());

    match &send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![],
                more: false,
            })
            .unwrap(),
    )[..]
    {
        [
            ProtocolMessage::FileAnnounce { path, basis, .. },
            ProtocolMessage::DirListRequest {
                path: walk, after, ..
            },
        ] => {
            assert_eq!(path, &p("/src/photos"));
            assert_eq!(*basis, None);
            assert_eq!(walk, &p("/src/photos"));
            assert_eq!(*after, None);
        }
        other => panic!("expected photos announce and walk, got {other:?}"),
    }

    match &send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src/photos"),
                after: None,
                entries: vec![],
                more: false,
            })
            .unwrap(),
    )[..]
    {
        [
            ProtocolMessage::FileAnnounce { path, basis, .. },
            ProtocolMessage::DirListRequest {
                path: walk, after, ..
            },
        ] => {
            assert_eq!(path, &p("/src/photos/album"));
            assert_eq!(*basis, None);
            assert_eq!(walk, &p("/src/photos/album"));
            assert_eq!(*after, None);
        }
        other => panic!("expected album announce and walk, got {other:?}"),
    }

    let reply = slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src/photos/album"),
            after: None,
            entries: vec![],
            more: false,
        })
        .unwrap();
    match &send_and_drain(&mut slave, reply)[..] {
        [
            ProtocolMessage::FileAnnounce {
                path, new, basis, ..
            },
        ] => {
            assert_eq!(path, &p("/src/photos/album/shot.jpg"));
            assert_eq!(new.content_hash(), hash_bytes(b"img"));
            assert_eq!(*basis, None);
        }
        other => panic!("expected shot.jpg FileAnnounce, got {other:?}"),
    }
}

#[test]
fn dir_list_slave_only_nested_dir_does_not_duplicate_announces() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("a/b/c/leaf.txt", b"leaf");
    slave.rescan("src").unwrap();

    let mut queue = std::collections::VecDeque::from([p("/src")]);
    let mut announced = Vec::new();
    while let Some(dir) = queue.pop_front() {
        let reply = slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: dir,
                after: None,
                entries: vec![],
                more: false,
            })
            .unwrap();
        for msg in send_and_drain(&mut slave, reply) {
            match msg {
                ProtocolMessage::FileAnnounce { path, .. } => announced.push(path),
                ProtocolMessage::DirListRequest { path, .. } => queue.push_back(path),
                other => panic!("unexpected message during nested walk: {other:?}"),
            }
        }
    }

    assert_eq!(
        announced,
        vec![
            p("/src/a"),
            p("/src/a/b"),
            p("/src/a/b/c"),
            p("/src/a/b/c/leaf.txt"),
        ]
    );
}

#[test]
fn dir_list_slave_only_with_last_synced_equal_local_announces() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: None,
            })
            .unwrap(),
    );
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        Some(file_node(&new))
    );

    let reply = slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: vec![],
            more: false,
        })
        .unwrap();
    match &send_and_drain(&mut slave, reply)[..] {
        [
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new: announced,
                basis,
            },
        ] => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, &p("/src/hello.txt"));
            assert_eq!(announced.content_hash(), hash);
            assert_eq!(*basis, None);
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    }
    assert!(
        slave
            .checkout_local("src")
            .unwrap()
            .join("hello.txt")
            .is_file(),
        "the slave copy is the only bytes left"
    );
}

#[test]
fn dir_list_under_an_unapplied_epoch_drops_the_local_file() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new,
                basis: None,
            })
            .unwrap(),
    );
    send(slave.handle(sealed_epoch("/src", EpochId::random(), 1)).unwrap());

    let reply = slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: vec![],
            more: false,
        })
        .unwrap();
    assert_eq!(send_and_drain(&mut slave, reply), Vec::new());
    assert!(
        !slave
            .checkout_local("src")
            .unwrap()
            .join("hello.txt")
            .exists(),
        "the live file is gone"
    );
}

#[test]
fn a_matched_root_ack_stores_the_generation_so_the_file_stays() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new,
                basis: None,
            })
            .unwrap(),
    );
    let epoch_id = EpochId::random();
    let epochs = sealed_epoch("/src", epoch_id, 1);
    send(slave.handle(epochs.clone()).unwrap());
    assert_eq!(
        send(
            slave
                .handle(ProtocolMessage::EpochCleared {
                    checkout_id: "src".into(),
                    epochs: vec![ClearedEpoch {
                        prefix: p("/src"),
                        epoch_id,
                        seq: 1,
                    }],
                })
                .unwrap()
        ),
        Vec::new()
    );
    let _ = slave.subscribe();
    send(slave.handle(epochs).unwrap());

    let reply = slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: vec![],
            more: false,
        })
        .unwrap();
    match &send_and_drain(&mut slave, reply)[..] {
        [ProtocolMessage::FileAnnounce { path, basis, .. }] => {
            assert_eq!(path, &p("/src/hello.txt"));
            assert_eq!(*basis, None);
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    }
    assert!(
        slave
            .checkout_local("src")
            .unwrap()
            .join("hello.txt")
            .is_file()
    );
}

#[test]
fn dir_list_outside_the_epoch_still_announces_with_basis_none() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new,
                basis: None,
            })
            .unwrap(),
    );
    send(slave.handle(sealed_epoch("/other", EpochId::random(), 1)).unwrap());

    let reply = slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: vec![],
            more: false,
        })
        .unwrap();
    match &send_and_drain(&mut slave, reply)[..] {
        [
            ProtocolMessage::FileAnnounce {
                path,
                new: announced,
                basis,
                ..
            },
        ] => {
            assert_eq!(path, &p("/src/hello.txt"));
            assert_eq!(announced.content_hash(), hash);
            assert_eq!(*basis, None);
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    }
    assert!(
        slave
            .checkout_local("src")
            .unwrap()
            .join("hello.txt")
            .is_file()
    );
}

#[test]
fn dir_list_slave_only_dir_with_last_synced_equal_local_announces() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let dir = FileMetadata::directory(MTIME, 0o040755);
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/nested"),
                new: dir.clone(),
                basis: None,
            })
            .unwrap(),
    );
    assert_eq!(
        slave.last_synced("src", &p("/src/nested")).unwrap(),
        Some(file_node(&dir))
    );

    let reply = slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: vec![],
            more: false,
        })
        .unwrap();
    match &send_and_drain(&mut slave, reply)[..] {
        [
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                basis,
                ..
            },
            ProtocolMessage::DirListRequest { path: walk, .. },
        ] => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, &p("/src/nested"));
            assert_eq!(*basis, None);
            assert_eq!(walk, &p("/src/nested"));
        }
        other => panic!("expected directory announce and walk, got {other:?}"),
    }
}

#[test]
fn dir_list_page_with_more_does_not_delete_later_names() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: None,
            })
            .unwrap(),
    );

    match &send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![DirChild::File {
                    name: name("aaa"),
                    node: file_node(&new),
                }],
                more: true,
            })
            .unwrap(),
    )[..]
    {
        [
            ProtocolMessage::DirListRequest {
                path: pull,
                after: None,
                ..
            },
            ProtocolMessage::DirListRequest {
                path: again,
                after: Some(cursor),
                ..
            },
        ] => {
            assert_eq!(pull, &p("/src/aaa"));
            assert_eq!(again, &p("/src"));
            assert_eq!(cursor.as_str(), "aaa");
        }
        other => panic!("expected pull plus next page, got {other:?}"),
    }
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        Some(file_node(&new))
    );
}

#[test]
fn subscribe_ack_reports_and_announces_before_walk_finishes() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    for i in 0..80 {
        sandbox
            .tree(&local)
            .file(&format!("f{i:02}.txt"), format!("b{i}").as_bytes());
    }

    let first = send(slave.handle(subscribe_ack()).unwrap());
    assert!(slave.crawl_pending());
    assert!(
        first
            .iter()
            .any(|msg| matches!(msg, ProtocolMessage::RootReport { .. })),
        "SubscribeAck must RootReport before the walk finishes, got {first:?}"
    );
    let hashed = slave.drain_hashes().unwrap();
    assert!(
        hashed
            .iter()
            .any(|msg| matches!(msg, ProtocolMessage::FileAnnounce { .. })),
        "one crawl step must hash leftover files before the walk finishes, got {hashed:?}"
    );

    let rest = slave.finish_crawl().unwrap();
    assert!(
        rest.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::RootReport { path, root, .. }
                if path == &p("/src") && *root != empty_dir_node().into()
        )),
        "expected RootReport after finish_crawl, got {rest:?}"
    );
    assert!(!slave.crawl_pending());
    assert!(slave.meta("src", &p("/src/f79.txt")).unwrap().is_some());
}

#[test]
fn second_subscribe_ack_emits_root_report_again() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let first = send(slave.handle(subscribe_ack()).unwrap());
    let second = send(slave.handle(subscribe_ack()).unwrap());
    match (&first[..], &second[..]) {
        (
            [ProtocolMessage::RootReport { root: a, .. }],
            [ProtocolMessage::RootReport { root: b, path, .. }],
        ) => {
            assert_eq!(a, b);
            assert_eq!(path, &p("/src"));
        }
        other => panic!("expected RootReports, got {other:?}"),
    }
}

#[test]
fn rescan_skips_arborsync_tmp_under_checkout_local() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    let tree = sandbox.tree(&local);
    tree.file(&format!("{RESERVED_TMP}/scratch"), b"tmp");
    tree.file("keep.txt", b"keep");
    slave.rescan("src").unwrap();
    assert!(slave.meta("src", &p("/src/keep.txt")).unwrap().is_some());
    assert!(
        slave
            .meta("src", &p("/src/.arborsync-tmp/scratch"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn rescan_does_not_change_last_synced() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: None,
            })
            .unwrap(),
    );
    let before = slave.last_synced("src", &p("/src/hello.txt")).unwrap();
    assert_eq!(before, Some(file_node(&new)));
    slave.rescan("src").unwrap();
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        before
    );
}

#[test]
fn a_write_after_rescan_keeps_last_synced_when_a_sibling_was_deleted() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let keep_node = accept_local_file(&mut slave, &local, "keep.txt", b"keep");
    accept_local_file(&mut slave, &local, "gone.txt", b"gone");
    std::fs::remove_file(local.join("gone.txt")).unwrap();
    slave.rescan("src").unwrap();
    assert!(slave.meta("src", &p("/src/gone.txt")).unwrap().is_none());

    std::fs::write(local.join("keep.txt"), b"keep-2").unwrap();
    slave
        .note_local("src", LocalEvent::Changed(p("/src/keep.txt")))
        .unwrap();
    slave.rescan("src").unwrap();
    assert_eq!(
        slave.last_synced("src", &p("/src/keep.txt")).unwrap(),
        Some(keep_node),
        "a cached deleted sibling was hashed into the parent"
    );
}

fn accept_local_file(
    slave: &mut Slave,
    local: &std::path::Path,
    name: &str,
    bytes: &[u8],
) -> arborsync_core::hash::FileNode {
    sandbox_file(local, name, bytes);
    let path = p(&format!("/src/{name}"));
    let created = slave
        .note_local("src", LocalEvent::Changed(path.clone()))
        .unwrap();
    let ProtocolMessage::FileAnnounce { new, .. } = &created[0] else {
        panic!("expected FileAnnounce, got {created:?}");
    };
    let node = file_node(new);
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path,
            file_node: Some(node),
        })
        .unwrap();
    node
}

fn sandbox_file(local: &std::path::Path, name: &str, bytes: &[u8]) {
    std::fs::write(local.join(name), bytes).unwrap();
}

#[test]
fn rescan_keeps_a_file_when_the_checkout_cannot_be_listed() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    let tree = sandbox.tree(&local);
    tree.file("keep.txt", b"keep");
    tree.file("gone.txt", b"gone");
    slave.rescan("src").unwrap();
    std::fs::remove_file(local.join("gone.txt")).unwrap();
    slave.rescan("src").unwrap();
    assert!(slave.meta("src", &p("/src/gone.txt")).unwrap().is_none());
    assert!(slave.meta("src", &p("/src/keep.txt")).unwrap().is_some());

    let mut perms = std::fs::metadata(&local).unwrap().permissions();
    perms.set_mode(0o000);
    std::fs::set_permissions(&local, perms).unwrap();
    let rescanned = slave.rescan("src");
    let mut perms = std::fs::metadata(&local).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&local, perms).unwrap();
    rescanned.unwrap();

    assert!(
        slave.meta("src", &p("/src/keep.txt")).unwrap().is_some(),
        "unreadable checkout cleared the index"
    );
}

#[test]
fn subscribe_ack_repairs_a_stale_parent_before_listing() {
    let sandbox = SyncSandbox::new();
    let local = sandbox.add_checkout("dev-alice", "src");
    for i in 0..80 {
        sandbox
            .tree(&local)
            .file(&format!("f{i:02}.txt"), format!("b{i}").as_bytes());
    }
    let mid = local.join("mid");
    std::fs::create_dir_all(&mid).unwrap();
    std::fs::write(mid.join("brief.md"), b"brief").unwrap();
    let src_meta = meta::collect_from_path(&local).unwrap().unwrap();
    let mid_meta = meta::collect_from_path(&mid).unwrap().unwrap();
    let brief_meta = meta::collect_from_path(&mid.join("brief.md"))
        .unwrap()
        .unwrap();

    let ck = CheckoutId::new("src");
    let empty = empty_dir_node();
    let stale_src = dir_node(&[DirChild::Directory {
        name: name("mid"),
        node: empty,
    }]);
    let stale_root = dir_node(&[DirChild::Directory {
        name: name("src"),
        node: stale_src,
    }]);
    let store = mem_store();
    store
        .write_batch(|batch| {
            batch.put_meta(&ck, &p("/"), &FileMetadata::directory(0, 0o040755))?;
            batch.put_meta(&ck, &p("/src"), &src_meta)?;
            batch.put_meta(&ck, &p("/src/mid"), &mid_meta)?;
            batch.put_meta(&ck, &p("/src/mid/brief.md"), &brief_meta)?;
            batch.put_dir_node(&ck, &p("/src/mid"), empty)?;
            batch.put_dir_node(&ck, &p("/src"), stale_src)?;
            batch.put_dir_node(&ck, &p("/"), stale_root)?;
            Ok(())
        })
        .unwrap();
    let cfg_path = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let cfg = LoadedSlave::load(&cfg_path).unwrap();
    let mut slave = Slave::open(cfg, store).unwrap();
    send(slave.handle(subscribe_ack()).unwrap());

    let listed = send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![DirChild::Directory {
                    name: name("mid"),
                    node: empty,
                }],
                more: false,
            })
            .unwrap(),
    );
    assert!(
        listed.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::DirListRequest { path, .. } if path == &p("/src/mid")
        )),
        "stale parent hash hid the indexed file, got {listed:?}"
    );
}

#[test]
fn subscribe_ack_dir_list_does_not_overwrite_offline_edit_before_hash_finishes() {
    let sandbox = SyncSandbox::new();
    let v1 = b"v1-synced";
    let v2 = b"v2-master";
    let v3 = b"v3-offline-edit";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(v1), v1.to_vec());
    bodies.offer(hash_bytes(v2), v2.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let v1_meta = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1));
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/doc.txt"),
                new: v1_meta,
                basis: None,
            })
            .unwrap(),
    );

    // Offline edit on disk without notifying the slave.
    std::fs::write(local.join("doc.txt"), v3).unwrap();

    // Reconnect: SubscribeAck starts rescan (doc.txt is queued for hashing) and emits RootReport.
    let _ = send(slave.handle(subscribe_ack()).unwrap());

    // Master's DirListResponse arrives before the background hash job completes.
    let v2_meta = FileMetadata::file(v2.len() as u64, MTIME + 1, 0o100644, hash_bytes(v2));
    let pull_reqs = send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![DirChild::File {
                    name: name("doc.txt"),
                    node: file_node(&v2_meta),
                }],
                more: false,
            })
            .unwrap(),
    );
    // Simulate master answering any pull DirListRequest before hashes finish.
    for msg in &pull_reqs {
        if let ProtocolMessage::DirListRequest { path, .. } = msg {
            if path == &p("/src/doc.txt") {
                send(
                    slave
                        .handle(ProtocolMessage::FileAnnounce {
                            checkout_id: "src".into(),
                            path: p("/src/doc.txt"),
                            new: v2_meta.clone(),
                            basis: None,
                        })
                        .unwrap(),
                );
            }
        }
    }

    let sidecar = conflict_sidecar_path(&local, &p("/src/doc.txt"), &hash_bytes(v3));
    let on_disk = std::fs::read(local.join("doc.txt")).unwrap();
    assert!(
        on_disk == v3 || sidecar.is_file(),
        "offline edit was overwritten without a sidecar; disk={:?}",
        String::from_utf8_lossy(&on_disk)
    );
}

#[test]
fn subscribe_ack_dir_list_does_not_overwrite_unwalked_local_file() {
    let sandbox = SyncSandbox::new();
    let master_bytes = b"master-copy";
    let local_bytes = b"local-unwalked-copy";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(master_bytes), master_bytes.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    // Create > STEP_BUDGET files so a file stays unwalked when SubscribeAck returns.
    for i in 0..80 {
        sandbox
            .tree(&local)
            .file(&format!("f{i:02}.txt"), local_bytes);
    }

    let _ = send(slave.handle(subscribe_ack()).unwrap());
    let target_name = (0..80)
        .map(|i| format!("f{i:02}.txt"))
        .find(|n| slave.meta("src", &p(&format!("/src/{n}"))).unwrap().is_none())
        .expect("expected at least one unindexed file while rescan is in progress");
    let target_path = p(&format!("/src/{target_name}"));

    let master_meta = FileMetadata::file(
        master_bytes.len() as u64,
        MTIME,
        0o100644,
        hash_bytes(master_bytes),
    );
    let pull_reqs = send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![DirChild::File {
                    name: name(&target_name),
                    node: file_node(&master_meta),
                }],
                more: false,
            })
            .unwrap(),
    );
    for msg in &pull_reqs {
        if let ProtocolMessage::DirListRequest { path, .. } = msg {
            if path == &target_path {
                send(
                    slave
                        .handle(ProtocolMessage::FileAnnounce {
                            checkout_id: "src".into(),
                            path: target_path.clone(),
                            new: master_meta.clone(),
                            basis: None,
                        })
                        .unwrap(),
                );
            }
        }
    }

    let sidecar = conflict_sidecar_path(&local, &target_path, &hash_bytes(local_bytes));
    let on_disk = std::fs::read(local.join(&target_name)).unwrap();
    assert!(
        on_disk == local_bytes || sidecar.is_file(),
        "unwalked local file was overwritten without a sidecar; disk={:?}",
        String::from_utf8_lossy(&on_disk)
    );
}

#[test]
fn pending_pull_announce_sidecars_local_edit_made_before_announce_arrives() {
    let sandbox = SyncSandbox::new();
    let v1 = b"v1-synced";
    let v2 = b"v2-master";
    let v3 = b"v3-local-edit";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(v1), v1.to_vec());
    bodies.offer(hash_bytes(v2), v2.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let v1_meta = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1));
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/doc.txt"),
                new: v1_meta,
                basis: None,
            })
            .unwrap(),
    );

    // Master advertises v2; slave queues a pending pull for /src/doc.txt.
    let v2_meta = FileMetadata::file(v2.len() as u64, MTIME + 1, 0o100644, hash_bytes(v2));
    let reqs = send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![DirChild::File {
                    name: name("doc.txt"),
                    node: file_node(&v2_meta),
                }],
                more: false,
            })
            .unwrap(),
    );
    assert!(reqs.iter().any(|msg| matches!(
        msg,
        ProtocolMessage::DirListRequest { path, .. } if path == &p("/src/doc.txt")
    )));

    // Before master's FileAnnounce arrives, user edits doc.txt locally and watcher indexes it.
    std::fs::write(local.join("doc.txt"), v3).unwrap();
    slave
        .note_local("src", LocalEvent::Changed(p("/src/doc.txt")))
        .unwrap();

    // Master's FileAnnounce for the pending pull arrives with basis = None.
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/doc.txt"),
                new: v2_meta,
                basis: None,
            })
            .unwrap(),
    );

    assert_eq!(std::fs::read(local.join("doc.txt")).unwrap(), v2);
    let sidecar = conflict_sidecar_path(&local, &p("/src/doc.txt"), &hash_bytes(v3));
    assert_eq!(
        std::fs::read(&sidecar).unwrap(),
        v3,
        "local edit made while pull was pending must be sidecared"
    );
}

#[test]
fn restore_drop_local_sidecars_unsynced_file() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    let unsynced = b"brand-new-unsynced-notes";
    sandbox.tree(&local).file("notes.txt", unsynced);
    slave
        .note_local("src", LocalEvent::Changed(p("/src/notes.txt")))
        .unwrap();
    assert_eq!(slave.last_synced("src", &p("/src/notes.txt")).unwrap(), None);

    send(slave.handle(sealed_epoch("/src", EpochId::random(), 1)).unwrap());
    // An unsynced checkout with local files is quarantined until adopt_central releases it.
    let (released, _) = slave.adopt_central("src", None, true).unwrap();
    assert_eq!(released, 1);
    send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![],
                more: false,
            })
            .unwrap(),
    );

    assert!(!local.join("notes.txt").exists());
    let sidecar = conflict_sidecar_path(&local, &p("/src/notes.txt"), &hash_bytes(unsynced));
    assert_eq!(
        std::fs::read(&sidecar).unwrap(),
        unsynced,
        "unsynced local file dropped by restore must be sidecared"
    );
}

#[test]
fn restore_drop_local_sidecars_modified_and_unsynced_files_inside_dir() {
    let sandbox = SyncSandbox::new();
    let v1 = b"v1-synced";
    let v2 = b"v2-edited-locally";
    let brand_new = b"brand-new-in-dir";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(v1), v1.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/folder"),
                new: FileMetadata::directory(MTIME, 0o040755),
                basis: None,
            })
            .unwrap(),
    );
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/folder/edited.txt"),
                new: FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1)),
                basis: None,
            })
            .unwrap(),
    );
    std::fs::write(local.join("folder/edited.txt"), v2).unwrap();
    slave
        .note_local("src", LocalEvent::Changed(p("/src/folder/edited.txt")))
        .unwrap();
    sandbox.tree(&local).file("folder/sub/new.txt", brand_new);
    slave
        .note_local("src", LocalEvent::Changed(p("/src/folder/sub/new.txt")))
        .unwrap();

    send(slave.handle(sealed_epoch("/src", EpochId::random(), 1)).unwrap());
    send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![],
                more: false,
            })
            .unwrap(),
    );

    assert!(!local.join("folder").exists());
    let edited_sidecar =
        conflict_sidecar_path(&local, &p("/src/folder/edited.txt"), &hash_bytes(v2));
    assert_eq!(std::fs::read(&edited_sidecar).unwrap(), v2);
    let new_sidecar = conflict_sidecar_path(
        &local,
        &p("/src/folder/sub/new.txt"),
        &hash_bytes(brand_new),
    );
    assert_eq!(std::fs::read(&new_sidecar).unwrap(), brand_new);
}

#[test]
fn steady_kind_mismatch_without_last_synced_does_not_wipe_local_dir_without_sidecar() {
    let sandbox = SyncSandbox::new();
    let local_bytes = b"important-local-child";
    let master_bytes = b"master-file-at-same-name";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(master_bytes), master_bytes.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    sandbox.tree(&local).file("item/keep.txt", local_bytes);
    slave.rescan("src").unwrap();
    assert_eq!(slave.last_synced("src", &p("/src/item")).unwrap(), None);

    let master_file = FileMetadata::file(
        master_bytes.len() as u64,
        MTIME,
        0o100644,
        hash_bytes(master_bytes),
    );
    let out = send(
        slave
            .handle(ProtocolMessage::DirListResponse {
                checkout_id: "src".into(),
                path: p("/src"),
                after: None,
                entries: vec![DirChild::File {
                    name: name("item"),
                    node: file_node(&master_file),
                }],
                more: false,
            })
            .unwrap(),
    );

    // Must not have deleted item/keep.txt without sidecaring it (should AnnounceCas instead).
    let sidecar = conflict_sidecar_path(&local, &p("/src/item/keep.txt"), &hash_bytes(local_bytes));
    assert!(
        local.join("item/keep.txt").is_file() || sidecar.is_file(),
        "steady kind mismatch with last_synced=None wiped local directory without sidecar; out={out:?}"
    );
}

#[test]
fn matched_root_ack_on_one_checkout_does_not_mark_epoch_applied_for_overlapping_checkout() {
    let sandbox = SyncSandbox::new();
    let overlap = sandbox.overlap_backup_slave();
    let cfg_path = sandbox.write_slave_config(
        "backup-1",
        vec![
            CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: overlap.src.to_string_lossy().into_owned(),
            },
            CheckoutConfig {
                id: "bak".into(),
                central: "/".into(),
                local: overlap.bak.to_string_lossy().into_owned(),
            },
        ],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let old = b"pre-restore-deleted-file";
    let hash = hash_bytes(old);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, old.to_vec());
    let cfg = LoadedSlave::load(&cfg_path).unwrap();
    let mut slave = TestSlave::new(Slave::open(cfg, mem_store()).unwrap(), bodies);

    // `bak` holds /src/old.txt (synced before the restore); `src` does not.
    send(
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "bak".into(),
                path: p("/src/old.txt"),
                new: FileMetadata::file(old.len() as u64, MTIME, 0o100644, hash),
                basis: None,
            })
            .unwrap(),
    );
    assert!(
        slave
            .checkout_local("bak")
            .unwrap()
            .join("src/old.txt")
            .is_file()
    );

    let epoch_id = EpochId::random();
    let epochs = sealed_epoch("/src", epoch_id, 1);
    send(slave.handle(epochs.clone()).unwrap());

    // `src` matches master immediately and is cleared for epoch 1.
    send(
        slave
            .handle(ProtocolMessage::EpochCleared {
                checkout_id: "src".into(),
                epochs: vec![ClearedEpoch {
                    prefix: p("/src"),
                    epoch_id,
                    seq: 1,
                }],
            })
            .unwrap(),
    );

    // Even after a reconnect before `bak` finishes reconciling, `bak` must still
    // treat `/src` as unapplied generation 1 and drop `/src/old.txt` rather than
    // re-announcing it to master.
    let _ = slave.subscribe();
    send(slave.handle(epochs).unwrap());

    let reply = slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "bak".into(),
            path: p("/src"),
            after: None,
            entries: vec![],
            more: false,
        })
        .unwrap();
    let out = send_and_drain(&mut slave, reply);
    assert!(
        !out.iter()
            .any(|msg| matches!(msg, ProtocolMessage::FileAnnounce { .. })),
        "overlapping checkout `bak` must not re-announce pre-restore file: {out:?}"
    );
    assert!(
        !slave
            .checkout_local("bak")
            .unwrap()
            .join("src/old.txt")
            .exists(),
        "overlapping checkout `bak` must drop pre-restore file under restore authority"
    );
}

#[test]
fn reset_session_state_unblocks_rescan_after_aborted_mid_stat_and_mid_hash() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("a.txt", b"alpha");
    sandbox.tree(&local).file("b.txt", b"beta");

    // 1) Abort mid-stat: take_rescan_stats sets inflight_stat > 0, then session drops.
    slave.request_rescan("src").unwrap();
    let dropped_stat_batch = slave.take_rescan_stats().unwrap();
    assert!(!dropped_stat_batch.is_empty());
    assert!(!slave.rescan_wants_stat());
    drop(dropped_stat_batch);

    // Without reset, start_rescan/rescan_wants_stat would stay wedged.
    // Calling reset_session_state (and re-subscribing) unblocks rescan completely.
    slave.reset_session_state();
    let _ = slave.subscribe();
    let ack = ProtocolMessage::SubscribeAck {
        checkouts: vec![CheckoutAck {
            id: "src".into(),
            central: p("/src"),
            master_root: empty_dir_node().into(),
        }],
    };
    let _ = slave.handle(ack.clone()).unwrap();
    let hashed = slave.drain_hashes().unwrap();
    let _ = slave.finish_crawl().unwrap();
    assert!(
        hashed.iter().any(|msg| matches!(msg, ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/a.txt")))
            || slave.meta("src", &p("/src/a.txt")).unwrap().is_some(),
        "a.txt must be indexed after mid-stat reset"
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/a.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"alpha")
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/b.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"beta")
    );

    // 2) Abort mid-hash: stats applied and awaiting_hash populated, then hash jobs dropped.
    sandbox.tree(&local).file("c.txt", b"gamma");
    sandbox.tree(&local).file("d.txt", b"delta");
    slave.request_rescan("src").unwrap();
    loop {
        let batch = slave.take_rescan_stats().unwrap();
        if batch.is_empty() {
            break;
        }
        let stated = batch.into_iter().map(RescanStat::inspect).collect();
        slave.apply_rescan_stats(stated).unwrap();
    }
    let dropped_jobs = slave.take_hash_jobs();
    assert_eq!(dropped_jobs.len(), 2);
    drop(dropped_jobs);
    // Rescan is now waiting on the dropped hashes.
    assert!(!slave.should_step_crawl(false));

    // Resetting session state clears the wedged walk and hash queues.
    slave.reset_session_state();
    assert!(!slave.crawl_pending());
    let _ = slave.subscribe();
    let _ = slave.handle(ack).unwrap();
    let _ = slave.drain_hashes().unwrap();
    let _ = slave.finish_crawl().unwrap();
    assert_eq!(
        slave
            .meta("src", &p("/src/c.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"gamma")
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/d.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"delta")
    );
}

#[test]
fn apply_rescan_stats_mid_batch_error_aborts_walk_instead_of_wedging() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("good.txt", b"ok");
    sandbox.tree(&local).file("locked/secret.txt", b"hidden");

    slave.request_rescan("src").unwrap();
    let locked_dir = local.join("locked");

    // Step until we get the batch containing `locked/secret.txt`.
    let mut hit_err = false;
    loop {
        let batch = slave.take_rescan_stats().unwrap();
        if batch.is_empty() {
            break;
        }
        let has_secret = batch
            .iter()
            .any(|s| s.host().file_name().and_then(|n| n.to_str()) == Some("secret.txt"));
        if has_secret {
            std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
            let stated = batch.into_iter().map(RescanStat::inspect).collect();
            std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let res = slave.apply_rescan_stats(stated);
            if res.is_err() {
                hit_err = true;
                break;
            }
        } else {
            let stated = batch.into_iter().map(RescanStat::inspect).collect();
            slave.apply_rescan_stats(stated).unwrap();
            let _ = slave.drain_hashes().unwrap();
        }
    }

    // Even if running as root (where chmod 000 may not produce EACCES), verify abort_rescan
    // / post-error recovery leaves rescan completely usable.
    if hit_err {
        assert!(
            !slave.crawl_pending(),
            "mid-batch error must abort the broken rescan walk"
        );
    } else {
        slave.abort_rescan("src");
    }

    slave.request_rescan("src").unwrap();
    let _ = slave.finish_crawl().unwrap();
    assert_eq!(
        slave
            .meta("src", &p("/src/good.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"ok")
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/locked/secret.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"hidden")
    );
}

#[test]
fn commit_rescan_staleness_guard_preserves_concurrent_remote_update_and_delete() {
    let sandbox = SyncSandbox::new();
    let v1 = b"version-1-bytes";
    let v2 = b"version-2-newer-remote";
    let slow_v1 = b"slow-file-v1";
    let slow_v2 = b"slow-file-remote-v2";
    let del_v1 = b"deleted-concurrently";
    let mut bodies = MemoryContent::new();
    for b in [v1.as_slice(), v2.as_slice(), slow_v1.as_slice(), slow_v2.as_slice(), del_v1.as_slice()] {
        bodies.offer(hash_bytes(b), b.to_vec());
    }
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let keep_v1 = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1));
    let del_meta = FileMetadata::file(del_v1.len() as u64, MTIME, 0o100644, hash_bytes(del_v1));
    let slow_meta = FileMetadata::file(slow_v1.len() as u64, MTIME, 0o100644, hash_bytes(slow_v1));
    for (path, meta) in [
        ("/src/keep.txt", keep_v1.clone()),
        ("/src/del.txt", del_meta.clone()),
        ("/src/slow.txt", slow_meta.clone()),
    ] {
        slave
            .handle(ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p(path),
                new: meta,
                basis: None,
            })
            .unwrap();
    }

    // Mutate slow.txt locally on disk (without informing slave) so rescan queues a HashNeed
    // and stays open in awaiting_hash after recording keep.txt and del.txt as stat hits.
    std::fs::write(local.join("slow.txt"), b"slow-local-edit-longer").unwrap();

    slave.request_rescan("src").unwrap();
    while slave.rescan_wants_stat() {
        let batch = slave.take_rescan_stats().unwrap();
        let stated = batch.into_iter().map(RescanStat::inspect).collect();
        let _ = slave.apply_rescan_stats(stated).unwrap();
    }
    let hash_jobs = slave.take_hash_jobs();
    assert_eq!(hash_jobs.len(), 1, "expected one pending hash job for slow.txt");
    // Run the hash off-lock BEFORE the concurrent remote updates arrive.
    let stale_done = hash_jobs.into_iter().next().unwrap().run();

    // While rescan is paused mid-flight, master concurrently updates keep.txt,
    // deletes del.txt, and updates slow.txt.
    let keep_v2 = FileMetadata::file(v2.len() as u64, MTIME + 2, 0o100644, hash_bytes(v2));
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/keep.txt"),
            new: keep_v2.clone(),
            basis: Some(file_node(&keep_v1)),
        })
        .unwrap();
    slave
        .handle(ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: p("/src/del.txt"),
            basis: file_node(&del_meta),
        })
        .unwrap();
    let slow_remote = FileMetadata::file(
        slow_v2.len() as u64,
        MTIME + 3,
        0o100644,
        hash_bytes(slow_v2),
    );
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/slow.txt"),
            new: slow_remote.clone(),
            basis: Some(file_node(&slow_meta)),
        })
        .unwrap();

    // Now deliver the stale hash completion and let commit_rescan finish.
    let _ = slave.commit_hashed(stale_done).unwrap();
    let _ = slave.finish_crawl().unwrap();

    // Staleness guard must preserve newer remote rows and never resurrect deleted rows.
    assert_eq!(
        slave.meta("src", &p("/src/keep.txt")).unwrap(),
        Some(keep_v2),
        "slow rescan must not overwrite newer remote update for keep.txt"
    );
    assert_eq!(
        slave.meta("src", &p("/src/del.txt")).unwrap(),
        None,
        "slow rescan must not resurrect concurrently deleted del.txt"
    );
    assert_eq!(
        slave.meta("src", &p("/src/slow.txt")).unwrap(),
        Some(slow_remote),
        "stale rescan hash must not overwrite newer remote update for slow.txt"
    );
}

#[test]
fn slave_on_dir_list_cursor_pagination_reconciles_each_page_window_and_local_tail() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    // Seed local files spanning before page 1, matching page 1, between pages, and after page 2.
    sandbox.tree(&local).file("a_local_only.txt", b"a-local");
    sandbox.tree(&local).file("b_shared.txt", b"b-same");
    sandbox.tree(&local).file("d_mid_local.txt", b"d-local");
    sandbox.tree(&local).file("z_tail_local.txt", b"z-local");

    let reply = slave.handle(subscribe_ack()).unwrap();
    let _ = send_and_drain(&mut slave, reply);

    let b_meta = slave.meta("src", &p("/src/b_shared.txt")).unwrap().unwrap();
    let c_master = DirChild::File {
        name: name("c_master_only.txt"),
        node: file_node(&FileMetadata::file(3, MTIME, 0o100644, hash_bytes(b"ccc"))),
    };
    let e_master = DirChild::File {
        name: name("e_master_only.txt"),
        node: file_node(&FileMetadata::file(3, MTIME, 0o100644, hash_bytes(b"eee"))),
    };

    // Page 1 covers entries up through `c_master_only.txt` (`more: true`).
    let page1_reply = slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: vec![
                DirChild::File {
                    name: name("b_shared.txt"),
                    node: file_node(&b_meta),
                },
                c_master,
            ],
            more: true,
        })
        .unwrap();
    let page1_out = send_and_drain(&mut slave, page1_reply);

    // Page 1 must announce `a_local_only.txt`, request `c_master_only.txt`, and request page 2
    // after `c_master_only.txt` — while NOT touching `d_mid_local.txt` or `z_tail_local.txt` yet.
    assert!(page1_out.iter().any(|m| matches!(
        m,
        ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/a_local_only.txt")
    )));
    assert!(page1_out.iter().any(|m| matches!(
        m,
        ProtocolMessage::DirListRequest { path, after: None, .. } if path == &p("/src/c_master_only.txt")
    )));
    assert!(page1_out.iter().any(|m| matches!(
        m,
        ProtocolMessage::DirListRequest { path, after: Some(cursor), .. }
            if path == &p("/src") && cursor == &name("c_master_only.txt")
    )));
    assert!(!page1_out.iter().any(|m| matches!(
        m,
        ProtocolMessage::FileAnnounce { path, .. }
            if path == &p("/src/d_mid_local.txt") || path == &p("/src/z_tail_local.txt")
    )));

    // Page 2 covers entries strictly after `c_master_only.txt` (`more: false`), so both
    // `d_mid_local.txt` and `z_tail_local.txt` are announced and `e_master_only.txt` is pulled.
    let page2_reply = slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: Some(name("c_master_only.txt")),
            entries: vec![e_master],
            more: false,
        })
        .unwrap();
    let page2_out = send_and_drain(&mut slave, page2_reply);

    assert!(page2_out.iter().any(|m| matches!(
        m,
        ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/d_mid_local.txt")
    )));
    assert!(page2_out.iter().any(|m| matches!(
        m,
        ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/z_tail_local.txt")
    )));
    assert!(page2_out.iter().any(|m| matches!(
        m,
        ProtocolMessage::DirListRequest { path, after: None, .. } if path == &p("/src/e_master_only.txt")
    )));
    assert!(!page2_out.iter().any(|m| matches!(
        m,
        ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/a_local_only.txt")
    )));
}

#[test]
fn restore_authority_blocks_announces_and_defers_epoch_seal_until_rescan_finishes() {
    let sandbox = SyncSandbox::new();
    let v1 = b"restored-v1";
    let h1 = hash_bytes(v1);
    let mut bodies = MemoryContent::new();
    bodies.offer(h1, v1.to_vec());
    let store = mem_store();
    let src_dir = sandbox.add_checkout("dev-alice", "src");
    let cfg_path = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: src_dir.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let mut slave = TestSlave::new(
        Slave::open(LoadedSlave::load(&cfg_path).unwrap(), store.clone()).unwrap(),
        bodies,
    );
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    let ck = CheckoutId::new("src");

    let v1_meta = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, h1);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            new: v1_meta.clone(),
            basis: None,
        })
        .unwrap();

    // Offline local changes while disconnected: edit a.txt and create offline.txt.
    std::fs::write(local.join("a.txt"), b"offline-edit-v2").unwrap();
    std::fs::write(local.join("offline.txt"), b"offline-only").unwrap();

    // Reconnect: receive RecoveryState [/src @ seq 1] then SubscribeAck.
    let epoch_id = EpochId::random();
    let _ = slave.subscribe();
    let _ = slave
        .handle(sealed_epoch("/src", epoch_id, 1))
        .unwrap();
    let ack_reply = slave
        .handle(ProtocolMessage::SubscribeAck {
            checkouts: vec![CheckoutAck {
                id: "src".into(),
                central: p("/src"),
                master_root: empty_dir_node().into(),
            }],
        })
        .unwrap();
    let ack_msgs = send(ack_reply);
    assert!(
        !ack_msgs.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { .. }
                | ProtocolMessage::Delete { .. }
                | ProtocolMessage::Rename { .. }
        )),
        "rescan under Restore authority must not emit FileAnnounce/Delete/Rename: {ack_msgs:?}"
    );

    // Rescan is still awaiting hash jobs for offline edits!
    // An early RootAck(matched: true) MUST NOT clear applied_recovery while rescanning.
    let jobs = slave.take_hash_jobs();
    assert!(!jobs.is_empty(), "expected pending rescan hash jobs");
    let _ = slave
        .handle(ProtocolMessage::RootAck {
            checkout_id: "src".into(),
            path: p("/src"),
            matched: true,
            master_root: empty_dir_node().into(),
        })
        .unwrap();
    assert_eq!(
        store.applied_recovery(&ck, &p("/src")).unwrap(),
        None,
        "on_root_ack must not seal applied_recovery while rescan is still in progress"
    );

    // Local watch events under Restore authority must also not emit announces/deletes/renames.
    std::fs::write(local.join("watch_edit.txt"), b"watch").unwrap();
    let local_out = slave
        .note_local("src", LocalEvent::Changed(p("/src/watch_edit.txt")))
        .unwrap();
    assert!(
        local_out.is_empty(),
        "local Changed under Restore must not emit FileAnnounce: {local_out:?}"
    );
    std::fs::rename(local.join("watch_edit.txt"), local.join("watch_moved.txt")).unwrap();
    let ren_out = slave
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/watch_edit.txt"),
                to: p("/src/watch_moved.txt"),
            },
        )
        .unwrap();
    assert!(
        ren_out.is_empty(),
        "local Renamed under Restore must not emit Rename/Delete/Announce: {ren_out:?}"
    );
    std::fs::remove_file(local.join("watch_moved.txt")).unwrap();
    let del_out = slave
        .note_local("src", LocalEvent::Removed(p("/src/watch_moved.txt")))
        .unwrap();
    assert!(
        del_out.is_empty(),
        "local Removed under Restore must not emit Delete: {del_out:?}"
    );

    // Complete rescan hashes and crawl: still zero FileAnnounces emitted!
    let dones: Vec<_> = jobs.into_iter().map(|n| n.run()).collect();
    let hash_out = slave.commit_hashed_batch(dones).unwrap();
    assert!(
        hash_out.is_empty(),
        "rescan hash completions under Restore must not emit FileAnnounce: {hash_out:?}"
    );
    let crawl_out = slave.finish_crawl().unwrap();
    assert!(
        !crawl_out
            .iter()
            .any(|m| matches!(m, ProtocolMessage::FileAnnounce { .. })),
        "finish_crawl under Restore must not emit FileAnnounce: {crawl_out:?}"
    );
    assert!(
        crawl_out.iter().any(|m| matches!(
            m,
            ProtocolMessage::RecoveryRootReport { checkout_id, .. }
                | ProtocolMessage::RootReport { checkout_id, .. }
                if checkout_id == "src"
        )),
        "expected convergence report from finish_crawl, got {crawl_out:?}"
    );

    // Once rescan is complete, master confirms clearance via EpochCleared.
    let _ = slave
        .handle(ProtocolMessage::EpochCleared {
            checkout_id: "src".into(),
            epochs: vec![ClearedEpoch {
                prefix: p("/src"),
                epoch_id,
                seq: 1,
            }],
        })
        .unwrap();
    assert_eq!(
        store.applied_recovery(&ck, &p("/src")).unwrap(),
        Some(AppliedEpochRecord { epoch_id, seq: 1 })
    );
}

#[test]
fn multi_checkout_subscribe_ack_emits_no_duplicate_root_reports() {
    let sandbox = SyncSandbox::new();
    let dir_a = sandbox.add_checkout("dev-alice", "a");
    let dir_b = sandbox.add_checkout("dev-alice", "b");
    // `a` is empty (finishes rescan inside step_crawl), `b` has a file needing hash (stays rescanning).
    sandbox.tree(&dir_b).file("pending.txt", b"needs-hash");

    let cfg_path = sandbox.write_slave_config(
        "dev-alice",
        vec![
            CheckoutConfig {
                id: "a".into(),
                central: "/a".into(),
                local: dir_a.to_string_lossy().into_owned(),
            },
            CheckoutConfig {
                id: "b".into(),
                central: "/b".into(),
                local: dir_b.to_string_lossy().into_owned(),
            },
        ],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let mut slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), mem_store()).unwrap();
    let _ = slave.subscribe();
    let reply = slave
        .handle(ProtocolMessage::SubscribeAck {
            checkouts: vec![
                CheckoutAck {
                    id: "a".into(),
                    central: p("/a"),
                    master_root: empty_dir_node().into(),
                },
                CheckoutAck {
                    id: "b".into(),
                    central: p("/b"),
                    master_root: empty_dir_node().into(),
                },
            ],
        })
        .unwrap();
    let msgs = send(reply);
    let count_a = msgs
        .iter()
        .filter(|m| matches!(m, ProtocolMessage::RootReport { checkout_id, .. } if checkout_id == "a"))
        .count();
    let count_b = msgs
        .iter()
        .filter(|m| matches!(m, ProtocolMessage::RootReport { checkout_id, .. } if checkout_id == "b"))
        .count();
    assert_eq!(count_a, 1, "checkout `a` must emit exactly one RootReport: {msgs:?}");
    assert_eq!(count_b, 1, "checkout `b` must emit exactly one RootReport: {msgs:?}");
}

#[test]
fn apply_dir_child_skips_reserved_names_on_non_root_checkout() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());

    let real_meta = FileMetadata::file(4, MTIME, 0o100644, hash_bytes(b"real"));
    let reply = slave
        .handle(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: vec![
                DirChild::Directory {
                    name: name(".arborsync-conflicts"),
                    node: empty_dir_node(),
                },
                DirChild::Directory {
                    name: name(".arborsync-tmp"),
                    node: empty_dir_node(),
                },
                DirChild::File {
                    name: name("real.txt"),
                    node: file_node(&real_meta),
                },
            ],
            more: false,
        })
        .unwrap();
    let out = send_and_drain(&mut slave, reply);
    let requested: Vec<_> = out
        .iter()
        .filter_map(|m| match m {
            ProtocolMessage::DirListRequest { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        requested,
        vec![p("/src/real.txt")],
        "reserved names at checkout root must be skipped during reconcile: {out:?}"
    );
    assert_eq!(slave.meta("src", &p("/src/.arborsync-tmp")).unwrap(), None);
    assert_eq!(
        slave.meta("src", &p("/src/.arborsync-conflicts")).unwrap(),
        None
    );
}
