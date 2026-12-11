use arborsync_core::LocalEvent;
use arborsync_core::master::{MemoryContent, Reply as MasterReply};
use arborsync_core::merkle::{empty_dir_node, file_node};
use arborsync_core::meta::{EntryKind, FileMetadata, collect_from_path, hash_bytes};
use arborsync_core::path::{RESERVED_CONFLICTS, RESERVED_TMP, conflict_sidecar_path};
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::slave::Reply as SlaveReply;
use arborsync_core::test_support::{
    ALICE, BACKUP, MTIME, SyncSandbox, alice_slave, backup_slave, master_send as master_msg, p,
    slave_send as slave_msgs, subscribe, two_slave_master,
};

fn file_meta(bytes: &[u8], mode: u32) -> FileMetadata {
    FileMetadata::file(bytes.len() as u64, MTIME, mode, hash_bytes(bytes))
}

fn tmp_contains_body(tmp: &std::path::Path, body: &[u8]) -> bool {
    let Ok(entries) = std::fs::read_dir(tmp) else {
        return false;
    };
    entries.filter_map(|e| e.ok()).any(|e| {
        std::fs::read(e.path())
            .ok()
            .is_some_and(|bytes| bytes == body)
    })
}

#[test]
fn reserved_sidecar_dirs_stay_off_the_index() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let mut slave = alice_slave(&sandbox, bodies);
    master_msg(
        master
            .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
            .unwrap(),
    );

    let central = master.central_root().to_path_buf();
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    for root in [&central, &local] {
        let tree = sandbox.tree(root);
        tree.file(&format!("{RESERVED_TMP}/scratch"), b"tmp");
        tree.file(&format!("{RESERVED_CONFLICTS}/noise"), b"noise");
        tree.file("keep.txt", b"keep");
    }

    master.rescan().unwrap();
    slave.rescan("src").unwrap();

    assert_eq!(
        master.meta(&p("/keep.txt")).unwrap().unwrap().content_hash,
        hash_bytes(b"keep")
    );
    assert_eq!(master.meta(&p("/.arborsync-tmp/scratch")).unwrap(), None);
    assert_eq!(
        master.meta(&p("/.arborsync-conflicts/noise")).unwrap(),
        None
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/keep.txt"))
            .unwrap()
            .unwrap()
            .content_hash,
        hash_bytes(b"keep")
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/.arborsync-tmp/scratch"))
            .unwrap(),
        None
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/.arborsync-conflicts/noise"))
            .unwrap(),
        None
    );

    let _ = master.poll(BACKUP);
    master
        .note_local(LocalEvent::Changed(p("/.arborsync-tmp/scratch")))
        .unwrap();
    assert!(master.poll(BACKUP).is_empty());
    assert!(
        slave
            .note_local("src", LocalEvent::Changed(p("/src/.arborsync-tmp/scratch")))
            .unwrap()
            .is_empty()
    );

    assert!(
        slave_msgs(
            slave
                .handle(ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/hello.txt"),
                    new: file_meta(hello, 0o100644),
                    basis: None,
                })
                .unwrap()
        )
        .is_empty()
    );
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), hello);
    assert!(!tmp_contains_body(&local.join(RESERVED_TMP), hello));
}

#[test]
fn same_slave_src_and_root_apply_independently() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut master_bodies = MemoryContent::new();
    master_bodies.offer(hash, hello.to_vec());
    let mut slave_bodies = MemoryContent::new();
    slave_bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, master_bodies);
    let mut slave = backup_slave(&sandbox, slave_bodies);
    master_msg(
        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap(),
    );
    master_msg(
        master
            .handle(
                BACKUP,
                subscribe("backup-1", &[("src", "/src"), ("bak", "/")]),
            )
            .unwrap(),
    );

    let src = slave.checkout_local("src").unwrap().to_path_buf();
    let bak = slave.checkout_local("bak").unwrap().to_path_buf();
    sandbox.tree(&src).file("hello.txt", b"src-only");
    let announced = slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    match &announced[..] {
        [ProtocolMessage::FileAnnounce { path, new, .. }] => {
            assert_eq!(path, &p("/src/hello.txt"));
            assert_eq!(new.content_hash, hash_bytes(b"src-only"));
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    }
    assert_eq!(std::fs::read(src.join("hello.txt")).unwrap(), b"src-only");
    assert!(!bak.join("src/hello.txt").exists());
    assert_eq!(slave.meta("bak", &p("/src/hello.txt")).unwrap(), None);

    let new = file_meta(hello, 0o100644);
    match master_msg(
        master
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/other.txt"),
                    new: new.clone(),
                    basis: None,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::CasAccept {
            checkout_id,
            path,
            file_node: node,
        } => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src/other.txt"));
            assert_eq!(node, Some(file_node(&new)));
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert!(master.poll(ALICE).is_empty());

    let pushed = master.poll(BACKUP);
    assert_eq!(pushed.len(), 2);
    let mut ids: Vec<String> = pushed
        .iter()
        .map(|msg| match msg {
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new: announced,
                basis,
            } => {
                assert_eq!(path, &p("/src/other.txt"));
                assert_eq!(announced, &new);
                assert_eq!(*basis, None);
                checkout_id.clone()
            }
            other => panic!("expected FileAnnounce, got {other:?}"),
        })
        .collect();
    ids.sort();
    assert_eq!(ids, ["bak", "src"]);

    for msg in pushed {
        assert!(slave_msgs(slave.handle(msg).unwrap()).is_empty());
    }
    assert_eq!(std::fs::read(src.join("other.txt")).unwrap(), hello);
    assert_eq!(std::fs::read(bak.join("src/other.txt")).unwrap(), hello);
    assert_eq!(
        slave.last_synced("src", &p("/src/other.txt")).unwrap(),
        Some(file_node(&new))
    );
    assert_eq!(
        slave.last_synced("bak", &p("/src/other.txt")).unwrap(),
        Some(file_node(&new))
    );
}

#[test]
fn cas_reject_sidecars_loser_then_live_path_is_the_winner() {
    let sandbox = SyncSandbox::new();
    sandbox
        .tree(&sandbox.central_root())
        .file("src/hello.txt", b"master");
    let winner = b"master";
    let winner_hash = hash_bytes(winner);
    let mut slave_bodies = MemoryContent::new();
    slave_bodies.offer(winner_hash, winner.to_vec());
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let mut slave = alice_slave(&sandbox, slave_bodies);
    master_msg(
        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap(),
    );

    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("hello.txt", b"local");
    let announce = slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let ProtocolMessage::FileAnnounce {
        checkout_id,
        path,
        new,
        basis,
    } = announce.into_iter().next().expect("one announce")
    else {
        panic!("expected FileAnnounce");
    };

    match master_msg(
        master
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id,
                    path,
                    new,
                    basis,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::CasReject { current, .. } => {
            assert_eq!(current.unwrap().content_hash, winner_hash)
        }
        other => panic!("expected CasReject, got {other:?}"),
    }

    let winner_meta = master.meta(&p("/src/hello.txt")).unwrap().unwrap();
    assert!(
        slave_msgs(
            slave
                .handle(ProtocolMessage::CasReject {
                    checkout_id: "src".into(),
                    path: p("/src/hello.txt"),
                    current: Some(winner_meta),
                })
                .unwrap()
        )
        .is_empty()
    );

    let local_hash = hash_bytes(b"local");
    let sidecar = conflict_sidecar_path(&local, &p("/src/hello.txt"), &local_hash);
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"local");
    assert!(sidecar.starts_with(local.join(RESERVED_CONFLICTS)));
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), winner);
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/hello.txt")).unwrap(),
        winner
    );
}

#[test]
fn incoming_announce_sidecars_when_content_differs_and_meta_only_does_not() {
    let sandbox = SyncSandbox::new();
    let remote = b"remote";
    let remote_hash = hash_bytes(remote);
    let mut bodies = MemoryContent::new();
    bodies.offer(remote_hash, remote.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("hello.txt", b"local");
    slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();

    assert!(
        slave_msgs(
            slave
                .handle(ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/hello.txt"),
                    new: file_meta(remote, 0o100644),
                    basis: None,
                })
                .unwrap()
        )
        .is_empty()
    );
    let local_hash = hash_bytes(b"local");
    let sidecar = conflict_sidecar_path(&local, &p("/src/hello.txt"), &local_hash);
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"local");
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), remote);

    let live = slave.meta("src", &p("/src/hello.txt")).unwrap().unwrap();
    let mut incoming = live.clone();
    incoming.mode = 0o100755;
    assert!(
        slave_msgs(
            slave
                .handle(ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/hello.txt"),
                    new: incoming,
                    basis: None,
                })
                .unwrap()
        )
        .is_empty()
    );
    assert!(!conflict_sidecar_path(&local, &p("/src/hello.txt"), &remote_hash).exists());
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), remote);
    assert_eq!(
        slave
            .meta("src", &p("/src/hello.txt"))
            .unwrap()
            .unwrap()
            .mode,
        0o100755
    );
}

#[test]
fn inflight_echo_survives_mtime_only_then_a_real_edit_announces() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let applied = file_meta(hello, 0o100644);
    let applied_node = file_node(&applied);
    assert!(
        slave_msgs(
            slave
                .handle(ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/hello.txt"),
                    new: applied.clone(),
                    basis: None,
                })
                .unwrap()
        )
        .is_empty()
    );

    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox
        .tree(&local)
        .set_mtime_ns("hello.txt", MTIME + 1_000_000_000);
    let disk = collect_from_path(&local.join("hello.txt"))
        .unwrap()
        .unwrap();
    assert_eq!(disk.content_hash, hash);
    assert_ne!(file_node(&disk), applied_node);
    assert!(
        slave
            .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
            .unwrap()
            .is_empty()
    );

    sandbox.tree(&local).file("hello.txt", b"edited");
    match &slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap()[..]
    {
        [
            ProtocolMessage::FileAnnounce {
                path, new, basis, ..
            },
        ] => {
            assert_eq!(path, &p("/src/hello.txt"));
            assert_eq!(new.content_hash, hash_bytes(b"edited"));
            assert_eq!(*basis, Some(applied_node));
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    }
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        Some(applied_node)
    );
}

#[test]
fn restricted_slave_cannot_subscribe_root_or_announce_outside_src() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let mut slave = alice_slave(&sandbox, MemoryContent::new());

    match master_msg(
        master
            .handle(ALICE, subscribe("dev-alice", &[("root", "/")]))
            .unwrap(),
    ) {
        ProtocolMessage::SubscribeReject {
            denied_centrals, ..
        } => assert_eq!(denied_centrals, vec![p("/")]),
        other => panic!("expected SubscribeReject, got {other:?}"),
    }

    match master_msg(
        master
            .handle(
                ALICE,
                subscribe("dev-alice", &[("src", "/src"), ("root", "/")]),
            )
            .unwrap(),
    ) {
        ProtocolMessage::SubscribeReject {
            denied_centrals, ..
        } => assert_eq!(denied_centrals, vec![p("/")]),
        other => panic!("expected SubscribeReject, got {other:?}"),
    }

    match slave
        .handle(ProtocolMessage::SubscribeReject {
            reason: "central is outside allowed_prefixes".into(),
            denied_centrals: vec![p("/")],
        })
        .unwrap()
    {
        SlaveReply::Send(msgs) => match &msgs[..] {
            [ProtocolMessage::Subscribe { checkouts, .. }] => {
                assert_eq!(checkouts.len(), 1);
                assert_eq!(checkouts[0].central, p("/src"));
            }
            other => panic!("expected filtered Subscribe, got {other:?}"),
        },
        other => panic!("expected Send, got {other:?}"),
    }

    match master_msg(
        master
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/hello.txt"),
                    new: file_meta(b"hello", 0o100644),
                    basis: None,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::Error { code, .. } => assert_eq!(code, "not_subscribed"),
        other => panic!("expected Error not_subscribed, got {other:?}"),
    }

    match master
        .handle([0xEE; 32], subscribe("dev-alice", &[("src", "/src")]))
        .unwrap()
    {
        MasterReply::Hangup { reason, rate_limit } => {
            assert_eq!(reason, "unknown static key");
            assert!(rate_limit);
        }
        other => panic!("expected Hangup, got {other:?}"),
    }

    master_msg(
        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap(),
    );
    match master_msg(
        master
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/docs/secret.txt"),
                    new: file_meta(b"secret", 0o100644),
                    basis: None,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::Error { code, .. } => assert_eq!(code, "outside_central"),
        other => panic!("expected Error outside_central, got {other:?}"),
    }
    assert!(!sandbox.central_root().join("docs/secret.txt").exists());
}

#[test]
fn master_rescan_fans_out_a_file_the_watcher_never_saw() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master_msg(
        master
            .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
            .unwrap(),
    );

    sandbox
        .tree(&sandbox.central_root())
        .file("src/missed.txt", b"missed");
    master.rescan().unwrap();

    let pushed = master.poll(BACKUP);
    let announced = pushed.iter().find_map(|msg| match msg {
        ProtocolMessage::FileAnnounce { path, new, .. } if path == &p("/src/missed.txt") => {
            Some(new.content_hash)
        }
        _ => None,
    });
    assert_eq!(announced, Some(hash_bytes(b"missed")));
    let disk = collect_from_path(&sandbox.central_root().join("src/missed.txt"))
        .unwrap()
        .unwrap();
    assert_eq!(master.meta(&p("/src/missed.txt")).unwrap(), Some(disk));

    std::fs::remove_file(sandbox.central_root().join("src/missed.txt")).unwrap();
    master.rescan().unwrap();
    let pushed = master.poll(BACKUP);
    assert!(pushed.iter().any(|msg| matches!(
        msg,
        ProtocolMessage::Delete { path, .. } if path == &p("/src/missed.txt")
    )));
    assert_eq!(master.meta(&p("/src/missed.txt")).unwrap(), None);
}

#[test]
fn slave_rescan_then_reconcile_announces_a_file_the_watcher_never_saw() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("leftover.txt", b"mine");

    let scanned = slave.rescan("src").unwrap();
    assert!(
        scanned.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::RootReport { path, root, .. }
                if path == &p("/src") && *root != empty_dir_node().into()
        )),
        "expected RootReport, got {scanned:?}"
    );
    assert!(
        scanned.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/leftover.txt")
        )),
        "expected leftover FileAnnounce, got {scanned:?}"
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/leftover.txt"))
            .unwrap()
            .unwrap()
            .content_hash,
        hash_bytes(b"mine")
    );
    assert_eq!(
        slave.last_synced("src", &p("/src/leftover.txt")).unwrap(),
        None
    );

    match &slave_msgs(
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

    match &slave_msgs(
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
            assert_eq!(new.content_hash, hash_bytes(b"mine"));
            assert_eq!(*basis, None);
        }
        other => panic!("expected create FileAnnounce, got {other:?}"),
    }
}

#[test]
fn slave_can_cas_a_new_directory_and_later_delete_it() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    master_msg(
        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap(),
    );

    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).mkdir("nested");
    let announce = slave
        .note_local("src", LocalEvent::Changed(p("/src/nested")))
        .unwrap();
    let ProtocolMessage::FileAnnounce {
        checkout_id,
        path,
        new,
        basis,
    } = announce.into_iter().next().expect("one announce")
    else {
        panic!("expected FileAnnounce");
    };
    assert_eq!(path, p("/src/nested"));
    assert_eq!(new.kind, EntryKind::Dir);
    assert_eq!(basis, None);

    match master_msg(
        master
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: checkout_id.clone(),
                    path: path.clone(),
                    new: new.clone(),
                    basis,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::CasAccept {
            file_node: node, ..
        } => assert_eq!(node, Some(file_node(&new))),
        other => panic!("expected CasAccept, got {other:?}"),
    }
    slave_msgs(
        slave
            .handle(ProtocolMessage::CasAccept {
                checkout_id: checkout_id.clone(),
                path: path.clone(),
                file_node: Some(file_node(&new)),
            })
            .unwrap(),
    );
    assert_eq!(
        slave.last_synced("src", &path).unwrap(),
        Some(file_node(&new))
    );

    std::fs::remove_dir(local.join("nested")).unwrap();
    let removed = slave
        .note_local("src", LocalEvent::Removed(p("/src/nested")))
        .unwrap();
    let ProtocolMessage::Delete {
        checkout_id,
        path,
        basis,
    } = removed.into_iter().next().expect("one delete")
    else {
        panic!("expected Delete");
    };
    assert_eq!(basis, file_node(&new));

    match master_msg(
        master
            .handle(
                ALICE,
                ProtocolMessage::Delete {
                    checkout_id,
                    path: path.clone(),
                    basis,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::CasAccept {
            file_node: node, ..
        } => assert_eq!(node, None),
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert!(!sandbox.central_root().join("src/nested").exists());
}

#[test]
fn same_window_rename_is_one_message_and_moves_central() {
    let sandbox = SyncSandbox::new();
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(b"moved"), b"moved".to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    master_msg(
        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap(),
    );
    master_msg(
        master
            .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
            .unwrap(),
    );

    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("old.txt", b"moved");
    let created = slave
        .note_local("src", LocalEvent::Changed(p("/src/old.txt")))
        .unwrap();
    let ProtocolMessage::FileAnnounce {
        checkout_id,
        path,
        new,
        basis,
    } = created.into_iter().next().expect("one announce")
    else {
        panic!("expected FileAnnounce");
    };
    match master_msg(
        master
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id,
                    path: path.clone(),
                    new: new.clone(),
                    basis,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::CasAccept {
            file_node: node, ..
        } => assert_eq!(node, Some(file_node(&new))),
        other => panic!("expected CasAccept, got {other:?}"),
    }
    slave_msgs(
        slave
            .handle(ProtocolMessage::CasAccept {
                checkout_id: "src".into(),
                path: path.clone(),
                file_node: Some(file_node(&new)),
            })
            .unwrap(),
    );
    let _ = master.poll(BACKUP);

    std::fs::rename(local.join("old.txt"), local.join("new.txt")).unwrap();
    let announced = slave
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/old.txt"),
                to: p("/src/new.txt"),
            },
        )
        .unwrap();
    let ProtocolMessage::Rename {
        checkout_id,
        from,
        to,
        from_basis,
        to_new,
    } = announced.into_iter().next().expect("one rename")
    else {
        panic!("expected Rename");
    };
    assert_eq!(from, p("/src/old.txt"));
    assert_eq!(to, p("/src/new.txt"));
    assert_eq!(from_basis, file_node(&new));
    assert_eq!(to_new.content_hash, hash_bytes(b"moved"));

    match master
        .handle(
            ALICE,
            ProtocolMessage::Rename {
                checkout_id,
                from: from.clone(),
                to: to.clone(),
                from_basis,
                to_new: to_new.clone(),
            },
        )
        .unwrap()
    {
        arborsync_core::master::Reply::SendMany(msgs) => match &msgs[..] {
            [
                ProtocolMessage::CasAccept {
                    path: from_path,
                    file_node: None,
                    ..
                },
                ProtocolMessage::CasAccept {
                    path: to_path,
                    file_node: to_node,
                    ..
                },
            ] => {
                assert_eq!(from_path, &p("/src/old.txt"));
                assert_eq!(to_path, &p("/src/new.txt"));
                assert_eq!(*to_node, Some(file_node(&to_new)));
            }
            other => panic!("expected [CasAccept(from), CasAccept(to)], got {other:?}"),
        },
        other => panic!("expected SendMany CasAccept, got {other:?}"),
    }
    assert!(sandbox.central_root().join("src/new.txt").exists());
    assert!(!sandbox.central_root().join("src/old.txt").exists());

    match &master.poll(BACKUP)[..] {
        [ProtocolMessage::Rename { from, to, .. }] => {
            assert_eq!(from, &p("/src/old.txt"));
            assert_eq!(to, &p("/src/new.txt"));
        }
        other => panic!("expected Rename fan-out, got {other:?}"),
    }
}

#[test]
fn alice_replaces_a_synced_file_with_a_directory_and_backup_applies() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut master_bodies = MemoryContent::new();
    master_bodies.offer(hash, hello.to_vec());
    let mut backup_bodies = MemoryContent::new();
    backup_bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, master_bodies);
    let mut alice = alice_slave(&sandbox, MemoryContent::new());
    let mut backup = backup_slave(&sandbox, backup_bodies);
    master_msg(
        master
            .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
            .unwrap(),
    );
    master_msg(
        master
            .handle(
                BACKUP,
                subscribe("backup-1", &[("src", "/src"), ("bak", "/")]),
            )
            .unwrap(),
    );

    let local = alice.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("hello.txt", hello);
    let created = alice
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let ProtocolMessage::FileAnnounce {
        checkout_id,
        path,
        new,
        basis,
    } = created.into_iter().next().expect("one announce")
    else {
        panic!("expected FileAnnounce");
    };
    match master_msg(
        master
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: checkout_id.clone(),
                    path: path.clone(),
                    new: new.clone(),
                    basis,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::CasAccept {
            file_node: node, ..
        } => assert_eq!(node, Some(file_node(&new))),
        other => panic!("expected CasAccept, got {other:?}"),
    }
    slave_msgs(
        alice
            .handle(ProtocolMessage::CasAccept {
                checkout_id: checkout_id.clone(),
                path: path.clone(),
                file_node: Some(file_node(&new)),
            })
            .unwrap(),
    );
    for msg in master.poll(BACKUP) {
        assert!(slave_msgs(backup.handle(msg).unwrap()).is_empty());
    }
    let backup_src = backup.checkout_local("src").unwrap().to_path_buf();
    assert_eq!(std::fs::read(backup_src.join("hello.txt")).unwrap(), hello);

    std::fs::remove_file(local.join("hello.txt")).unwrap();
    std::fs::create_dir(local.join("hello.txt")).unwrap();
    let changed = alice
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let ProtocolMessage::FileAnnounce {
        checkout_id,
        path,
        new: as_dir,
        basis,
    } = changed.into_iter().next().expect("one announce")
    else {
        panic!("expected FileAnnounce");
    };
    assert_eq!(as_dir.kind, EntryKind::Dir);
    assert_eq!(basis, Some(file_node(&new)));

    match master_msg(
        master
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: checkout_id.clone(),
                    path: path.clone(),
                    new: as_dir.clone(),
                    basis,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::CasAccept {
            file_node: node, ..
        } => assert_eq!(node, Some(file_node(&as_dir))),
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert!(sandbox.central_root().join("src/hello.txt").is_dir());
    assert!(!sandbox.central_root().join(RESERVED_CONFLICTS).exists());
    slave_msgs(
        alice
            .handle(ProtocolMessage::CasAccept {
                checkout_id,
                path: path.clone(),
                file_node: Some(file_node(&as_dir)),
            })
            .unwrap(),
    );

    let pushed = master.poll(BACKUP);
    assert!(!pushed.is_empty());
    for msg in &pushed {
        match msg {
            ProtocolMessage::FileAnnounce {
                path: announced,
                new: fanout,
                basis,
                ..
            } => {
                assert_eq!(announced, &path);
                assert_eq!(fanout, &as_dir);
                assert_eq!(*basis, Some(file_node(&new)));
            }
            other => panic!("expected FileAnnounce, got {other:?}"),
        }
    }
    assert_eq!(
        backup.meta("src", &path).unwrap().as_ref().map(file_node),
        Some(file_node(&new))
    );
    for msg in pushed {
        assert!(slave_msgs(backup.handle(msg).unwrap()).is_empty());
    }
    assert!(backup_src.join("hello.txt").is_dir());
    assert_eq!(
        backup.last_synced("src", &path).unwrap(),
        Some(file_node(&as_dir))
    );
    assert!(!conflict_sidecar_path(&backup_src, &path, &new.content_hash).exists());
}

fn drive_slave_master(
    master: &mut arborsync_core::master::Master<arborsync_core::master::WholeFileLater>,
    slave: &mut arborsync_core::slave::Slave<arborsync_core::slave::WholeFileLater>,
    initial_from_slave: Vec<ProtocolMessage>,
) -> (Vec<ProtocolMessage>, Vec<ProtocolMessage>) {
    use std::collections::VecDeque;

    let mut to_master: VecDeque<ProtocolMessage> = initial_from_slave.into();
    let mut to_slave: VecDeque<ProtocolMessage> = VecDeque::new();
    let mut seen_cas_rejects = Vec::new();
    let mut seen_errors = Vec::new();

    loop {
        let mut progressed = false;
        while let Some(msg) = to_master.pop_front() {
            progressed = true;
            if matches!(&msg, ProtocolMessage::Error { .. }) {
                seen_errors.push(msg.clone());
            }
            match master.handle(ALICE, msg).unwrap() {
                MasterReply::Send(reply) => to_slave.push_back(reply),
                MasterReply::SendMany(replies) => to_slave.extend(replies),
                MasterReply::Quiet => {}
                MasterReply::Bulk(xfer) => {
                    match slave.apply_bulk(xfer.header, &xfer.body).unwrap() {
                        SlaveReply::Send(msgs) => to_master.extend(msgs),
                        other => panic!("unexpected slave bulk reply: {other:?}"),
                    }
                }
                MasterReply::Hangup { reason, .. } => panic!("unexpected master hangup: {reason}"),
            }
        }
        while let Some(msg) = to_slave.pop_front() {
            progressed = true;
            if matches!(&msg, ProtocolMessage::CasReject { .. }) {
                seen_cas_rejects.push(msg.clone());
            }
            if matches!(&msg, ProtocolMessage::Error { .. }) {
                seen_errors.push(msg.clone());
            }
            match slave.handle(msg).unwrap() {
                SlaveReply::Send(msgs) => to_master.extend(msgs),
                SlaveReply::Bulk(xfer) => {
                    match master.apply_bulk(ALICE, xfer.header, &xfer.body).unwrap() {
                        MasterReply::Send(reply) => to_slave.push_back(reply),
                        MasterReply::SendMany(replies) => to_slave.extend(replies),
                        MasterReply::Quiet => {}
                        other => panic!("unexpected master bulk reply: {other:?}"),
                    }
                }
                SlaveReply::Hangup { reason } => panic!("unexpected slave hangup: {reason}"),
            }
            let hashed = slave.drain_hashes().unwrap();
            to_master.extend(hashed);
        }
        if !progressed {
            break;
        }
    }
    (seen_cas_rejects, seen_errors)
}

#[test]
fn dir_rename_and_recreate_in_same_debounce_window_preserves_new_files() {
    use arborsync_core::config::{CheckoutConfig, LoadedMaster, LoadedSlave, SlaveAcl};
    use arborsync_core::keys::format_hex_key;
    use arborsync_core::master::{Master, WholeFileLater as MasterLater};
    use arborsync_core::slave::{Slave, WholeFileLater as SlaveLater};
    use arborsync_core::test_support::{MASTER_PIN, mem_store};

    let sandbox = SyncSandbox::new();
    let master_cfg = sandbox.write_master_config(vec![SlaveAcl {
        id: "dev-alice".into(),
        public_keys: vec![format_hex_key(&ALICE)],
        allowed_prefixes: vec!["/src".into()],
    }]);
    let mut master = Master::open(
        LoadedMaster::load(&master_cfg).unwrap(),
        mem_store(),
        MasterLater,
    )
    .unwrap();

    let local = sandbox.add_checkout("dev-alice", "src");
    let slave_cfg = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let mut slave = Slave::open(
        LoadedSlave::load(&slave_cfg).unwrap(),
        mem_store(),
        SlaveLater,
    )
    .unwrap();

    let sub = slave.subscribe();
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, vec![sub]);
    assert!(rejects.is_empty(), "initial subscribe rejects: {rejects:?}");
    assert!(errors.is_empty(), "initial subscribe errors: {errors:?}");

    let old_commit = b"204070704bac788cbdf56ca0a1272f786fecf12a\n";
    let old_store = b"old-release-store-binary-bytes";
    let tree = sandbox.tree(&local);
    tree.file("frt/store-bin-head/COMMIT", old_commit);
    tree.file("frt/store-bin-head/release/store", old_store);
    let old_mtime = MTIME - 86_400_000_000_000;
    tree.set_mtime_ns("frt/store-bin-head", old_mtime);
    tree.set_mtime_ns("frt/store-bin-head/release", old_mtime);

    let init_msgs = slave
        .note_local("src", LocalEvent::Changed(p("/src/frt")))
        .unwrap();
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, init_msgs);
    assert!(rejects.is_empty(), "seed rejects: {rejects:?}");
    assert!(errors.is_empty(), "seed errors: {errors:?}");
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/frt/store-bin-head/COMMIT")).unwrap(),
        old_commit
    );
    assert_eq!(
        std::fs::read(
            sandbox
                .central_root()
                .join("src/frt/store-bin-head/release/store")
        )
        .unwrap(),
        old_store
    );

    let new_commit = b"4e3df9042c7ba4aa2bd39be16a54b71c3bf0cfa3\n";
    let new_store = b"new-release-store-binary-bytes-v2";
    std::fs::rename(
        local.join("frt/store-bin-head"),
        local.join("frt/store-bin-head.20407070"),
    )
    .unwrap();
    std::fs::create_dir_all(local.join("frt/store-bin-head/release")).unwrap();
    std::fs::write(local.join("frt/store-bin-head/release/store"), new_store).unwrap();
    tree.set_mtime_ns(
        "frt/store-bin-head/release/store",
        MTIME - 2_880_000_000_000,
    );
    std::fs::write(local.join("frt/store-bin-head/COMMIT"), new_commit).unwrap();

    let batch = [
        LocalEvent::Renamed {
            from: p("/src/frt/store-bin-head"),
            to: p("/src/frt/store-bin-head.20407070"),
        },
        LocalEvent::Changed(p("/src/frt/store-bin-head")),
        LocalEvent::Changed(p("/src/frt/store-bin-head/release")),
        LocalEvent::Changed(p("/src/frt/store-bin-head/release/store")),
        LocalEvent::Metadata(p("/src/frt/store-bin-head/release/store")),
        LocalEvent::Changed(p("/src/frt/store-bin-head/COMMIT")),
    ];
    let mut outbound = Vec::new();
    for ev in batch {
        outbound.extend(slave.note_local("src", ev).unwrap());
    }

    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, outbound);
    assert!(
        rejects.is_empty(),
        "directory rename+recreate must not trigger CasReject: {rejects:?}"
    );
    assert!(
        errors.is_empty(),
        "directory rename+recreate must not trigger Error (e.g. missing_hash): {errors:?}"
    );

    assert_eq!(
        std::fs::read(local.join("frt/store-bin-head/COMMIT")).unwrap(),
        new_commit
    );
    assert_eq!(
        std::fs::read(local.join("frt/store-bin-head/release/store")).unwrap(),
        new_store
    );
    assert_eq!(
        std::fs::read(local.join("frt/store-bin-head.20407070/COMMIT")).unwrap(),
        old_commit
    );
    assert_eq!(
        std::fs::read(local.join("frt/store-bin-head.20407070/release/store")).unwrap(),
        old_store
    );
    assert!(
        !conflict_sidecar_path(
            &local,
            &p("/src/frt/store-bin-head/COMMIT"),
            &hash_bytes(new_commit)
        )
        .exists(),
        "must not sidecar newly created COMMIT"
    );
    assert!(
        !conflict_sidecar_path(
            &local,
            &p("/src/frt/store-bin-head/release/store"),
            &hash_bytes(new_store)
        )
        .exists(),
        "must not sidecar newly created release/store"
    );

    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/frt/store-bin-head/COMMIT")).unwrap(),
        new_commit
    );
    assert_eq!(
        std::fs::read(
            sandbox
                .central_root()
                .join("src/frt/store-bin-head/release/store")
        )
        .unwrap(),
        new_store
    );
    assert_eq!(
        std::fs::read(
            sandbox
                .central_root()
                .join("src/frt/store-bin-head.20407070/COMMIT")
        )
        .unwrap(),
        old_commit
    );
    assert_eq!(
        std::fs::read(
            sandbox
                .central_root()
                .join("src/frt/store-bin-head.20407070/release/store")
        )
        .unwrap(),
        old_store
    );
}

fn setup_whole_file_pair() -> (
    SyncSandbox,
    arborsync_core::master::Master<arborsync_core::master::WholeFileLater>,
    arborsync_core::slave::Slave<arborsync_core::slave::WholeFileLater>,
    std::path::PathBuf,
) {
    use arborsync_core::config::{CheckoutConfig, LoadedMaster, LoadedSlave, SlaveAcl};
    use arborsync_core::keys::format_hex_key;
    use arborsync_core::master::{Master, WholeFileLater as MasterLater};
    use arborsync_core::slave::{Slave, WholeFileLater as SlaveLater};
    use arborsync_core::test_support::{MASTER_PIN, mem_store};

    let sandbox = SyncSandbox::new();
    let master_cfg = sandbox.write_master_config(vec![SlaveAcl {
        id: "dev-alice".into(),
        public_keys: vec![format_hex_key(&ALICE)],
        allowed_prefixes: vec!["/src".into()],
    }]);
    let mut master = Master::open(
        LoadedMaster::load(&master_cfg).unwrap(),
        mem_store(),
        MasterLater,
    )
    .unwrap();

    let local = sandbox.add_checkout("dev-alice", "src");
    let slave_cfg = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&MASTER_PIN)],
    );
    let mut slave = Slave::open(
        LoadedSlave::load(&slave_cfg).unwrap(),
        mem_store(),
        SlaveLater,
    )
    .unwrap();

    let sub = slave.subscribe();
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, vec![sub]);
    assert!(rejects.is_empty(), "subscribe rejects: {rejects:?}");
    assert!(errors.is_empty(), "subscribe errors: {errors:?}");
    (sandbox, master, slave, local)
}

fn assert_roots_converged(
    master: &mut arborsync_core::master::Master<arborsync_core::master::WholeFileLater>,
    slave: &mut arborsync_core::slave::Slave<arborsync_core::slave::WholeFileLater>,
    label: &str,
) {
    let report = slave
        .rescan("src")
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, ProtocolMessage::RootReport { .. }))
        .expect("rescan emits RootReport");
    match master.handle(ALICE, report).unwrap() {
        MasterReply::Send(ProtocolMessage::RootAck { matched, .. }) => {
            assert!(matched, "{label}: slave and master Merkle roots diverged");
        }
        other => panic!("{label}: expected RootAck, got {other:?}"),
    }
}

#[test]
fn dir_rename_and_recreate_survives_all_watcher_event_orderings() {
    use arborsync_core::watch::{WatchEvent, WatchKind, to_local_events};

    let orderings: &[(&str, Vec<LocalEvent>)] = &[
        (
            "rename_only_coalesced_create",
            vec![LocalEvent::Renamed {
                from: p("/src/frt/store-bin-head"),
                to: p("/src/frt/store-bin-head.20407070"),
            }],
        ),
        (
            "rename_plus_parent_and_children",
            vec![
                LocalEvent::Renamed {
                    from: p("/src/frt/store-bin-head"),
                    to: p("/src/frt/store-bin-head.20407070"),
                },
                LocalEvent::Changed(p("/src/frt")),
                LocalEvent::Changed(p("/src/frt/store-bin-head")),
                LocalEvent::Changed(p("/src/frt/store-bin-head/release")),
                LocalEvent::Changed(p("/src/frt/store-bin-head/release/store")),
                LocalEvent::Changed(p("/src/frt/store-bin-head/COMMIT")),
            ],
        ),
        (
            "changed_dir_before_rename_out_of_order",
            vec![
                LocalEvent::Changed(p("/src/frt/store-bin-head")),
                LocalEvent::Renamed {
                    from: p("/src/frt/store-bin-head"),
                    to: p("/src/frt/store-bin-head.20407070"),
                },
            ],
        ),
        (
            "changed_child_commit_before_rename_out_of_order",
            vec![
                LocalEvent::Changed(p("/src/frt/store-bin-head/COMMIT")),
                LocalEvent::Changed(p("/src/frt/store-bin-head/release/store")),
                LocalEvent::Renamed {
                    from: p("/src/frt/store-bin-head"),
                    to: p("/src/frt/store-bin-head.20407070"),
                },
            ],
        ),
        (
            "watch_batch_scrambled_routed_through_to_local_events",
            to_local_events(
                [
                    WatchEvent {
                        path: std::path::PathBuf::from("/src/frt/store-bin-head/COMMIT"),
                        kind: WatchKind::Create,
                    },
                    WatchEvent {
                        path: std::path::PathBuf::from("/src/frt/store-bin-head"),
                        kind: WatchKind::Create,
                    },
                    WatchEvent {
                        path: std::path::PathBuf::from("/src/frt/store-bin-head/release"),
                        kind: WatchKind::Create,
                    },
                    WatchEvent {
                        path: std::path::PathBuf::from("/src/frt/store-bin-head"),
                        kind: WatchKind::Rename {
                            to: Some(std::path::PathBuf::from("/src/frt/store-bin-head.20407070")),
                        },
                    },
                ],
                |host| arborsync_core::CanonicalPath::parse(host.to_str()?).ok(),
            ),
        ),
    ];

    for (label, batch) in orderings {
        let (sandbox, mut master, mut slave, local) = setup_whole_file_pair();
        let old_commit = b"204070704bac788cbdf56ca0a1272f786fecf12a\n";
        let old_store = b"old-store-binary";
        let new_commit = b"4e3df9042c7ba4aa2bd39be16a54b71c3bf0cfa3\n";
        let new_store = b"new-store-binary-v2";

        let tree = sandbox.tree(&local);
        tree.file("frt/store-bin-head/COMMIT", old_commit);
        tree.file("frt/store-bin-head/release/store", old_store);
        let old_mtime = MTIME - 86_400_000_000_000;
        tree.set_mtime_ns("frt/store-bin-head", old_mtime);
        tree.set_mtime_ns("frt/store-bin-head/release", old_mtime);

        let seed = slave
            .note_local("src", LocalEvent::Changed(p("/src/frt")))
            .unwrap();
        let (rejects, errors) = drive_slave_master(&mut master, &mut slave, seed);
        assert!(rejects.is_empty(), "{label}: seed rejects: {rejects:?}");
        assert!(errors.is_empty(), "{label}: seed errors: {errors:?}");

        std::fs::rename(
            local.join("frt/store-bin-head"),
            local.join("frt/store-bin-head.20407070"),
        )
        .unwrap();
        std::fs::create_dir_all(local.join("frt/store-bin-head/release")).unwrap();
        std::fs::write(local.join("frt/store-bin-head/release/store"), new_store).unwrap();
        tree.set_mtime_ns(
            "frt/store-bin-head/release/store",
            MTIME - 2_880_000_000_000,
        );
        std::fs::write(local.join("frt/store-bin-head/COMMIT"), new_commit).unwrap();

        let mut outbound = Vec::new();
        for ev in batch {
            outbound.extend(slave.note_local("src", ev.clone()).unwrap());
        }
        let (rejects, errors) = drive_slave_master(&mut master, &mut slave, outbound);
        assert!(
            rejects.is_empty(),
            "{label}: unexpected CasReject: {rejects:?}"
        );
        assert!(errors.is_empty(), "{label}: unexpected Error: {errors:?}");

        assert_eq!(
            std::fs::read(local.join("frt/store-bin-head/COMMIT")).unwrap(),
            new_commit,
            "{label}: slave COMMIT"
        );
        assert_eq!(
            std::fs::read(local.join("frt/store-bin-head/release/store")).unwrap(),
            new_store,
            "{label}: slave release/store"
        );
        assert_eq!(
            std::fs::read(sandbox.central_root().join("src/frt/store-bin-head/COMMIT")).unwrap(),
            new_commit,
            "{label}: central COMMIT"
        );
        assert_eq!(
            std::fs::read(
                sandbox
                    .central_root()
                    .join("src/frt/store-bin-head/release/store")
            )
            .unwrap(),
            new_store,
            "{label}: central release/store"
        );
        assert_eq!(
            std::fs::read(
                sandbox
                    .central_root()
                    .join("src/frt/store-bin-head.20407070/COMMIT")
            )
            .unwrap(),
            old_commit,
            "{label}: central old COMMIT"
        );
        assert_eq!(
            std::fs::read(
                sandbox
                    .central_root()
                    .join("src/frt/store-bin-head.20407070/release/store")
            )
            .unwrap(),
            old_store,
            "{label}: central old release/store"
        );
        assert!(
            !conflict_sidecar_path(
                &local,
                &p("/src/frt/store-bin-head/COMMIT"),
                &hash_bytes(new_commit)
            )
            .exists(),
            "{label}: unexpected COMMIT sidecar"
        );
        assert!(
            !conflict_sidecar_path(
                &local,
                &p("/src/frt/store-bin-head/release/store"),
                &hash_bytes(new_store)
            )
            .exists(),
            "{label}: unexpected store sidecar"
        );
        assert_roots_converged(&mut master, &mut slave, label);
    }
}

#[test]
fn file_rename_and_recreate_in_same_debounce_window_preserves_new_file() {
    for (label, batch) in [
        (
            "rename_then_changed",
            vec![
                LocalEvent::Renamed {
                    from: p("/src/item.txt"),
                    to: p("/src/item.txt.bak"),
                },
                LocalEvent::Changed(p("/src/item.txt")),
            ],
        ),
        (
            "changed_then_rename",
            vec![
                LocalEvent::Changed(p("/src/item.txt")),
                LocalEvent::Renamed {
                    from: p("/src/item.txt"),
                    to: p("/src/item.txt.bak"),
                },
            ],
        ),
    ] {
        let (sandbox, mut master, mut slave, local) = setup_whole_file_pair();
        sandbox.tree(&local).file("item.txt", b"old-file");
        let seed = slave
            .note_local("src", LocalEvent::Changed(p("/src/item.txt")))
            .unwrap();
        let (rejects, errors) = drive_slave_master(&mut master, &mut slave, seed);
        assert!(rejects.is_empty(), "{label}: {rejects:?}");
        assert!(errors.is_empty(), "{label}: {errors:?}");

        std::fs::rename(local.join("item.txt"), local.join("item.txt.bak")).unwrap();
        std::fs::write(local.join("item.txt"), b"new-file").unwrap();

        let mut outbound = Vec::new();
        for ev in batch {
            outbound.extend(slave.note_local("src", ev).unwrap());
        }
        let (rejects, errors) = drive_slave_master(&mut master, &mut slave, outbound);
        assert!(rejects.is_empty(), "{label}: {rejects:?}");
        assert!(errors.is_empty(), "{label}: {errors:?}");

        assert_eq!(std::fs::read(local.join("item.txt")).unwrap(), b"new-file");
        assert_eq!(
            std::fs::read(sandbox.central_root().join("src/item.txt")).unwrap(),
            b"new-file"
        );
        assert_eq!(
            std::fs::read(sandbox.central_root().join("src/item.txt.bak")).unwrap(),
            b"old-file"
        );
        assert!(
            !conflict_sidecar_path(&local, &p("/src/item.txt"), &hash_bytes(b"new-file")).exists()
        );
        assert_roots_converged(&mut master, &mut slave, label);
    }
}

#[test]
fn delete_in_flight_followed_by_recreate_waits_for_cas_accept() {
    let (sandbox, mut master, mut slave, local) = setup_whole_file_pair();
    let tree = sandbox.tree(&local);
    tree.file("app/COMMIT", b"v1");
    tree.file("app/release/bin", b"old-bin");
    let seed = slave
        .note_local("src", LocalEvent::Changed(p("/src/app")))
        .unwrap();
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, seed);
    assert!(rejects.is_empty(), "{rejects:?}");
    assert!(errors.is_empty(), "{errors:?}");

    std::fs::remove_dir_all(local.join("app")).unwrap();
    let mut outbound = slave
        .note_local("src", LocalEvent::Removed(p("/src/app")))
        .unwrap();
    assert!(
        outbound
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p("/src/app"))),
        "expected Delete for /src/app: {outbound:?}"
    );

    std::fs::create_dir_all(local.join("app/release")).unwrap();
    std::fs::write(local.join("app/COMMIT"), b"v2").unwrap();
    std::fs::write(local.join("app/release/bin"), b"new-bin").unwrap();
    for ev in [
        LocalEvent::Changed(p("/src/app")),
        LocalEvent::Changed(p("/src/app/release")),
        LocalEvent::Changed(p("/src/app/COMMIT")),
        LocalEvent::Changed(p("/src/app/release/bin")),
    ] {
        outbound.extend(slave.note_local("src", ev).unwrap());
    }

    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, outbound);
    assert!(rejects.is_empty(), "delete+recreate CasReject: {rejects:?}");
    assert!(errors.is_empty(), "delete+recreate Error: {errors:?}");

    assert_eq!(std::fs::read(local.join("app/COMMIT")).unwrap(), b"v2");
    assert_eq!(
        std::fs::read(local.join("app/release/bin")).unwrap(),
        b"new-bin"
    );
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/app/COMMIT")).unwrap(),
        b"v2"
    );
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/app/release/bin")).unwrap(),
        b"new-bin"
    );
    assert!(
        !conflict_sidecar_path(&local, &p("/src/app/COMMIT"), &hash_bytes(b"v2")).exists(),
        "must not sidecar recreated COMMIT"
    );
    assert_roots_converged(&mut master, &mut slave, "delete_in_flight_recreate");
}

#[test]
fn chained_dir_swap_mv_old_and_mv_new_in_same_window() {
    let (sandbox, mut master, mut slave, local) = setup_whole_file_pair();
    let tree = sandbox.tree(&local);
    tree.file("head/COMMIT", b"old-head");
    tree.file("head.new/COMMIT", b"new-head");
    let seed = slave
        .note_local("src", LocalEvent::Changed(p("/src")))
        .unwrap();
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, seed);
    assert!(rejects.is_empty(), "{rejects:?}");
    assert!(errors.is_empty(), "{errors:?}");

    std::fs::rename(local.join("head"), local.join("head.old")).unwrap();
    std::fs::rename(local.join("head.new"), local.join("head")).unwrap();

    let mut outbound = Vec::new();
    for ev in [
        LocalEvent::Renamed {
            from: p("/src/head"),
            to: p("/src/head.old"),
        },
        LocalEvent::Renamed {
            from: p("/src/head.new"),
            to: p("/src/head"),
        },
    ] {
        outbound.extend(slave.note_local("src", ev).unwrap());
    }

    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, outbound);
    assert!(rejects.is_empty(), "chained swap CasReject: {rejects:?}");
    assert!(errors.is_empty(), "chained swap Error: {errors:?}");

    assert_eq!(
        std::fs::read(local.join("head/COMMIT")).unwrap(),
        b"new-head"
    );
    assert_eq!(
        std::fs::read(local.join("head.old/COMMIT")).unwrap(),
        b"old-head"
    );
    assert!(!local.join("head.new").exists());
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/head/COMMIT")).unwrap(),
        b"new-head"
    );
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/head.old/COMMIT")).unwrap(),
        b"old-head"
    );
    assert!(!sandbox.central_root().join("src/head.new").exists());
    assert_roots_converged(&mut master, &mut slave, "chained_dir_swap");
}

#[test]
fn concurrent_remote_delete_during_rename_and_recreate_preserves_new_dir() {
    let (sandbox, mut master, mut slave, local) = setup_whole_file_pair();
    let tree = sandbox.tree(&local);
    tree.file("head/COMMIT", b"old-commit");
    tree.set_mtime_ns("head", MTIME - 86_400_000_000_000);
    let seed = slave
        .note_local("src", LocalEvent::Changed(p("/src/head")))
        .unwrap();
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, seed);
    assert!(rejects.is_empty(), "{rejects:?}");
    assert!(errors.is_empty(), "{errors:?}");

    std::fs::remove_dir_all(sandbox.central_root().join("src/head")).unwrap();
    master.rescan().unwrap();
    assert_eq!(master.meta(&p("/src/head")).unwrap(), None);
    let _ = master.poll(ALICE);

    std::fs::rename(local.join("head"), local.join("head.old")).unwrap();
    std::fs::create_dir_all(local.join("head")).unwrap();
    std::fs::write(local.join("head/COMMIT"), b"new-commit").unwrap();

    let mut outbound = Vec::new();
    for ev in [
        LocalEvent::Renamed {
            from: p("/src/head"),
            to: p("/src/head.old"),
        },
        LocalEvent::Changed(p("/src/head")),
        LocalEvent::Changed(p("/src/head/COMMIT")),
    ] {
        outbound.extend(slave.note_local("src", ev).unwrap());
    }

    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, outbound);
    assert_eq!(
        rejects.len(),
        1,
        "expected exactly one CasReject for the stale Rename against remote delete: {rejects:?}"
    );
    assert!(
        errors.is_empty(),
        "must not hit missing_hash on recreated COMMIT: {errors:?}"
    );

    assert_eq!(
        std::fs::read(local.join("head/COMMIT")).unwrap(),
        b"new-commit"
    );
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/head/COMMIT")).unwrap(),
        b"new-commit"
    );
    assert!(
        !conflict_sidecar_path(&local, &p("/src/head/COMMIT"), &hash_bytes(b"new-commit")).exists(),
        "must not sidecar newly created COMMIT"
    );
}

#[test]
fn file_edit_while_announce_in_flight_commits_v1_then_v2_without_cas_reject() {
    let (sandbox, mut master, mut slave, local) = setup_whole_file_pair();
    let tree = sandbox.tree(&local);
    tree.file("note.txt", b"v0-initial");
    let seed = slave
        .note_local("src", LocalEvent::Changed(p("/src/note.txt")))
        .unwrap();
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, seed);
    assert!(rejects.is_empty(), "{rejects:?}");
    assert!(errors.is_empty(), "{errors:?}");

    tree.file("note.txt", b"v1-in-flight-content");
    let v1_msgs = slave
        .note_local("src", LocalEvent::Changed(p("/src/note.txt")))
        .unwrap();
    assert_eq!(v1_msgs.len(), 1);
    let sig_req = match master
        .handle(ALICE, v1_msgs.into_iter().next().unwrap())
        .unwrap()
    {
        MasterReply::Send(msg) => msg,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let bulk = match slave.handle(sig_req).unwrap() {
        SlaveReply::Bulk(xfer) => xfer,
        other => panic!("expected Bulk, got {other:?}"),
    };
    let cas_accept_v1 = match master.apply_bulk(ALICE, bulk.header, &bulk.body).unwrap() {
        MasterReply::Send(msg @ ProtocolMessage::CasAccept { .. }) => msg,
        other => panic!("expected CasAccept for v1, got {other:?}"),
    };

    tree.file("note.txt", b"v2-rapid-followup-edit");
    let premature = slave
        .note_local("src", LocalEvent::Changed(p("/src/note.txt")))
        .unwrap();
    assert!(
        premature.is_empty(),
        "v2 edit must wait for v1's CasAccept instead of sending a stale basis: {premature:?}"
    );

    let mut follow = slave_msgs(slave.handle(cas_accept_v1).unwrap());
    follow.extend(slave.drain_hashes().unwrap());
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, follow);
    assert!(rejects.is_empty(), "unexpected CasReject: {rejects:?}");
    assert!(errors.is_empty(), "unexpected Error: {errors:?}");

    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/note.txt")).unwrap(),
        b"v2-rapid-followup-edit"
    );
    assert_eq!(
        std::fs::read(local.join("note.txt")).unwrap(),
        b"v2-rapid-followup-edit"
    );
    assert_roots_converged(
        &mut master,
        &mut slave,
        "file_edit_while_announce_in_flight",
    );
}

#[test]
fn file_edit_before_fulfill_aborts_missing_hash_and_announces_v2_cleanly() {
    let (sandbox, mut master, mut slave, local) = setup_whole_file_pair();
    let tree = sandbox.tree(&local);
    tree.file("same.txt", b"aaaa");
    let seed = slave
        .note_local("src", LocalEvent::Changed(p("/src/same.txt")))
        .unwrap();
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, seed);
    assert!(rejects.is_empty(), "{rejects:?}");
    assert!(errors.is_empty(), "{errors:?}");

    tree.file("same.txt", b"bbbb");
    let v1_mtime = MTIME + 50_000_000;
    tree.set_mtime_ns("same.txt", v1_mtime);
    let v1_msgs = slave
        .note_local("src", LocalEvent::Changed(p("/src/same.txt")))
        .unwrap();
    assert_eq!(v1_msgs.len(), 1);

    tree.file("same.txt", b"cccc");
    tree.set_mtime_ns("same.txt", v1_mtime);

    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, v1_msgs);
    assert!(
        rejects.is_empty(),
        "missing_hash recovery must not cause CasReject: {rejects:?}"
    );
    assert_eq!(
        errors.len(),
        1,
        "expected exactly one missing_hash abort for overwritten v1 before v2 succeeds: {errors:?}"
    );
    assert!(matches!(
        &errors[0],
        ProtocolMessage::Error { code, .. } if code == "missing_hash"
    ));

    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/same.txt")).unwrap(),
        b"cccc"
    );
    assert_eq!(std::fs::read(local.join("same.txt")).unwrap(), b"cccc");
    assert_roots_converged(&mut master, &mut slave, "file_edit_before_fulfill");
}

#[test]
fn file_delete_while_announce_in_flight_waits_for_cas_accept_and_deletes_cleanly() {
    let (sandbox, mut master, mut slave, local) = setup_whole_file_pair();
    let tree = sandbox.tree(&local);
    tree.file("ephemeral.txt", b"v1-short-lived");
    let v1_msgs = slave
        .note_local("src", LocalEvent::Changed(p("/src/ephemeral.txt")))
        .unwrap();
    assert_eq!(v1_msgs.len(), 1);

    let sig_req = match master
        .handle(ALICE, v1_msgs.into_iter().next().unwrap())
        .unwrap()
    {
        MasterReply::Send(msg) => msg,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let bulk = match slave.handle(sig_req).unwrap() {
        SlaveReply::Bulk(xfer) => xfer,
        other => panic!("expected Bulk, got {other:?}"),
    };
    let cas_accept_v1 = match master.apply_bulk(ALICE, bulk.header, &bulk.body).unwrap() {
        MasterReply::Send(msg @ ProtocolMessage::CasAccept { .. }) => msg,
        other => panic!("expected CasAccept, got {other:?}"),
    };

    std::fs::remove_file(local.join("ephemeral.txt")).unwrap();
    let premature = slave
        .note_local("src", LocalEvent::Removed(p("/src/ephemeral.txt")))
        .unwrap();
    assert!(
        premature.is_empty(),
        "Delete must wait for in-flight Announce CasAccept: {premature:?}"
    );

    let follow = slave_msgs(slave.handle(cas_accept_v1).unwrap());
    assert!(
        matches!(&follow[..], [ProtocolMessage::Delete { path, .. }] if path == &p("/src/ephemeral.txt")),
        "expected Delete once v1 CasAccept landed, got {follow:?}"
    );
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, follow);
    assert!(rejects.is_empty(), "unexpected CasReject: {rejects:?}");
    assert!(errors.is_empty(), "unexpected Error: {errors:?}");

    assert!(!sandbox.central_root().join("src/ephemeral.txt").exists());
    assert!(!local.join("ephemeral.txt").exists());
    assert_roots_converged(
        &mut master,
        &mut slave,
        "file_delete_while_announce_in_flight",
    );
}

#[test]
fn file_rename_while_announce_in_flight_waits_for_cas_accept_and_renames_cleanly() {
    let (sandbox, mut master, mut slave, local) = setup_whole_file_pair();
    let tree = sandbox.tree(&local);
    tree.file("draft.txt", b"draft-body");
    let v1_msgs = slave
        .note_local("src", LocalEvent::Changed(p("/src/draft.txt")))
        .unwrap();
    assert_eq!(v1_msgs.len(), 1);

    let sig_req = match master
        .handle(ALICE, v1_msgs.into_iter().next().unwrap())
        .unwrap()
    {
        MasterReply::Send(msg) => msg,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let bulk = match slave.handle(sig_req).unwrap() {
        SlaveReply::Bulk(xfer) => xfer,
        other => panic!("expected Bulk, got {other:?}"),
    };
    let cas_accept_v1 = match master.apply_bulk(ALICE, bulk.header, &bulk.body).unwrap() {
        MasterReply::Send(msg @ ProtocolMessage::CasAccept { .. }) => msg,
        other => panic!("expected CasAccept, got {other:?}"),
    };

    std::fs::rename(local.join("draft.txt"), local.join("final.txt")).unwrap();
    let premature = slave
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/draft.txt"),
                to: p("/src/final.txt"),
            },
        )
        .unwrap();
    assert!(
        premature.is_empty(),
        "Rename must wait for in-flight Announce CasAccept: {premature:?}"
    );

    let follow = slave_msgs(slave.handle(cas_accept_v1).unwrap());
    assert!(
        matches!(
            &follow[..],
            [ProtocolMessage::Rename { from, to, .. }]
                if from == &p("/src/draft.txt") && to == &p("/src/final.txt")
        ),
        "expected Rename once v1 CasAccept landed, got {follow:?}"
    );
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, follow);
    assert!(rejects.is_empty(), "unexpected CasReject: {rejects:?}");
    assert!(errors.is_empty(), "unexpected Error: {errors:?}");

    assert!(!sandbox.central_root().join("src/draft.txt").exists());
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/final.txt")).unwrap(),
        b"draft-body"
    );
    assert_roots_converged(
        &mut master,
        &mut slave,
        "file_rename_while_announce_in_flight",
    );
}

#[test]
fn plan_local_batch_handles_scrambled_dir_rename_and_recreate_atomically() {
    let (sandbox, mut master, mut slave, local) = setup_whole_file_pair();
    let tree = sandbox.tree(&local);
    tree.file("frt/store-bin-head/COMMIT", b"old-commit\n");
    tree.file("frt/store-bin-head/release/store", b"old-bin");
    tree.set_mtime_ns("frt/store-bin-head", MTIME - 86_400_000_000_000);
    tree.set_mtime_ns("frt/store-bin-head/release", MTIME - 86_400_000_000_000);

    let seed = slave
        .note_local("src", LocalEvent::Changed(p("/src/frt")))
        .unwrap();
    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, seed);
    assert!(rejects.is_empty(), "{rejects:?}");
    assert!(errors.is_empty(), "{errors:?}");

    std::fs::rename(
        local.join("frt/store-bin-head"),
        local.join("frt/store-bin-head.old"),
    )
    .unwrap();
    std::fs::create_dir_all(local.join("frt/store-bin-head/release")).unwrap();
    std::fs::write(local.join("frt/store-bin-head/release/store"), b"new-bin").unwrap();
    std::fs::write(local.join("frt/store-bin-head/COMMIT"), b"new-commit\n").unwrap();

    let first_wave = slave
        .note_local_batch(
            "src",
            [
                LocalEvent::Changed(p("/src/frt/store-bin-head/COMMIT")),
                LocalEvent::Changed(p("/src/frt/store-bin-head/release/store")),
                LocalEvent::Changed(p("/src/frt/store-bin-head/release")),
                LocalEvent::Changed(p("/src/frt/store-bin-head")),
                LocalEvent::Renamed {
                    from: p("/src/frt/store-bin-head"),
                    to: p("/src/frt/store-bin-head.old"),
                },
            ],
        )
        .unwrap();
    assert!(
        matches!(
            &first_wave[..],
            [ProtocolMessage::Rename { from, to, .. }]
                if from == &p("/src/frt/store-bin-head")
                    && to == &p("/src/frt/store-bin-head.old")
        ),
        "first wave from scrambled batch must dispatch only the Rename: {first_wave:?}"
    );

    let (rejects, errors) = drive_slave_master(&mut master, &mut slave, first_wave);
    assert!(rejects.is_empty(), "unexpected CasReject: {rejects:?}");
    assert!(errors.is_empty(), "unexpected Error: {errors:?}");

    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/frt/store-bin-head/COMMIT")).unwrap(),
        b"new-commit\n"
    );
    assert_eq!(
        std::fs::read(
            sandbox
                .central_root()
                .join("src/frt/store-bin-head/release/store")
        )
        .unwrap(),
        b"new-bin"
    );
    assert_eq!(
        std::fs::read(
            sandbox
                .central_root()
                .join("src/frt/store-bin-head.old/COMMIT")
        )
        .unwrap(),
        b"old-commit\n"
    );
    assert_roots_converged(
        &mut master,
        &mut slave,
        "plan_local_batch_scrambled_dir_rename_and_recreate",
    );
}
