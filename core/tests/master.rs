use arborsync_core::LoadedMaster;
use arborsync_core::LocalEvent;
use arborsync_core::RedbStorage;
use arborsync_core::config::{ReloadError, SlaveAcl};
use arborsync_core::hash::{ContentHash, FileNode};
use arborsync_core::keys::format_hex_key;
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;

use arborsync_core::master::{
    CasDecision, CentralWalk, Master, PreparedDelete, Reply, decide_cas, reclaim_trash,
};
use arborsync_core::merkle::{self, DirChild, file_node};
use arborsync_core::meta::{EntryKind, FileMetadata, hash_bytes};
use arborsync_core::path::RESERVED_CONFLICTS;
use arborsync_core::protocol::{BulkEncoding, BulkHeader, ProtocolMessage};
use arborsync_core::recovery::{EpochId, MasterRecoveryMark};
use arborsync_core::test_support::{
    ALICE, BACKUP, MTIME, MemoryContent, SyncSandbox, mem_store, name, p, slave_acl, subscribe,
    two_slave_master,
};

fn file(byte: u8) -> FileMetadata {
    FileMetadata::file(3, MTIME, 0o100644, ContentHash::from_bytes([byte; 32]))
}

fn dir() -> FileMetadata {
    FileMetadata::directory(MTIME, 0o040755)
}

#[test]
fn cas_accepts_a_create_on_absence_or_a_matching_basis() {
    let live = file(1);
    let rival = file(2);
    let live_dir = dir();
    let stale_dir = FileMetadata::directory(MTIME, 0o040700);

    type Case<'a> = (
        &'a str,
        Option<&'a FileMetadata>,
        Option<FileNode>,
        Option<EntryKind>,
        CasDecision,
    );
    let cases: Vec<Case<'_>> = vec![
        (
            "create an absent file",
            None,
            None,
            Some(EntryKind::File),
            CasDecision::Accept,
        ),
        (
            "create an absent directory",
            None,
            None,
            Some(EntryKind::Dir),
            CasDecision::Accept,
        ),
        (
            "create over a live file",
            Some(&live),
            None,
            Some(EntryKind::File),
            CasDecision::Reject {
                current: Some(live.clone()),
            },
        ),
        (
            "update on a matching basis",
            Some(&live),
            Some(file_node(&live)),
            Some(EntryKind::File),
            CasDecision::Accept,
        ),
        (
            "update on a stale basis",
            Some(&live),
            Some(file_node(&rival)),
            Some(EntryKind::File),
            CasDecision::Reject {
                current: Some(live.clone()),
            },
        ),
        (
            "delete on a matching basis",
            Some(&live),
            Some(file_node(&live)),
            None,
            CasDecision::Accept,
        ),
        (
            "basis for a path that is gone",
            None,
            Some(file_node(&live)),
            Some(EntryKind::File),
            CasDecision::Reject { current: None },
        ),
        (
            "file replaced by a directory",
            Some(&live),
            Some(file_node(&live)),
            Some(EntryKind::Dir),
            CasDecision::Accept,
        ),
        (
            "directory replaced by a file",
            Some(&live_dir),
            Some(file_node(&live_dir)),
            Some(EntryKind::File),
            CasDecision::Accept,
        ),
        (
            "file replaced by a symlink",
            Some(&live),
            Some(file_node(&live)),
            Some(EntryKind::Symlink),
            CasDecision::Accept,
        ),
        (
            "kind change on a stale basis",
            Some(&live),
            Some(file_node(&rival)),
            Some(EntryKind::Dir),
            CasDecision::Reject {
                current: Some(live.clone()),
            },
        ),
        (
            "update a directory on a matching basis",
            Some(&live_dir),
            Some(file_node(&live_dir)),
            Some(EntryKind::Dir),
            CasDecision::Accept,
        ),
        (
            "update a directory on a stale basis",
            Some(&live_dir),
            Some(file_node(&stale_dir)),
            Some(EntryKind::Dir),
            CasDecision::Reject {
                current: Some(live_dir.clone()),
            },
        ),
        (
            "delete a directory on a matching basis",
            Some(&live_dir),
            Some(file_node(&live_dir)),
            None,
            CasDecision::Accept,
        ),
        (
            "delete a directory on a stale basis",
            Some(&live_dir),
            Some(file_node(&stale_dir)),
            None,
            CasDecision::Reject {
                current: Some(live_dir.clone()),
            },
        ),
    ];

    for (label, current, basis, new_kind, expected) in cases {
        assert_eq!(decide_cas(current, basis, new_kind), expected, "{label}");
    }
}

#[test]
fn successful_content_replace_writes_no_sidecar() {
    let sandbox = SyncSandbox::new();
    let old = b"old";
    let new = b"new";
    let old_hash = hash_bytes(old);
    let new_hash = hash_bytes(new);
    let mut bodies = MemoryContent::new();
    bodies.offer(old_hash, old.to_vec());
    bodies.offer(new_hash, new.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let previous = FileMetadata::file(old.len() as u64, MTIME, 0o100644, old_hash);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: previous.clone(),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { .. }) => {}
        other => panic!("expected CasAccept, got {other:?}"),
    }

    let incoming = FileMetadata::file(new.len() as u64, MTIME, 0o100644, new_hash);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: incoming.clone(),
                basis: Some(file_node(&previous)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept {
            file_node: node, ..
        }) => assert_eq!(node, Some(file_node(&incoming))),
        other => panic!("expected CasAccept, got {other:?}"),
    }

    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/hello.txt")).unwrap(),
        new
    );
    assert!(!sandbox.central_root().join(RESERVED_CONFLICTS).exists());
}

#[test]
fn handle_type_change_file_to_dir_accepts_and_fans_out() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    let previous = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: previous.clone(),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { .. }) => {}
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert_eq!(master.poll(BACKUP).len(), 1);

    let new = dir();
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: Some(file_node(&previous)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept {
            checkout_id,
            path,
            file_node: node,
        }) => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src/hello.txt"));
            assert_eq!(node, Some(file_node(&new)));
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }

    let host = sandbox.central_root().join("src/hello.txt");
    assert!(host.is_dir());
    assert_eq!(master.meta(&p("/src/hello.txt")).unwrap().unwrap(), new);

    let pushed = master.poll(BACKUP);
    assert_eq!(pushed.len(), 1);
    match &pushed[0] {
        ProtocolMessage::FileAnnounce {
            checkout_id,
            path,
            new: announced,
            basis,
        } => {
            assert_eq!(checkout_id, "bak");
            assert_eq!(path, &p("/src/hello.txt"));
            assert_eq!(announced, &new);
            assert_eq!(*basis, Some(file_node(&previous)));
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    }
    assert!(master.poll(ALICE).is_empty());

    master
        .note_local(LocalEvent::Removed(p("/src/hello.txt")))
        .unwrap();
    assert!(host.is_dir());
    assert_eq!(master.meta(&p("/src/hello.txt")).unwrap().unwrap(), new);
    assert!(master.poll(BACKUP).is_empty());
    assert!(master.poll(ALICE).is_empty());
}

#[test]
fn handle_type_change_file_to_symlink_and_back() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let file_hash = hash_bytes(hello);
    let target = b"somewhere";
    let link_hash = hash_bytes(target);
    let mut bodies = MemoryContent::new();
    bodies.offer(file_hash, hello.to_vec());
    bodies.offer(link_hash, target.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let previous = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, file_hash);
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: previous.clone(),
                basis: None,
            },
        )
        .unwrap();

    let link = FileMetadata::symlink(target.len() as u64, MTIME, 0o120777, link_hash);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: link.clone(),
                basis: Some(file_node(&previous)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept {
            file_node: node, ..
        }) => {
            assert_eq!(node, Some(file_node(&link)));
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }
    let host = sandbox.central_root().join("src/hello.txt");
    assert!(
        std::fs::symlink_metadata(&host)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_link(&host).unwrap(),
        std::path::Path::new("somewhere")
    );
    assert_eq!(master.meta(&p("/src/hello.txt")).unwrap().unwrap(), link);

    let again = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, file_hash);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: again.clone(),
                basis: Some(file_node(&link)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept {
            file_node: node, ..
        }) => {
            assert_eq!(node, Some(file_node(&again)));
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert_eq!(std::fs::read(&host).unwrap(), hello);
    assert_eq!(master.meta(&p("/src/hello.txt")).unwrap().unwrap(), again);
}

#[test]
fn handle_type_change_dir_to_file_drops_children() {
    let sandbox = SyncSandbox::new();
    let kid_bytes = b"kid";
    let kid_hash = hash_bytes(kid_bytes);
    let file_bytes = b"now-a-file";
    let file_hash = hash_bytes(file_bytes);
    let mut bodies = MemoryContent::new();
    bodies.offer(kid_hash, kid_bytes.to_vec());
    bodies.offer(file_hash, file_bytes.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let nested = dir();
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/nested"),
                new: nested.clone(),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { .. }) => {}
        other => panic!("expected CasAccept, got {other:?}"),
    }

    let kid = FileMetadata::file(kid_bytes.len() as u64, MTIME, 0o100644, kid_hash);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/nested/kid.txt"),
                new: kid.clone(),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { .. }) => {}
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert!(sandbox.central_root().join("src/nested/kid.txt").is_file());

    // Delete the child first via CAS so the directory is empty before replacing it.
    match master
        .handle(
            ALICE,
            ProtocolMessage::Delete {
                checkout_id: "src".into(),
                path: p("/src/nested/kid.txt"),
                basis: file_node(&kid),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { .. }) => {}
        other => panic!("expected CasAccept for child delete, got {other:?}"),
    }

    let replacement = FileMetadata::file(file_bytes.len() as u64, MTIME, 0o100644, file_hash);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/nested"),
                new: replacement.clone(),
                basis: Some(file_node(&nested)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept {
            file_node: node, ..
        }) => {
            assert_eq!(node, Some(file_node(&replacement)));
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }

    assert!(!sandbox.central_root().join("src/nested/kid.txt").exists());
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/nested")).unwrap(),
        file_bytes
    );
    assert_eq!(master.meta(&p("/src/nested/kid.txt")).unwrap(), None);
    assert_eq!(
        master.meta(&p("/src/nested")).unwrap().unwrap(),
        replacement
    );
    assert!(!sandbox.central_root().join(RESERVED_CONFLICTS).exists());
}

#[test]
fn handle_type_change_stale_basis_is_cas_reject() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let previous = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: previous.clone(),
                basis: None,
            },
        )
        .unwrap();

    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: dir(),
                basis: Some(file_node(&file(9))),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasReject { path, current, .. }) => {
            assert_eq!(path, p("/src/hello.txt"));
            assert_eq!(current, Some(previous.clone()));
        }
        other => panic!("expected CasReject, got {other:?}"),
    }

    let host = sandbox.central_root().join("src/hello.txt");
    assert!(host.is_file());
    assert_eq!(std::fs::read(&host).unwrap(), hello);
    assert_eq!(
        master.meta(&p("/src/hello.txt")).unwrap().unwrap(),
        previous
    );
}

#[test]
fn note_local_type_change_file_to_dir_fans_out_with_previous_basis() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    sandbox
        .tree(&sandbox.central_root())
        .file("src/hello.txt", b"typed");
    master
        .note_local(LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let previous = master.meta(&p("/src/hello.txt")).unwrap().unwrap();
    assert_eq!(master.poll(BACKUP).len(), 1);

    std::fs::remove_file(sandbox.central_root().join("src/hello.txt")).unwrap();
    std::fs::create_dir(sandbox.central_root().join("src/hello.txt")).unwrap();
    master
        .note_local(LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let new = master.meta(&p("/src/hello.txt")).unwrap().unwrap();
    assert_eq!(new.kind(), EntryKind::Dir);

    let pushed = master.poll(BACKUP);
    assert_eq!(pushed.len(), 1);
    match &pushed[0] {
        ProtocolMessage::FileAnnounce {
            path,
            new: announced,
            basis,
            ..
        } => {
            assert_eq!(path, &p("/src/hello.txt"));
            assert_eq!(announced, &new);
            assert_eq!(*basis, Some(file_node(&previous)));
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    }
}

#[test]
fn subscribe_cas_fanout() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);

    let ack = master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    match ack {
        Reply::Send(ProtocolMessage::SubscribeAck { checkouts }) => {
            assert_eq!(checkouts.len(), 1);
            assert_eq!(checkouts[0].id, "src");
            assert_eq!(checkouts[0].central, p("/src"));
            assert_eq!(checkouts[0].master_root, merkle::empty_dir_node().into());
        }
        other => panic!("expected SubscribeAck, got {other:?}"),
    }

    let denied = master
        .handle(ALICE, subscribe("dev-alice", &[("root", "/")]))
        .unwrap();
    match denied {
        Reply::Send(ProtocolMessage::SubscribeReject {
            denied_centrals, ..
        }) => assert_eq!(denied_centrals, vec![p("/")]),
        other => panic!("expected SubscribeReject, got {other:?}"),
    }

    master
        .handle(
            BACKUP,
            subscribe("backup-1", &[("src", "/src"), ("bak", "/")]),
        )
        .unwrap();

    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o644, hash);
    let accept = master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: None,
            },
        )
        .unwrap();
    match accept {
        Reply::Send(ProtocolMessage::CasAccept {
            checkout_id,
            path,
            file_node: node,
        }) => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src/hello.txt"));
            assert_eq!(node, Some(file_node(&new)));
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/hello.txt")).unwrap(),
        hello
    );
    assert_eq!(
        master.meta(&p("/src/hello.txt")).unwrap().unwrap(),
        new.clone()
    );

    let pushed = master.poll(BACKUP);
    assert_eq!(pushed.len(), 2);
    let mut ids: Vec<String> = pushed
        .into_iter()
        .map(|msg| match msg {
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new: announced,
                basis,
            } => {
                assert_eq!(path, p("/src/hello.txt"));
                assert_eq!(announced, new);
                assert_eq!(basis, None);
                checkout_id
            }
            other => panic!("expected FileAnnounce, got {other:?}"),
        })
        .collect();
    ids.sort();
    assert_eq!(ids, ["bak", "src"]);
    assert!(master.poll(ALICE).is_empty());

    let reject = master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new,
                basis: None,
            },
        )
        .unwrap();
    match reject {
        Reply::Send(ProtocolMessage::CasReject { current, .. }) => {
            assert_eq!(current.unwrap().content_hash(), hash)
        }
        other => panic!("expected CasReject, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/hello.txt")).unwrap(),
        hello
    );
    assert!(master.poll(BACKUP).is_empty());
}

#[test]
fn directory_cas_create_chmod_and_delete() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(
            BACKUP,
            subscribe("backup-1", &[("src", "/src"), ("bak", "/")]),
        )
        .unwrap();

    let created = dir();
    let path = p("/src/nested");
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: path.clone(),
                new: created.clone(),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept {
            checkout_id,
            path: accepted,
            file_node: node,
        }) => {
            assert_eq!(checkout_id, "src");
            assert_eq!(accepted, path);
            assert_eq!(node, Some(file_node(&created)));
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert!(sandbox.central_root().join("src/nested").is_dir());
    assert_eq!(master.meta(&path).unwrap().unwrap(), created);

    let pushed = master.poll(BACKUP);
    assert_eq!(pushed.len(), 2);
    let mut ids: Vec<String> = pushed
        .into_iter()
        .map(|msg| match msg {
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path: announced,
                new,
                basis,
            } => {
                assert_eq!(announced, path);
                assert_eq!(new, created);
                assert_eq!(basis, None);
                checkout_id
            }
            other => panic!("expected FileAnnounce, got {other:?}"),
        })
        .collect();
    ids.sort();
    assert_eq!(ids, ["bak", "src"]);
    assert!(master.poll(ALICE).is_empty());

    let chmodded = FileMetadata::directory(MTIME, 0o040700);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: path.clone(),
                new: chmodded.clone(),
                basis: Some(file_node(&created)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept {
            file_node: node, ..
        }) => assert_eq!(node, Some(file_node(&chmodded))),
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert_eq!(master.meta(&path).unwrap().unwrap().mode(), 0o040700);
    let _ = master.poll(BACKUP);

    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: path.clone(),
                new: FileMetadata::directory(MTIME, 0o040711),
                basis: Some(file_node(&created)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasReject { current, .. }) => {
            assert_eq!(current, Some(chmodded.clone()))
        }
        other => panic!("expected CasReject, got {other:?}"),
    }
    assert_eq!(master.meta(&path).unwrap().unwrap().mode(), 0o040700);
    assert!(master.poll(BACKUP).is_empty());

    match master
        .handle(
            ALICE,
            ProtocolMessage::Delete {
                checkout_id: "src".into(),
                path: path.clone(),
                basis: file_node(&created),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasReject { current, .. }) => {
            assert_eq!(current, Some(chmodded.clone()))
        }
        other => panic!("expected CasReject, got {other:?}"),
    }
    assert!(sandbox.central_root().join("src/nested").is_dir());

    match master
        .handle(
            ALICE,
            ProtocolMessage::Delete {
                checkout_id: "src".into(),
                path: path.clone(),
                basis: file_node(&chmodded),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept {
            checkout_id,
            path: accepted,
            file_node: node,
        }) => {
            assert_eq!(checkout_id, "src");
            assert_eq!(accepted, path);
            assert_eq!(node, None);
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert!(!sandbox.central_root().join("src/nested").exists());
    assert_eq!(master.meta(&path).unwrap(), None);

    let pushed = master.poll(BACKUP);
    assert_eq!(pushed.len(), 2);
    let mut ids: Vec<String> = pushed
        .into_iter()
        .map(|msg| match msg {
            ProtocolMessage::Delete {
                checkout_id,
                path: deleted,
                basis,
            } => {
                assert_eq!(deleted, path);
                assert_eq!(basis, file_node(&chmodded));
                checkout_id
            }
            other => panic!("expected Delete, got {other:?}"),
        })
        .collect();
    ids.sort();
    assert_eq!(ids, ["bak", "src"]);
    assert!(master.poll(ALICE).is_empty());
}

#[test]
fn a_local_event_for_the_masters_own_write_does_not_fan_out_again() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: FileMetadata::file(hello.len() as u64, MTIME, 0o644, hash),
                basis: None,
            },
        )
        .unwrap();
    assert_eq!(master.poll(BACKUP).len(), 1);

    master
        .note_local(LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    assert!(master.poll(BACKUP).is_empty());
}

#[test]
fn a_local_edit_the_master_did_not_write_fans_out() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    sandbox
        .tree(&sandbox.central_root())
        .file("src/edit.txt", b"typed by hand");
    master
        .note_local(LocalEvent::Changed(p("/src/edit.txt")))
        .unwrap();

    let pushed = master.poll(BACKUP);
    assert_eq!(pushed.len(), 1);
    match &pushed[0] {
        ProtocolMessage::FileAnnounce {
            path, new, basis, ..
        } => {
            assert_eq!(path, &p("/src/edit.txt"));
            assert_eq!(new.content_hash(), hash_bytes(b"typed by hand"));
            assert_eq!(*basis, None);
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    }

    std::fs::remove_file(sandbox.central_root().join("src/edit.txt")).unwrap();
    let removed = master.meta(&p("/src/edit.txt")).unwrap().unwrap();
    master
        .note_local(LocalEvent::Removed(p("/src/edit.txt")))
        .unwrap();
    assert_eq!(master.meta(&p("/src/edit.txt")).unwrap(), None);

    let pushed = master.poll(BACKUP);
    assert_eq!(pushed.len(), 1);
    match &pushed[0] {
        ProtocolMessage::Delete { path, basis, .. } => {
            assert_eq!(path, &p("/src/edit.txt"));
            assert_eq!(*basis, file_node(&removed));
        }
        other => panic!("expected Delete, got {other:?}"),
    }
}

#[test]
fn a_remove_event_for_a_recreated_central_file_fans_out_the_new_bytes() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    sandbox
        .tree(&sandbox.central_root())
        .file("src/edit.txt", b"old");
    master
        .note_local(LocalEvent::Changed(p("/src/edit.txt")))
        .unwrap();
    let _ = master.poll(BACKUP);
    let old = master.meta(&p("/src/edit.txt")).unwrap().unwrap();

    let host = sandbox.central_root().join("src/edit.txt");
    std::fs::remove_file(&host).unwrap();
    std::fs::write(&host, b"new").unwrap();
    master
        .note_local(LocalEvent::Removed(p("/src/edit.txt")))
        .unwrap();

    let pushed = master.poll(BACKUP);
    assert_eq!(pushed.len(), 1);
    match &pushed[0] {
        ProtocolMessage::FileAnnounce {
            path, new, basis, ..
        } => {
            assert_eq!(path, &p("/src/edit.txt"));
            assert_eq!(new.content_hash(), hash_bytes(b"new"));
            assert_eq!(*basis, Some(file_node(&old)));
        }
        other => panic!("expected FileAnnounce of the recreated file, got {other:?}"),
    }
    assert_eq!(std::fs::read(&host).unwrap(), b"new");
    assert_eq!(
        master
            .meta(&p("/src/edit.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"new")
    );
}

#[test]
fn handle_rename_moves_the_file_accepts_both_paths_and_fans_out() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    sandbox
        .tree(&sandbox.central_root())
        .file("src/old.txt", b"moved");
    master
        .note_local(LocalEvent::Changed(p("/src/old.txt")))
        .unwrap();
    let _ = master.poll(BACKUP);
    let _ = master.poll(ALICE);
    let from_meta = master.meta(&p("/src/old.txt")).unwrap().unwrap();

    match master
        .handle(
            ALICE,
            ProtocolMessage::Rename {
                checkout_id: "src".into(),
                from: p("/src/old.txt"),
                to: p("/src/new.txt"),
                from_basis: file_node(&from_meta),
                to_new: from_meta.clone(),
            },
        )
        .unwrap()
    {
        Reply::SendMany(msgs) => match &msgs[..] {
            [
                ProtocolMessage::CasAccept {
                    path: from_path,
                    file_node: from_node,
                    ..
                },
                ProtocolMessage::CasAccept {
                    path: to_path,
                    file_node: to_node,
                    ..
                },
            ] => {
                assert_eq!(from_path, &p("/src/old.txt"));
                assert_eq!(*from_node, None);
                assert_eq!(to_path, &p("/src/new.txt"));
                assert_eq!(*to_node, Some(file_node(&from_meta)));
            }
            other => panic!("expected [CasAccept(from), CasAccept(to)], got {other:?}"),
        },
        other => panic!("expected Reply::SendMany, got {other:?}"),
    }

    assert!(sandbox.central_root().join("src/new.txt").exists());
    assert!(!sandbox.central_root().join("src/old.txt").exists());
    assert!(master.poll(ALICE).is_empty());

    let backup = master.poll(BACKUP);
    match &backup[..] {
        [ProtocolMessage::Rename { from, to, .. }] => {
            assert_eq!(from, &p("/src/old.txt"));
            assert_eq!(to, &p("/src/new.txt"));
        }
        other => panic!("expected Rename fan-out, got {other:?}"),
    }
}

#[test]
fn handle_rename_rejects_a_stale_from_basis_and_leaves_disk() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    sandbox
        .tree(&sandbox.central_root())
        .file("src/old.txt", b"moved");
    master
        .note_local(LocalEvent::Changed(p("/src/old.txt")))
        .unwrap();
    let from_meta = master.meta(&p("/src/old.txt")).unwrap().unwrap();
    let stale = file(9);

    match master
        .handle(
            ALICE,
            ProtocolMessage::Rename {
                checkout_id: "src".into(),
                from: p("/src/old.txt"),
                to: p("/src/new.txt"),
                from_basis: file_node(&stale),
                to_new: from_meta,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasReject { path, .. }) => {
            assert_eq!(path, p("/src/old.txt"));
        }
        other => panic!("expected CasReject on from, got {other:?}"),
    }
    assert!(sandbox.central_root().join("src/old.txt").exists());
    assert!(!sandbox.central_root().join("src/new.txt").exists());
}

#[test]
fn handle_rename_rejects_when_to_already_exists() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    sandbox
        .tree(&sandbox.central_root())
        .file("src/old.txt", b"moved");
    sandbox
        .tree(&sandbox.central_root())
        .file("src/new.txt", b"taken");
    master
        .note_local(LocalEvent::Changed(p("/src/old.txt")))
        .unwrap();
    master
        .note_local(LocalEvent::Changed(p("/src/new.txt")))
        .unwrap();
    let from_meta = master.meta(&p("/src/old.txt")).unwrap().unwrap();

    match master
        .handle(
            ALICE,
            ProtocolMessage::Rename {
                checkout_id: "src".into(),
                from: p("/src/old.txt"),
                to: p("/src/new.txt"),
                from_basis: file_node(&from_meta),
                to_new: from_meta,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasReject { path, .. }) => {
            assert_eq!(path, p("/src/new.txt"));
        }
        other => panic!("expected CasReject on to, got {other:?}"),
    }
    assert!(sandbox.central_root().join("src/old.txt").exists());
    assert!(sandbox.central_root().join("src/new.txt").exists());
}

#[test]
fn subscribe_ack_reports_the_directory_hash_the_commit_rebuilt() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o644, hash);
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: new.clone(),
                basis: None,
            },
        )
        .unwrap();

    let expected = merkle::dir_node(&[DirChild::File {
        name: name("hello.txt"),
        node: file_node(&new),
    }]);
    match master
        .handle(BACKUP, subscribe("backup-1", &[("src", "/src")]))
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SubscribeAck { checkouts }) => {
            assert_eq!(checkouts[0].master_root, expected.into())
        }
        other => panic!("expected SubscribeAck, got {other:?}"),
    }
}

#[test]
fn an_unwritable_peer_grows_no_outbox() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    let announce = |path: &str| ProtocolMessage::FileAnnounce {
        checkout_id: "src".into(),
        path: p(path),
        new: FileMetadata::file(hello.len() as u64, MTIME, 0o644, hash),
        basis: None,
    };

    master.set_writable(BACKUP, false);
    master.handle(ALICE, announce("/src/first.txt")).unwrap();
    assert!(master.poll(BACKUP).is_empty());

    master.set_writable(BACKUP, true);
    master.handle(ALICE, announce("/src/second.txt")).unwrap();
    let pushed = master.poll(BACKUP);
    assert_eq!(pushed.len(), 1);
    match &pushed[0] {
        ProtocolMessage::FileAnnounce { path, .. } => assert_eq!(path, &p("/src/second.txt")),
        other => panic!("expected FileAnnounce, got {other:?}"),
    }
}

#[test]
fn an_unknown_static_key_is_hung_up_before_any_index_read() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    match master
        .handle([0xEE; 32], subscribe("dev-alice", &[("src", "/src")]))
        .unwrap()
    {
        Reply::Hangup { .. } => {}
        other => panic!("expected Hangup, got {other:?}"),
    }
}

#[test]
fn an_announce_outside_the_subscribed_central_is_an_error_not_a_cas_reject() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let reply = master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/docs/hello.txt"),
                new: FileMetadata::file(hello.len() as u64, MTIME, 0o644, hash),
                basis: None,
            },
        )
        .unwrap();
    match reply {
        Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, "outside_central"),
        other => panic!("expected Error, got {other:?}"),
    }
    assert!(!sandbox.central_root().join("docs/hello.txt").exists());
}

#[test]
fn a_later_bulk_finish_loses_cas_against_the_live_node() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    let path = p("/src/hello.txt");
    let alice_body = b"alice-bytes";
    let backup_body = b"backup-bytes";
    let alice_new = FileMetadata::file(
        alice_body.len() as u64,
        MTIME,
        0o100644,
        hash_bytes(alice_body),
    );
    let backup_new = FileMetadata::file(
        backup_body.len() as u64,
        MTIME,
        0o100644,
        hash_bytes(backup_body),
    );
    for (peer, checkout_id, new) in [
        (ALICE, "src", alice_new.clone()),
        (BACKUP, "bak", backup_new.clone()),
    ] {
        match master
            .handle(
                peer,
                ProtocolMessage::FileAnnounce {
                    checkout_id: checkout_id.into(),
                    path: path.clone(),
                    new,
                    basis: None,
                },
            )
            .unwrap()
        {
            Reply::Send(ProtocolMessage::SignatureRequest { .. }) => {}
            other => panic!("expected SignatureRequest, got {other:?}"),
        }
    }

    let finish = |master: &mut Master,
                  peer: [u8; 32],
                  checkout_id: &str,
                  body: &[u8]| {
        master.apply_bulk(
            peer,
            BulkHeader {
                path: path.clone(),
                checkout_id: checkout_id.into(),
                want_hash: hash_bytes(body),
                encoding: BulkEncoding::Whole,
                size: body.len() as u64,
            },
            body,
        )
    };

    match finish(&mut master, BACKUP, "bak", backup_body).unwrap() {
        Reply::Send(ProtocolMessage::CasAccept {
            file_node: node, ..
        }) => {
            assert_eq!(node, Some(file_node(&backup_new)));
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }
    match finish(&mut master, ALICE, "src", alice_body).unwrap() {
        Reply::Send(ProtocolMessage::CasReject { current, .. }) => {
            assert_eq!(current.as_ref(), Some(&backup_new));
        }
        other => panic!("expected CasReject, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/hello.txt")).unwrap(),
        backup_body
    );
    assert_eq!(master.meta(&path).unwrap().as_ref(), Some(&backup_new));
}

#[test]
fn a_reserved_name_on_the_wire_is_rejected_and_not_indexed() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    let announced = [
        (
            BACKUP,
            "bak",
            "/.arborsync-tmp/scratch",
            ".arborsync-tmp/scratch",
        ),
        (
            ALICE,
            "src",
            "/src/.arborsync-conflicts/noise",
            "src/.arborsync-conflicts/noise",
        ),
    ];
    for (peer, checkout_id, canonical, host) in announced {
        match master
            .handle(
                peer,
                ProtocolMessage::FileAnnounce {
                    checkout_id: checkout_id.into(),
                    path: p(canonical),
                    new: dir(),
                    basis: None,
                },
            )
            .unwrap()
        {
            Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, "reserved_name"),
            other => panic!("expected reserved_name, got {other:?}"),
        }
        assert_eq!(master.meta(&p(canonical)).unwrap(), None);
        assert!(!sandbox.central_root().join(host).exists());
    }

    let root_tmp = p("/.arborsync-tmp");
    let verbs = [
        ProtocolMessage::Delete {
            checkout_id: "bak".into(),
            path: root_tmp.clone(),
            basis: file_node(&dir()),
        },
        ProtocolMessage::Rename {
            checkout_id: "bak".into(),
            from: p("/keep.txt"),
            to: p("/.arborsync-conflicts/keep.txt"),
            from_basis: file_node(&file(1)),
            to_new: file(1),
        },
        ProtocolMessage::DirListRequest {
            checkout_id: "bak".into(),
            path: root_tmp.clone(),
            after: None,
        },
        ProtocolMessage::SignatureRequest {
            checkout_id: "bak".into(),
            path: p("/.arborsync-conflicts/noise"),
            want_hash: ContentHash::ZERO,
            signature: Vec::new(),
        },
    ];
    for msg in verbs {
        match master.handle(BACKUP, msg).unwrap() {
            Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, "reserved_name"),
            other => panic!("expected reserved_name, got {other:?}"),
        }
    }
}

#[test]
fn resubscribing_from_a_rotated_key_makes_the_old_key_inert() {
    const ALICE_NEW: [u8; 32] = [0xA2; 32];
    let sandbox = SyncSandbox::new();
    let cfg_path = sandbox.write_master_config(vec![SlaveAcl {
        id: "dev-alice".into(),
        public_keys: vec![format_hex_key(&ALICE), format_hex_key(&ALICE_NEW)],
        allowed_prefixes: vec!["/src".into()],
    }]);
    let cfg = LoadedMaster::load(&cfg_path).unwrap();
    let mut master = Master::open(cfg, mem_store()).unwrap();

    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(ALICE_NEW, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/hello.txt"),
                new: file(1),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, "not_subscribed"),
        other => panic!("expected Error, got {other:?}"),
    }

    master.disconnect(ALICE);

    match master
        .handle(
            ALICE_NEW,
            ProtocolMessage::Delete {
                checkout_id: "src".into(),
                path: p("/src/absent.txt"),
                basis: file_node(&file(1)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasReject { path, .. }) => {
            assert_eq!(path, p("/src/absent.txt"))
        }
        other => panic!("the live session survived the stale disconnect, got {other:?}"),
    }
}

#[test]
fn open_drops_an_indexed_file_that_is_gone_from_disk() {
    let sandbox = SyncSandbox::new();
    let cfg_path = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let cfg = LoadedMaster::load(&cfg_path).unwrap();
    let mut master =
        Master::open(cfg, RedbStorage::open(&sandbox.master_db()).unwrap()).unwrap();
    sandbox
        .tree(&sandbox.central_root())
        .file("src/hello.txt", b"hello");
    master.rescan().unwrap();
    assert!(master.meta(&p("/src/hello.txt")).unwrap().is_some());
    drop(master);
    std::fs::remove_file(sandbox.central_root().join("src/hello.txt")).unwrap();

    let cfg = LoadedMaster::load(&cfg_path).unwrap();
    let master = Master::open(cfg, RedbStorage::open(&sandbox.master_db()).unwrap()).unwrap();
    assert!(
        master.meta(&p("/src/hello.txt")).unwrap().is_none(),
        "a restart must forget a file the disk no longer has"
    );
}

#[test]
fn open_refuses_to_survey_while_a_prefix_is_replacing() {
    let sandbox = SyncSandbox::new();
    let cfg_path = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let cfg = LoadedMaster::load(&cfg_path).unwrap();
    let mut master =
        Master::open(cfg, RedbStorage::open(&sandbox.master_db()).unwrap()).unwrap();
    sandbox
        .tree(&sandbox.central_root())
        .file("src/hello.txt", b"hello");
    master.rescan().unwrap();
    assert!(master.meta(&p("/src/hello.txt")).unwrap().is_some());
    drop(master);
    std::fs::remove_file(sandbox.central_root().join("src/hello.txt")).unwrap();

    {
        let store = RedbStorage::open(&sandbox.master_db()).unwrap();
        store
            .put_recovery_mark(
                &p("/src"),
                &MasterRecoveryMark::Replacing {
                    seq: 1,
                    epoch_id: EpochId::random(),
                },
            )
            .unwrap();
    }

    let cfg = LoadedMaster::load(&cfg_path).unwrap();
    let err = match Master::open(cfg, RedbStorage::open(&sandbox.master_db()).unwrap()) {
        Err(err) => err,
        Ok(_) => panic!("open should refuse to survey while a prefix is replacing"),
    };
    let text = err.to_string();
    assert!(text.contains("Still replacing"), "{text}");
    assert!(text.contains("/src"), "{text}");

    let store = RedbStorage::open(&sandbox.master_db()).unwrap();
    assert!(
        store
            .get_meta(&arborsync_core::CheckoutId::master(), &p("/src/hello.txt"))
            .unwrap()
            .is_some(),
        "open must not drop the indexed file while the prefix is replacing"
    );
}

#[test]
fn open_indexes_a_central_tree_that_predates_the_index() {
    let sandbox = SyncSandbox::new();
    let tree = sandbox.tree(&sandbox.central_root());
    tree.file("src/hello.txt", b"hello");
    tree.mkdir("docs");

    let master = two_slave_master(&sandbox, MemoryContent::new());

    let indexed = master.meta(&p("/src/hello.txt")).unwrap().unwrap();
    assert_eq!(indexed.kind(), EntryKind::File);
    assert_eq!(indexed.size(), 5);
    assert_eq!(indexed.content_hash(), hash_bytes(b"hello"));
    assert_eq!(
        master.meta(&p("/docs")).unwrap().unwrap().kind(),
        EntryKind::Dir
    );
    assert_eq!(
        master.meta(&p("/src")).unwrap().unwrap().kind(),
        EntryKind::Dir
    );
}

fn root_report(id: &str, central: &str) -> ProtocolMessage {
    ProtocolMessage::RootReport {
        checkout_id: id.into(),
        path: p(central),
        root: merkle::empty_dir_node().into(),
    }
}

#[test]
fn reload_removes_acl_and_forgets_the_live_session() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let next = LoadedMaster::load(sandbox.write_master_config(vec![slave_acl(
        "backup-1",
        BACKUP,
        &["/"],
    )]))
    .unwrap();
    let plan = master.reload(next).unwrap();
    assert!(plan.drop_peers.contains(&ALICE));
    assert_eq!(plan.drop_slave_ids, vec!["dev-alice".to_string()]);
    assert_eq!(master.authorize_peer(&ALICE), None);

    match master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap()
    {
        Reply::Hangup { reason, rate_limit } => {
            assert_eq!(reason, "unknown static key");
            assert!(rate_limit);
        }
        other => panic!("expected Hangup, got {other:?}"),
    }
}

#[test]
fn reload_tightens_prefix_and_drops_that_checkout() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(
            BACKUP,
            subscribe("backup-1", &[("src", "/src"), ("bak", "/")]),
        )
        .unwrap();

    let next = LoadedMaster::load(sandbox.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src"]),
        slave_acl("backup-1", BACKUP, &["/src"]),
    ]))
    .unwrap();
    master.reload(next).unwrap();

    match master.handle(BACKUP, root_report("bak", "/")).unwrap() {
        Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, "not_subscribed"),
        other => panic!("expected not_subscribed, got {other:?}"),
    }
    match master.handle(BACKUP, root_report("src", "/src")).unwrap() {
        Reply::Send(ProtocolMessage::Error { code, .. }) => {
            assert_ne!(code, "not_subscribed")
        }
        Reply::Send(ProtocolMessage::RootAck { checkout_id, .. }) => {
            assert_eq!(checkout_id, "src")
        }
        other => panic!("expected RootAck or non-not_subscribed, got {other:?}"),
    }
}

#[test]
fn reload_keeps_old_cfg_when_listen_addr_changes() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let path = sandbox.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src"]),
        slave_acl("backup-1", BACKUP, &["/"]),
    ]);
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("127.0.0.1:0", "127.0.0.1:9443");
    let next = LoadedMaster::parse(&text).unwrap();
    match master.reload(next) {
        Err(ReloadError::RestartRequired { fields }) => {
            assert!(fields.contains(&"listen_addr".to_string()));
        }
        other => panic!("expected RestartRequired, got {other:?}"),
    }
    assert_eq!(master.authorize_peer(&ALICE), Some("dev-alice"));
}

#[test]
fn reload_accepts_an_extra_rotation_key() {
    const ALICE_NEW: [u8; 32] = [0xA2; 32];
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let next = LoadedMaster::load(sandbox.write_master_config(vec![
        SlaveAcl {
            id: "dev-alice".into(),
            public_keys: vec![format_hex_key(&ALICE), format_hex_key(&ALICE_NEW)],
            allowed_prefixes: vec!["/src".into()],
        },
        slave_acl("backup-1", BACKUP, &["/"]),
    ]))
    .unwrap();
    master.reload(next).unwrap();
    assert_eq!(master.authorize_peer(&ALICE), Some("dev-alice"));
    assert_eq!(master.authorize_peer(&ALICE_NEW), Some("dev-alice"));
}

#[test]
fn slave_id_mismatch_is_hangup() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    match master
        .handle(ALICE, subscribe("backup-1", &[("src", "/src")]))
        .unwrap()
    {
        Reply::Hangup { reason, rate_limit } => {
            assert_eq!(reason, "slave_id backup-1 is not bound to this key");
            assert!(rate_limit);
        }
        other => panic!("expected Hangup, got {other:?}"),
    }
}

#[test]
fn disconnect_drops_that_peers_pending_and_keeps_the_other() {
    let sandbox = SyncSandbox::new();
    let cfg_path = sandbox.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src"]),
        slave_acl("backup-1", BACKUP, &["/"]),
    ]);
    let cfg = LoadedMaster::load(&cfg_path).unwrap();
    let mut master = Master::open(cfg, mem_store()).unwrap();
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    let hello = b"hello";
    let hash = hash_bytes(hello);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o644, hash);
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/alice.txt"),
                new: new.clone(),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest { path, .. }) => {
            assert_eq!(path, p("/src/alice.txt"))
        }
        other => panic!("expected SignatureRequest, got {other:?}"),
    }
    match master
        .handle(
            BACKUP,
            ProtocolMessage::FileAnnounce {
                checkout_id: "bak".into(),
                path: p("/backup.txt"),
                new,
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest { path, .. }) => {
            assert_eq!(path, p("/backup.txt"))
        }
        other => panic!("expected SignatureRequest, got {other:?}"),
    }

    master.disconnect(ALICE);
    let alice_header = arborsync_core::protocol::BulkHeader {
        checkout_id: "src".into(),
        path: p("/src/alice.txt"),
        want_hash: hash,
        encoding: arborsync_core::protocol::BulkEncoding::Whole,
        size: hello.len() as u64,
    };
    match master.apply_bulk(ALICE, alice_header.clone(), hello).unwrap() {
        Reply::Send(ProtocolMessage::Error { code, .. }) => {
            assert_eq!(code, "not_subscribed")
        }
        other => panic!("expected not_subscribed, got {other:?}"),
    }
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    match master.apply_bulk(ALICE, alice_header, hello).unwrap() {
        Reply::Send(ProtocolMessage::Error { code, .. }) => {
            assert_eq!(code, "unknown_transfer")
        }
        other => panic!("expected unknown_transfer, got {other:?}"),
    }
    match master
        .apply_bulk(
            BACKUP,
            arborsync_core::protocol::BulkHeader {
                checkout_id: "bak".into(),
                path: p("/backup.txt"),
                want_hash: hash,
                encoding: arborsync_core::protocol::BulkEncoding::Whole,
                size: hello.len() as u64,
            },
            hello,
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { path, .. }) => {
            assert_eq!(path, p("/backup.txt"))
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }
}

#[test]
fn write_event_reuses_content_hash_when_only_mode_changes() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();
    sandbox
        .tree(&sandbox.central_root())
        .file("edit.txt", b"typed by hand");
    master
        .note_local(LocalEvent::Changed(p("/edit.txt")))
        .unwrap();
    let first = master.meta(&p("/edit.txt")).unwrap().unwrap();
    let _ = master.poll(BACKUP);
    sandbox
        .tree(&sandbox.central_root())
        .set_mode("edit.txt", first.mode() | 0o111);
    sandbox
        .tree(&sandbox.central_root())
        .set_mtime_ns("edit.txt", first.mtime_ns());
    master
        .note_local(LocalEvent::Changed(p("/edit.txt")))
        .unwrap();
    let second = master.meta(&p("/edit.txt")).unwrap().unwrap();
    assert_eq!(second.content_hash(), first.content_hash());
    assert_ne!(second.mode(), first.mode());
    match &master.poll(BACKUP)[..] {
        [ProtocolMessage::FileAnnounce { new, .. }] => {
            assert_eq!(new.content_hash(), first.content_hash());
            assert_ne!(new.mode(), first.mode());
        }
        other => panic!("expected chmod FileAnnounce, got {other:?}"),
    }
}

#[test]
fn rescan_reuses_content_hash_when_only_mode_changes() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let bytes = vec![b'x'; 8192];
    sandbox
        .tree(&sandbox.central_root())
        .file("big.bin", &bytes);
    master.rescan().unwrap();
    let first = master.meta(&p("/big.bin")).unwrap().unwrap();
    assert_eq!(first.content_hash(), hash_bytes(&bytes));
    sandbox
        .tree(&sandbox.central_root())
        .set_mode("big.bin", first.mode() | 0o111);
    sandbox
        .tree(&sandbox.central_root())
        .set_mtime_ns("big.bin", first.mtime_ns());
    master.rescan().unwrap();
    let second = master.meta(&p("/big.bin")).unwrap().unwrap();
    assert_eq!(second.content_hash(), first.content_hash());
    assert_eq!(second.content_hash(), hash_bytes(&bytes));
    assert_ne!(second.mode(), first.mode());
}

#[test]
fn git_object_fanout_dir_is_indexed_as_dir_and_dir_list_does_not_read_it() {
    let sandbox = SyncSandbox::new();
    let objects = sandbox.central_root().join("src/arborsync/.git/objects/39");
    std::fs::create_dir_all(&objects).unwrap();
    std::fs::write(objects.join("deadbeef"), b"blob").unwrap();

    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.rescan().unwrap();
    let path = p("/src/arborsync/.git/objects/39");
    let meta = master.meta(&path).unwrap().unwrap();
    assert_eq!(meta.kind(), EntryKind::Dir);

    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    match master
        .handle(
            ALICE,
            ProtocolMessage::DirListRequest {
                checkout_id: "src".into(),
                path: path.clone(),
                after: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::DirListResponse { entries, .. }) => {
            assert!(
                entries
                    .iter()
                    .any(|child| child.name().as_str() == "deadbeef")
            );
        }
        other => panic!("expected DirListResponse, got {other:?}"),
    }
}

#[test]
fn signature_request_for_a_git_object_fanout_dir_is_missing_hash() {
    let sandbox = SyncSandbox::new();
    let objects = sandbox.central_root().join("src/arborsync/.git/objects/39");
    std::fs::create_dir_all(&objects).unwrap();
    std::fs::write(objects.join("deadbeef"), b"blob").unwrap();

    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.rescan().unwrap();
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let path = p("/src/arborsync/.git/objects/39");
    match master
        .handle(
            ALICE,
            ProtocolMessage::SignatureRequest {
                checkout_id: "src".into(),
                path: path.clone(),
                want_hash: ContentHash::ZERO,
                signature: Vec::new(),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::Error { code, message }) => {
            assert_eq!(code, "missing_hash");
            assert_eq!(message, path.as_str());
        }
        other => panic!("expected missing_hash, got {other:?}"),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn directory_cas_survives_when_dir_metadata_is_eperm() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let objects = sandbox.central_root().join("src/arborsync/.git/objects/39");
    std::fs::create_dir_all(&objects).unwrap();
    let flagged = std::process::Command::new("chflags")
        .args(["uchg", objects.to_str().unwrap()])
        .status()
        .expect("chflags");
    if !flagged.success() {
        let _ = std::process::Command::new("chflags")
            .args(["nouchg", objects.to_str().unwrap()])
            .status();
        panic!("chflags uchg failed; cannot synthesize EPERM on a directory");
    }

    let announced = FileMetadata::directory(MTIME, 0o040755);
    let path = p("/src/arborsync/.git/objects/39");
    let result = master.handle(
        ALICE,
        ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: path.clone(),
            new: announced.clone(),
            basis: None,
        },
    );
    let _ = std::process::Command::new("chflags")
        .args(["nouchg", objects.to_str().unwrap()])
        .status();
    match result.unwrap() {
        Reply::Send(ProtocolMessage::CasAccept {
            file_node: node, ..
        }) => assert_eq!(node, Some(file_node(&announced))),
        other => panic!("expected CasAccept, got {other:?}"),
    }
    assert!(objects.is_dir());
    assert_eq!(master.meta(&path).unwrap().unwrap().kind(), EntryKind::Dir);
}

fn ready_with(master: &Master, extra: &[(&str, FileMetadata)]) -> CentralWalk {
    let mut ready = BTreeMap::new();
    ready.insert(p("/"), master.meta(&p("/")).unwrap().unwrap());
    for (path, meta) in extra {
        ready.insert(p(path), meta.clone());
    }
    CentralWalk {
        ready,
        needs: Vec::new(),
    }
}

#[test]
fn adopt_survey_keeps_a_file_the_survey_missed() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    sandbox
        .tree(&sandbox.central_root())
        .file("keep.txt", b"keep");
    sandbox
        .tree(&sandbox.central_root())
        .file("seen.txt", b"seen");
    master.rescan().unwrap();
    let seen = master.meta(&p("/seen.txt")).unwrap().unwrap();
    let walk = ready_with(&master, &[("/seen.txt", seen)]);
    master.adopt_survey(walk).unwrap();
    assert!(master.meta(&p("/keep.txt")).unwrap().is_some());
}

#[test]
fn adopt_survey_does_not_overwrite_a_newer_row() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    sandbox
        .tree(&sandbox.central_root())
        .file("edit.txt", b"old bytes");
    master.rescan().unwrap();
    let old = master.meta(&p("/edit.txt")).unwrap().unwrap();
    sandbox
        .tree(&sandbox.central_root())
        .file("edit.txt", b"newer bytes here");
    master
        .note_local(LocalEvent::Changed(p("/edit.txt")))
        .unwrap();
    let fresh = master.meta(&p("/edit.txt")).unwrap().unwrap();
    let walk = ready_with(&master, &[("/edit.txt", old)]);
    master.adopt_survey(walk).unwrap();
    assert_eq!(
        master.meta(&p("/edit.txt")).unwrap().unwrap().content_hash(),
        fresh.content_hash()
    );
}

#[test]
fn adopt_survey_drops_a_file_that_is_gone() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    sandbox
        .tree(&sandbox.central_root())
        .file("gone.txt", b"gone");
    master.rescan().unwrap();
    std::fs::remove_file(sandbox.central_root().join("gone.txt")).unwrap();
    let walk = ready_with(&master, &[]);
    master.adopt_survey(walk).unwrap();
    assert!(master.meta(&p("/gone.txt")).unwrap().is_none());
}

#[test]
fn directory_delete_reclaims_off_the_index_commit() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let directory = dir();
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/big"),
                new: directory.clone(),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept {
            file_node: node, ..
        }) => {
            assert_eq!(node, Some(file_node(&directory)));
        }
        other => panic!("expected CasAccept, got {other:?}"),
    }
    std::fs::create_dir(sandbox.central_root().join("src/big/leaf")).unwrap();

    let PreparedDelete::Reclaim { reply, trash } = master
        .prepare_delete(ALICE, "src".into(), p("/src/big"), file_node(&directory))
        .unwrap()
    else {
        panic!("expected reclaim");
    };
    assert!(matches!(
        reply,
        ProtocolMessage::CasAccept {
            file_node: None,
            ..
        }
    ));
    assert!(master.meta(&p("/src/big")).unwrap().is_none());
    // Atomic trash-rename moves the live path out BEFORE index commit and CasAccept.
    assert!(!sandbox.central_root().join("src/big").exists());
    assert!(trash.join("leaf").is_dir());

    // Sibling creates AND immediate recreates at the deleted path succeed without blocking.
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/other"),
                new: directory.clone(),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { .. }) => {}
        other => panic!("expected sibling CasAccept, got {other:?}"),
    }
    assert!(sandbox.central_root().join("src/other").is_dir());

    // Rescan before background reclaim cannot resurrect `/src/big`.
    master.rescan().unwrap();
    assert!(master.meta(&p("/src/big")).unwrap().is_none());
    assert!(master.meta(&p("/src/big/leaf")).unwrap().is_none());
    assert!(master.meta(&p("/src/other")).unwrap().is_some());

    // Recreating `/src/big/again` succeeds immediately (no `wiping` error or parked reordering).
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/big/again"),
                new: directory,
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { .. }) => {}
        other => panic!("expected immediate CasAccept after trash-rename, got {other:?}"),
    }
    assert!(sandbox.central_root().join("src/big/again").is_dir());

    reclaim_trash(&trash).unwrap();
    assert!(!trash.exists());
    assert!(sandbox.central_root().join("src/big/again").is_dir());
    assert!(master.meta(&p("/src/other")).unwrap().is_some());
}

#[test]
fn directory_rename_reindexes_only_that_subtree() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    sandbox
        .tree(&sandbox.central_root())
        .file("src/dir/child.txt", b"inside");
    sandbox
        .tree(&sandbox.central_root())
        .file("src/blocked/secret.txt", b"nope");
    master
        .note_local(LocalEvent::Changed(p("/src/dir/child.txt")))
        .unwrap();
    master
        .note_local(LocalEvent::Changed(p("/src/blocked/secret.txt")))
        .unwrap();
    let dir_meta = master.meta(&p("/src/dir")).unwrap().unwrap();

    std::fs::set_permissions(
        sandbox.central_root().join("src/blocked"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();

    match master
        .handle(
            ALICE,
            ProtocolMessage::Rename {
                checkout_id: "src".into(),
                from: p("/src/dir"),
                to: p("/src/moved"),
                from_basis: file_node(&dir_meta),
                to_new: dir_meta.clone(),
            },
        )
        .unwrap()
    {
        Reply::SendMany(msgs) => match &msgs[..] {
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
                assert_eq!(from_path, &p("/src/dir"));
                assert_eq!(to_path, &p("/src/moved"));
                assert_eq!(*to_node, Some(file_node(&dir_meta)));
            }
            other => panic!("expected [CasAccept(from), CasAccept(to)], got {other:?}"),
        },
        other => panic!("expected SendMany CasAccept, got {other:?}"),
    }

    assert!(master.meta(&p("/src/moved/child.txt")).unwrap().is_some());
    let _ = std::fs::set_permissions(
        sandbox.central_root().join("src/blocked"),
        std::fs::Permissions::from_mode(0o755),
    );
}

#[test]
fn inbound_error_is_recorded_and_quiet() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    match master
        .handle(
            ALICE,
            ProtocolMessage::Error {
                code: "keep_live".into(),
                message: "/src/hello.txt".into(),
            },
        )
        .unwrap()
    {
        Reply::Quiet => {}
        other => panic!("expected Quiet, got {other:?}"),
    }
}

#[test]
fn failed_publish_disarms_inflight() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let blocker = sandbox.central_root().join("src/hello.txt");
    std::fs::create_dir_all(&blocker).unwrap();

    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    let err = master.handle(
        ALICE,
        ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new,
            basis: None,
        },
    );
    assert!(err.is_err(), "publish over an untracked directory must fail");

    std::fs::remove_dir(&blocker).unwrap();
    sandbox
        .tree(&sandbox.central_root())
        .file("src/hello.txt", hello);
    let out = master
        .plan_local(LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    assert!(
        !out.send.is_empty() || !out.hash.is_empty(),
        "failed publish must disarm inflight so a real write is planned; got {out:?}"
    );
}

#[test]
fn dir_create_indexes_a_file_already_under_it() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    sandbox
        .tree(&sandbox.central_root())
        .file("src/dir/x", b"abcd");
    master
        .note_local(LocalEvent::Changed(p("/src/dir")))
        .unwrap();
    assert_eq!(
        master.meta(&p("/src/dir")).unwrap().map(|meta| meta.kind()),
        Some(EntryKind::Dir)
    );
    let child = master
        .meta(&p("/src/dir/x"))
        .unwrap()
        .expect("directory create must index the file already under it");
    assert_eq!(child.kind(), EntryKind::File);
    assert_eq!(child.size(), 4);
    assert_eq!(child.content_hash(), hash_bytes(b"abcd"));
}

#[test]
fn directory_delete_rejects_when_children_exist() {
    let sandbox = SyncSandbox::new();
    let v1 = b"v1";
    let v2 = b"v2-from-backup";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(v1), v1.to_vec());
    bodies.offer(hash_bytes(v2), v2.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    let project = dir();
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/project"),
                new: project.clone(),
                basis: None,
            },
        )
        .unwrap();
    let doc_v1 = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1));
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/project/doc.txt"),
                new: doc_v1.clone(),
                basis: None,
            },
        )
        .unwrap();
    // Backup edits doc.txt; /src/project's directory metadata is unchanged.
    let doc_v2 = FileMetadata::file(v2.len() as u64, MTIME + 1, 0o100644, hash_bytes(v2));
    master
        .handle(
            BACKUP,
            ProtocolMessage::FileAnnounce {
                checkout_id: "bak".into(),
                path: p("/src/project/doc.txt"),
                new: doc_v2.clone(),
                basis: Some(file_node(&doc_v1)),
            },
        )
        .unwrap();

    match master
        .handle(
            ALICE,
            ProtocolMessage::Delete {
                checkout_id: "src".into(),
                path: p("/src/project"),
                basis: file_node(&project),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasReject { path, current, .. }) => {
            assert_eq!(path, p("/src/project"));
            assert_eq!(current, Some(project));
        }
        other => panic!("non-empty directory delete must CasReject, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/project/doc.txt")).unwrap(),
        v2
    );
    assert_eq!(
        master.meta(&p("/src/project/doc.txt")).unwrap(),
        Some(doc_v2)
    );
}

#[test]
fn directory_type_change_to_file_rejects_when_children_exist() {
    let sandbox = SyncSandbox::new();
    let kid_bytes = b"important-child";
    let file_bytes = b"now-a-file";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(kid_bytes), kid_bytes.to_vec());
    bodies.offer(hash_bytes(file_bytes), file_bytes.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let nested = dir();
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/nested"),
                new: nested.clone(),
                basis: None,
            },
        )
        .unwrap();
    let kid = FileMetadata::file(
        kid_bytes.len() as u64,
        MTIME,
        0o100644,
        hash_bytes(kid_bytes),
    );
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/nested/kid.txt"),
                new: kid.clone(),
                basis: None,
            },
        )
        .unwrap();

    let replacement = FileMetadata::file(
        file_bytes.len() as u64,
        MTIME,
        0o100644,
        hash_bytes(file_bytes),
    );
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/nested"),
                new: replacement,
                basis: Some(file_node(&nested)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasReject { path, current, .. }) => {
            assert_eq!(path, p("/src/nested"));
            assert_eq!(current, Some(nested));
        }
        other => panic!("non-empty dir->file must CasReject, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/nested/kid.txt")).unwrap(),
        kid_bytes
    );
    assert_eq!(master.meta(&p("/src/nested/kid.txt")).unwrap(), Some(kid));
}

#[test]
fn handle_rename_rejects_content_mismatch_instead_of_indexing_stale_bytes() {
    let sandbox = SyncSandbox::new();
    let v1 = b"v1-bytes";
    let v2 = b"v2-edited-bytes";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(v1), v1.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();

    let from_meta = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1));
    master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/a.txt"),
                new: from_meta.clone(),
                basis: None,
            },
        )
        .unwrap();

    let edited_to = FileMetadata::file(v2.len() as u64, MTIME + 1, 0o100644, hash_bytes(v2));
    match master
        .handle(
            ALICE,
            ProtocolMessage::Rename {
                checkout_id: "src".into(),
                from: p("/src/a.txt"),
                to: p("/src/b.txt"),
                from_basis: file_node(&from_meta),
                to_new: edited_to,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasReject { path, current, .. }) => {
            assert_eq!(path, p("/src/a.txt"));
            assert_eq!(current, Some(from_meta.clone()));
        }
        other => panic!("rename with mismatched content_hash must CasReject, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/a.txt")).unwrap(),
        v1
    );
    assert!(!sandbox.central_root().join("src/b.txt").exists());
    assert_eq!(master.meta(&p("/src/b.txt")).unwrap(), None);
}

#[test]
fn unreadable_central_file_on_watch_event_does_not_delete_or_fanout() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    sandbox
        .tree(&sandbox.central_root())
        .file("src/secret.txt", b"central-secret");
    sandbox
        .tree(&sandbox.central_root())
        .file("src/gated/inner.txt", b"inner-secret");
    master.rescan().unwrap();
    let _ = master.poll(BACKUP);

    // Case A: file modified then chmod 000 (hits PermissionDenied in hash_file).
    let secret_host = sandbox.central_root().join("src/secret.txt");
    std::fs::write(&secret_host, b"central-secret-updated").unwrap();
    std::fs::set_permissions(&secret_host, std::fs::Permissions::from_mode(0o000)).unwrap();
    let res = master.note_local(LocalEvent::Changed(p("/src/secret.txt")));
    std::fs::set_permissions(&secret_host, std::fs::Permissions::from_mode(0o644)).unwrap();
    res.unwrap();
    assert!(master.meta(&p("/src/secret.txt")).unwrap().is_some());
    assert!(
        !master
            .poll(BACKUP)
            .iter()
            .any(|msg| matches!(msg, ProtocolMessage::Delete { .. })),
        "PermissionDenied during master hash must not fan out Delete"
    );

    // Case B: parent dir chmod 000 (hits PermissionDenied in symlink_metadata).
    let gated_dir = sandbox.central_root().join("src/gated");
    std::fs::set_permissions(&gated_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let res = master.note_local(LocalEvent::Changed(p("/src/gated/inner.txt")));
    std::fs::set_permissions(&gated_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    res.unwrap();
    assert!(master.meta(&p("/src/gated/inner.txt")).unwrap().is_some());
    assert!(
        !master
            .poll(BACKUP)
            .iter()
            .any(|msg| matches!(msg, ProtocolMessage::Delete { .. })),
        "PermissionDenied on master watch must not fan out Delete"
    );
}

#[test]
fn master_refuses_delete_and_type_change_of_root() {
    let sandbox = SyncSandbox::new();
    let replacement_bytes = b"not-a-dir";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(replacement_bytes), replacement_bytes.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    let saved = sandbox
        .central_root()
        .join(RESERVED_CONFLICTS)
        .join("kept--0123456789abcdef");
    std::fs::create_dir_all(saved.parent().unwrap()).unwrap();
    std::fs::write(&saved, b"precious-conflict").unwrap();

    let root_meta = master.meta(&p("/")).unwrap().expect("root indexed");
    match master
        .handle(
            BACKUP,
            ProtocolMessage::Delete {
                checkout_id: "bak".into(),
                path: p("/"),
                basis: file_node(&root_meta),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::Error { .. }) => {}
        other => panic!("Delete of / must be rejected with Error, got {other:?}"),
    }
    assert!(sandbox.central_root().is_dir());
    assert_eq!(std::fs::read(&saved).unwrap(), b"precious-conflict");

    let as_file = FileMetadata::file(
        replacement_bytes.len() as u64,
        MTIME,
        0o100644,
        hash_bytes(replacement_bytes),
    );
    match master
        .handle(
            BACKUP,
            ProtocolMessage::FileAnnounce {
                checkout_id: "bak".into(),
                path: p("/"),
                new: as_file,
                basis: Some(file_node(&root_meta)),
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::Error { .. }) => {}
        other => panic!("FileAnnounce replacing / with a file must be rejected, got {other:?}"),
    }
    assert!(sandbox.central_root().is_dir());
    assert_eq!(std::fs::read(&saved).unwrap(), b"precious-conflict");
}

#[test]
fn finish_apply_bulk_rejects_when_path_overlaps_active_wipe() {
    use arborsync_core::master::ApplyBulkPlan;
    use std::io::Write;

    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();

    let dir_meta = dir();
    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/dir"),
                new: dir_meta.clone(),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { .. }) => {}
        other => panic!("expected CasAccept for /src/dir, got {other:?}"),
    }

    // Backup announces a create under /src/dir; master asks for bytes and parks PendingApply.
    let body = b"brand-new-file";
    let new_meta = FileMetadata::file(body.len() as u64, MTIME, 0o100644, hash_bytes(body));
    match master
        .handle(
            BACKUP,
            ProtocolMessage::FileAnnounce {
                checkout_id: "bak".into(),
                path: p("/src/dir/new.txt"),
                new: new_meta,
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest { .. }) => {}
        other => panic!("expected SignatureRequest, got {other:?}"),
    }

    // Backup starts bulk transfer BEFORE the wipe begins.
    let ApplyBulkPlan::Reconstruct(job) = master
        .prepare_apply_bulk(
            BACKUP,
            BulkHeader {
                path: p("/src/dir/new.txt"),
                checkout_id: "bak".into(),
                want_hash: hash_bytes(body),
                encoding: BulkEncoding::Whole,
                size: body.len() as u64,
            },
        )
        .unwrap()
    else {
        panic!("expected Reconstruct plan");
    };
    let mut stage = job.open_stage().unwrap();
    stage.write_all(body).unwrap();
    let outcome = job.complete_whole(stage);

    // While the bulk stream was finishing, Alice deletes /src/dir (atomically trashed + pending dropped).
    let PreparedDelete::Reclaim { trash, .. } = master
        .prepare_delete(ALICE, "src".into(), p("/src/dir"), file_node(&dir_meta))
        .unwrap()
    else {
        panic!("expected Reclaim");
    };

    // Bulk finishes after /src/dir was deleted; pending row was dropped so the write is rejected cleanly.
    match master.finish_apply_bulk(BACKUP, outcome).unwrap() {
        Reply::Send(ProtocolMessage::Error { code, .. }) => assert_eq!(code, "unknown_transfer"),
        other => panic!("finish_apply_bulk after parent delete must reject, got {other:?}"),
    }
    assert!(!sandbox.central_root().join("src/dir/new.txt").exists());
    assert_eq!(master.meta(&p("/src/dir/new.txt")).unwrap(), None);

    reclaim_trash(&trash).unwrap();
}

#[test]
fn two_slaves_sharing_checkout_id_do_not_collide_in_pending_apply() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("src", "/src")]))
        .unwrap();

    let body_a = b"from-alice";
    let body_b = b"from-backup";
    let meta_a = FileMetadata::file(body_a.len() as u64, MTIME, 0o100644, hash_bytes(body_a));
    let meta_b = FileMetadata::file(body_b.len() as u64, MTIME + 1, 0o100644, hash_bytes(body_b));

    match master
        .handle(
            ALICE,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/shared.txt"),
                new: meta_a.clone(),
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest { .. }) => {}
        other => panic!("expected SignatureRequest for Alice, got {other:?}"),
    }

    match master
        .handle(
            BACKUP,
            ProtocolMessage::FileAnnounce {
                checkout_id: "src".into(),
                path: p("/src/shared.txt"),
                new: meta_b,
                basis: None,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::SignatureRequest { .. }) => {}
        other => panic!("expected SignatureRequest for Backup, got {other:?}"),
    }

    // Alice's bulk arrives first; Backup's concurrent announce with the same
    // checkout_id must not have overwritten Alice's PendingApply.
    match master
        .apply_bulk(
            ALICE,
            BulkHeader {
                path: p("/src/shared.txt"),
                checkout_id: "src".into(),
                want_hash: hash_bytes(body_a),
                encoding: BulkEncoding::Whole,
                size: body_a.len() as u64,
            },
            body_a,
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasAccept { path, .. }) => {
            assert_eq!(path, p("/src/shared.txt"));
        }
        other => panic!("expected CasAccept for Alice, got {other:?}"),
    }
    assert_eq!(
        std::fs::read(sandbox.central_root().join("src/shared.txt")).unwrap(),
        body_a
    );

    // Backup's bulk arrives second and must see a proper CasReject against Alice's committed row.
    match master
        .apply_bulk(
            BACKUP,
            BulkHeader {
                path: p("/src/shared.txt"),
                checkout_id: "src".into(),
                want_hash: hash_bytes(body_b),
                encoding: BulkEncoding::Whole,
                size: body_b.len() as u64,
            },
            body_b,
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::CasReject { current, .. }) => {
            assert_eq!(current, Some(meta_a));
        }
        other => panic!("expected CasReject for Backup, got {other:?}"),
    }
}

#[test]
fn commit_hashed_batch_commits_multiple_files_and_fans_out_all() {
    use arborsync_core::hashing::{HashDone, HashKey, HashOutcome};
    use arborsync_core::master::survey_central;

    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    let _ = master.poll(ALICE);

    let root = sandbox.central_root().to_path_buf();
    for i in 0..5 {
        sandbox
            .tree(&root)
            .file(&format!("src/f{i}.txt"), format!("body-{i}").as_bytes());
    }

    let walk = survey_central(&root, &master.storage_handle()).unwrap();
    let plan = master.adopt_survey(walk).unwrap();
    let _ = master.poll(ALICE);
    assert_eq!(plan.hash.len(), 5);
    let dones: Vec<_> = plan
        .hash
        .into_iter()
        .map(|need| {
            master.start_hashed(&need.key);
            need.run()
        })
        .collect();
    let follow = master.commit_hashed_batch(dones).unwrap();
    assert!(follow.hash.is_empty());

    let outbox = master.poll(ALICE);
    let mut announced: Vec<String> = outbox
        .into_iter()
        .filter_map(|msg| match msg {
            ProtocolMessage::FileAnnounce { path, .. } => Some(path.as_str().to_string()),
            _ => None,
        })
        .collect();
    announced.sort();
    assert_eq!(
        announced,
        vec![
            "/src/f0.txt",
            "/src/f1.txt",
            "/src/f2.txt",
            "/src/f3.txt",
            "/src/f4.txt",
        ]
    );
    for i in 0..5 {
        let path = p(&format!("/src/f{i}.txt"));
        assert_eq!(
            master.meta(&path).unwrap().unwrap().content_hash(),
            hash_bytes(format!("body-{i}").as_bytes())
        );
    }

    // Mixed batch: remove f0.txt and add f5.txt in one commit_hashed_batch call.
    std::fs::remove_file(root.join("src/f0.txt")).unwrap();
    sandbox.tree(&root).file("src/f5.txt", b"body-5");
    let f5_plan = master
        .plan_local(LocalEvent::Changed(p("/src/f5.txt")))
        .unwrap();
    assert_eq!(f5_plan.hash.len(), 1);
    let mut mixed = vec![HashDone {
        key: HashKey::Central(p("/src/f0.txt")),
        previous: master.meta(&p("/src/f0.txt")).unwrap(),
        outcome: HashOutcome::Absent,
    }];
    mixed.extend(f5_plan.hash.into_iter().map(|need| need.run()));
    let follow = master.commit_hashed_batch(mixed).unwrap();
    assert!(follow.hash.is_empty());

    assert!(master.meta(&p("/src/f0.txt")).unwrap().is_none());
    assert_eq!(
        master.meta(&p("/src/f5.txt")).unwrap().unwrap().content_hash(),
        hash_bytes(b"body-5")
    );
    let outbox = master.poll(ALICE);
    assert!(
        outbox
            .iter()
            .any(|msg| matches!(msg, ProtocolMessage::Delete { path, .. } if path == &p("/src/f0.txt")))
    );
    assert!(
        outbox
            .iter()
            .any(|msg| matches!(msg, ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/f5.txt")))
    );
}

#[test]
fn commit_hashed_batch_returns_all_followup_hashes_when_file_becomes_dir() {
    use arborsync_core::hashing::{HashDone, HashKey, HashOutcome};

    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    let _ = master.poll(ALICE);

    let root = sandbox.central_root().to_path_buf();
    sandbox.tree(&root).file("src/swap", b"old-file");
    master
        .note_local(LocalEvent::Changed(p("/src/swap")))
        .unwrap();
    let _ = master.poll(ALICE);

    // Replace the file on disk with a directory containing 3 files while a stale
    // hash completion (previous = None) arrives for `/src/swap`.
    std::fs::remove_file(root.join("src/swap")).unwrap();
    sandbox.tree(&root).file("src/swap/a.txt", b"aaa");
    sandbox.tree(&root).file("src/swap/b.txt", b"bbb");
    sandbox.tree(&root).file("src/swap/c.txt", b"ccc");

    let stale_done = HashDone {
        key: HashKey::Central(p("/src/swap")),
        previous: None,
        outcome: HashOutcome::File(file(9)),
    };
    let follow = master.commit_hashed_batch([stale_done]).unwrap();
    assert_eq!(
        follow.hash.len(),
        3,
        "all children needing hashes must be returned without dropping plan.hash[1..]"
    );

    let dones: Vec<_> = follow
        .hash
        .into_iter()
        .map(|need| {
            master.start_hashed(&need.key);
            need.run()
        })
        .collect();
    let next = master.commit_hashed_batch(dones).unwrap();
    assert!(next.hash.is_empty());

    for (name, body) in [
        ("/src/swap/a.txt", b"aaa".as_slice()),
        ("/src/swap/b.txt", b"bbb".as_slice()),
        ("/src/swap/c.txt", b"ccc".as_slice()),
    ] {
        assert_eq!(
            master.meta(&p(name)).unwrap().unwrap().content_hash(),
            hash_bytes(body)
        );
    }
}

#[test]
fn apply_survey_batches_unchanged_modified_added_and_deleted_entries() {
    use arborsync_core::master::{recompute_index, survey_central};

    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let root = sandbox.central_root().to_path_buf();

    sandbox.tree(&root).file("src/unchanged.txt", b"same");
    sandbox.tree(&root).file("src/modified.txt", b"mod");
    sandbox.tree(&root).file("src/deleted.txt", b"gone");
    sandbox.tree(&root).file("src/gone_dir/nested.txt", b"bye");
    master.rescan().unwrap();

    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    let _ = master.poll(ALICE);

    let unchanged_before = master.meta(&p("/src/unchanged.txt")).unwrap().unwrap();
    let modified_before = master.meta(&p("/src/modified.txt")).unwrap().unwrap();
    let deleted_before = master.meta(&p("/src/deleted.txt")).unwrap().unwrap();

    // Mode change keeps modified.txt in walk.ready (stat hit with new mode).
    std::fs::set_permissions(
        root.join("src/modified.txt"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    // Delete a file and a nested directory.
    std::fs::remove_file(root.join("src/deleted.txt")).unwrap();
    std::fs::remove_dir_all(root.join("src/gone_dir")).unwrap();
    // Add an empty directory (Ready in survey_central) and a new file (HashNeed).
    std::fs::create_dir(root.join("src/added_dir")).unwrap();
    sandbox.tree(&root).file("src/added.txt", b"brand-new");

    let walk = survey_central(&root, &master.storage_handle()).unwrap();
    let plan = master.adopt_survey(walk).unwrap();
    let dones: Vec<_> = plan
        .hash
        .into_iter()
        .map(|need| {
            master.start_hashed(&need.key);
            need.run()
        })
        .collect();
    let next = master.commit_hashed_batch(dones).unwrap();
    assert!(next.hash.is_empty());

    assert_eq!(
        master.meta(&p("/src/unchanged.txt")).unwrap(),
        Some(unchanged_before)
    );
    assert_eq!(
        master.meta(&p("/src/modified.txt")).unwrap().unwrap().mode() & 0o7777,
        0o755
    );
    assert_eq!(master.meta(&p("/src/deleted.txt")).unwrap(), None);
    assert_eq!(master.meta(&p("/src/gone_dir")).unwrap(), None);
    assert_eq!(master.meta(&p("/src/gone_dir/nested.txt")).unwrap(), None);
    assert!(master.meta(&p("/src/added_dir")).unwrap().is_some());
    assert_eq!(
        master.meta(&p("/src/added.txt")).unwrap().unwrap().content_hash(),
        hash_bytes(b"brand-new")
    );
    assert!(
        !recompute_index(&master.storage_handle()).unwrap(),
        "root DirNode must match children after batched apply_survey"
    );

    let outbox = master.poll(ALICE);
    assert!(
        !outbox.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, .. } | ProtocolMessage::Delete { path, .. }
            if path == &p("/src/unchanged.txt")
        )),
        "unchanged file must not be fanned out: {outbox:?}"
    );
    assert!(outbox.iter().any(|m| matches!(
        m,
        ProtocolMessage::FileAnnounce { path, basis, .. }
        if path == &p("/src/modified.txt") && *basis == Some(file_node(&modified_before))
    )));
    assert!(outbox.iter().any(|m| matches!(
        m,
        ProtocolMessage::Delete { path, basis, .. }
        if path == &p("/src/deleted.txt") && *basis == file_node(&deleted_before)
    )));
    assert!(outbox.iter().any(|m| matches!(
        m,
        ProtocolMessage::Delete { path, .. } if path == &p("/src/gone_dir")
    )));
    assert!(
        !outbox.iter().any(|m| matches!(
            m,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/gone_dir/nested.txt")
        )),
        "child under a deleted directory must not emit a duplicate Delete: {outbox:?}"
    );
    assert!(outbox.iter().any(|m| matches!(
        m,
        ProtocolMessage::FileAnnounce { path, basis: None, .. } if path == &p("/src/added_dir")
    )));
    assert!(outbox.iter().any(|m| matches!(
        m,
        ProtocolMessage::FileAnnounce { path, basis: None, .. } if path == &p("/src/added.txt")
    )));
}

#[test]
fn directory_rename_remaps_descendants_without_rehashing_disk() {
    use arborsync_core::master::recompute_index;

    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("src", "/src")]))
        .unwrap();
    let _ = master.poll(ALICE);
    let _ = master.poll(BACKUP);

    let root = sandbox.central_root().to_path_buf();
    sandbox.tree(&root).file("src/dir/nested/child.txt", b"secret-bytes");
    master
        .note_local(LocalEvent::Changed(p("/src/dir/nested/child.txt")))
        .unwrap();
    let _ = master.poll(ALICE);
    let _ = master.poll(BACKUP);

    let dir_meta = master.meta(&p("/src/dir")).unwrap().unwrap();
    let nested_meta = master.meta(&p("/src/dir/nested")).unwrap().unwrap();
    let child_meta = master.meta(&p("/src/dir/nested/child.txt")).unwrap().unwrap();

    // Make child unreadable so any synchronous disk re-hash would skip/lose it.
    let child_host = root.join("src/dir/nested/child.txt");
    std::fs::set_permissions(&child_host, std::fs::Permissions::from_mode(0o000)).unwrap();

    // 1. Remote rename from Alice: /src/dir -> /src/moved
    match master
        .handle(
            ALICE,
            ProtocolMessage::Rename {
                checkout_id: "src".into(),
                from: p("/src/dir"),
                to: p("/src/moved"),
                from_basis: file_node(&dir_meta),
                to_new: dir_meta.clone(),
            },
        )
        .unwrap()
    {
        Reply::SendMany(msgs) => match &msgs[..] {
            [
                ProtocolMessage::CasAccept {
                    path: from_path,
                    file_node: None,
                    ..
                },
                ProtocolMessage::CasAccept {
                    path: to_path,
                    file_node: Some(_),
                    ..
                },
            ] => {
                assert_eq!(from_path, &p("/src/dir"));
                assert_eq!(to_path, &p("/src/moved"));
            }
            other => panic!("expected [CasAccept(from), CasAccept(to)], got {other:?}"),
        },
        other => panic!("expected SendMany CasAccept, got {other:?}"),
    }

    assert_eq!(master.meta(&p("/src/dir")).unwrap(), None);
    assert_eq!(master.meta(&p("/src/dir/nested")).unwrap(), None);
    assert_eq!(master.meta(&p("/src/dir/nested/child.txt")).unwrap(), None);
    assert_eq!(master.meta(&p("/src/moved")).unwrap(), Some(dir_meta));
    assert_eq!(master.meta(&p("/src/moved/nested")).unwrap(), Some(nested_meta.clone()));
    assert_eq!(
        master.meta(&p("/src/moved/nested/child.txt")).unwrap(),
        Some(child_meta.clone())
    );
    assert!(
        !recompute_index(&master.storage_handle()).unwrap(),
        "master DIR_NODES must be consistent after remote dir rename"
    );
    assert!(matches!(
        &master.poll(BACKUP)[..],
        [ProtocolMessage::Rename { from, to, .. }] if from == &p("/src/dir") && to == &p("/src/moved")
    ));

    // 2. Local rename on Master: /src/moved -> /src/local_moved
    std::fs::rename(root.join("src/moved"), root.join("src/local_moved")).unwrap();
    master
        .note_local(LocalEvent::Renamed {
            from: p("/src/moved"),
            to: p("/src/local_moved"),
        })
        .unwrap();
    assert_eq!(master.meta(&p("/src/moved/nested/child.txt")).unwrap(), None);
    assert_eq!(
        master.meta(&p("/src/local_moved/nested")).unwrap(),
        Some(nested_meta)
    );
    assert_eq!(
        master.meta(&p("/src/local_moved/nested/child.txt")).unwrap(),
        Some(child_meta)
    );
    assert!(
        !recompute_index(&master.storage_handle()).unwrap(),
        "master DIR_NODES must be consistent after local dir rename"
    );
    assert!(matches!(
        &master.poll(BACKUP)[..],
        [ProtocolMessage::Rename { from, to, .. }] if from == &p("/src/moved") && to == &p("/src/local_moved")
    ));

    let _ = std::fs::set_permissions(
        root.join("src/local_moved/nested/child.txt"),
        std::fs::Permissions::from_mode(0o644),
    );
}

#[test]
fn handle_rename_rejects_self_descendant_and_returns_send_many_even_when_unwritable() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    sandbox
        .tree(&sandbox.central_root())
        .file("src/dir/a.txt", b"hello");
    master.rescan().unwrap();
    let _ = master.poll(ALICE);
    let dir_meta = master.meta(&p("/src/dir")).unwrap().unwrap();
    let file_meta = master.meta(&p("/src/dir/a.txt")).unwrap().unwrap();

    // Self-descendant (/src/dir -> /src/dir/sub) and self-same (/src/dir -> /src/dir) must error.
    for (from, to) in [
        (p("/src/dir"), p("/src/dir/sub")),
        (p("/src/dir"), p("/src/dir")),
        (p("/src/dir/a.txt"), p("/src/dir")),
    ] {
        match master
            .handle(
                ALICE,
                ProtocolMessage::Rename {
                    checkout_id: "src".into(),
                    from,
                    to,
                    from_basis: file_node(&dir_meta),
                    to_new: dir_meta.clone(),
                },
            )
            .unwrap()
        {
            Reply::Send(ProtocolMessage::Error { code, .. }) => {
                assert_eq!(code, "invalid_rename");
            }
            other => panic!("expected invalid_rename error, got {other:?}"),
        }
    }

    // Even when ALICE's outbox is unwritable, both CasAccept(from) and CasAccept(to)
    // must be returned directly on the reply path via Reply::SendMany.
    master.set_writable(ALICE, false);
    match master
        .handle(
            ALICE,
            ProtocolMessage::Rename {
                checkout_id: "src".into(),
                from: p("/src/dir/a.txt"),
                to: p("/src/dir/b.txt"),
                from_basis: file_node(&file_meta),
                to_new: file_meta.clone(),
            },
        )
        .unwrap()
    {
        Reply::SendMany(msgs) => match &msgs[..] {
            [
                ProtocolMessage::CasAccept {
                    path: from_path,
                    file_node: None,
                    ..
                },
                ProtocolMessage::CasAccept {
                    path: to_path,
                    file_node: Some(node),
                    ..
                },
            ] => {
                assert_eq!(from_path, &p("/src/dir/a.txt"));
                assert_eq!(to_path, &p("/src/dir/b.txt"));
                assert_eq!(*node, file_node(&file_meta));
            }
            other => panic!("expected [CasAccept(from), CasAccept(to)], got {other:?}"),
        },
        other => panic!("expected Reply::SendMany, got {other:?}"),
    }
    assert!(master.poll(ALICE).is_empty());
}

#[test]
fn master_note_renamed_verifies_content_handles_reserved_and_unindexed_dirs() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();
    let root = sandbox.central_root();

    // 1. Rename with content mismatch falls back to Delete + FileAnnounce (no Rename).
    sandbox.tree(&root).file("src/a.txt", b"v1");
    master
        .note_local(LocalEvent::Changed(p("/src/a.txt")))
        .unwrap();
    let _ = master.poll(BACKUP);

    std::fs::rename(root.join("src/a.txt"), root.join("src/b.txt")).unwrap();
    std::fs::write(root.join("src/b.txt"), b"v2-modified").unwrap();
    master
        .note_local(LocalEvent::Renamed {
            from: p("/src/a.txt"),
            to: p("/src/b.txt"),
        })
        .unwrap();
    let out = master.poll(BACKUP);
    assert!(
        !out.iter()
            .any(|msg| matches!(msg, ProtocolMessage::Rename { .. })),
        "content-mismatched rename must not emit Rename: {out:?}"
    );
    assert!(
        out.iter()
            .any(|msg| matches!(msg, ProtocolMessage::Delete { path, .. } if path == &p("/src/a.txt")))
    );
    assert!(out.iter().any(|msg| matches!(
        msg,
        ProtocolMessage::FileAnnounce { path, new, .. }
            if path == &p("/src/b.txt") && new.content_hash() == hash_bytes(b"v2-modified")
    )));

    // 2. Moves crossing reserved root paths: from reserved -> announce; to reserved -> delete.
    sandbox.tree(&root).file(".arborsync-tmp/staged.txt", b"staged");
    std::fs::rename(
        root.join(".arborsync-tmp/staged.txt"),
        root.join("src/live.txt"),
    )
    .unwrap();
    master
        .note_local(LocalEvent::Renamed {
            from: p("/.arborsync-tmp/staged.txt"),
            to: p("/src/live.txt"),
        })
        .unwrap();
    let out = master.poll(BACKUP);
    assert!(out.iter().any(|msg| matches!(
        msg,
        ProtocolMessage::FileAnnounce { path, new, .. }
            if path == &p("/src/live.txt") && new.content_hash() == hash_bytes(b"staged")
    )));

    std::fs::create_dir_all(root.join(".arborsync-conflicts")).unwrap();
    std::fs::rename(
        root.join("src/live.txt"),
        root.join(".arborsync-conflicts/live.txt"),
    )
    .unwrap();
    master
        .note_local(LocalEvent::Renamed {
            from: p("/src/live.txt"),
            to: p("/.arborsync-conflicts/live.txt"),
        })
        .unwrap();
    let out = master.poll(BACKUP);
    assert!(
        out.iter()
            .any(|msg| matches!(msg, ProtocolMessage::Delete { path, .. } if path == &p("/src/live.txt")))
    );
    assert_eq!(master.meta(&p("/src/live.txt")).unwrap(), None);

    // 3. Unindexed directory rename (`from_previous == None`) walks and indexes descendants.
    sandbox
        .tree(&root)
        .file("src/imported/sub/leaf.txt", b"leaf-data");
    master
        .note_local(LocalEvent::Renamed {
            from: p("/src/never_indexed"),
            to: p("/src/imported"),
        })
        .unwrap();
    assert!(master.meta(&p("/src/imported")).unwrap().is_some());
    assert!(master.meta(&p("/src/imported/sub")).unwrap().is_some());
    assert_eq!(
        master
            .meta(&p("/src/imported/sub/leaf.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"leaf-data")
    );
    let out = master.poll(BACKUP);
    assert!(out.iter().any(|msg| matches!(
        msg,
        ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/imported/sub/leaf.txt")
    )));
}

#[test]
fn cross_checkout_dir_rename_fans_out_descendants_on_enter_and_deletes_on_leave() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();
    let root = sandbox.central_root();

    // Seed /outside/tree/sub/a.txt on central and index it.
    sandbox.tree(&root).file("outside/tree/sub/a.txt", b"alpha");
    master.rescan().unwrap();
    let _ = master.poll(ALICE);
    let _ = master.poll(BACKUP);

    // Move /outside/tree -> /src/tree (enters ALICE's /src checkout).
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::rename(root.join("outside/tree"), root.join("src/tree")).unwrap();
    master
        .note_local(LocalEvent::Renamed {
            from: p("/outside/tree"),
            to: p("/src/tree"),
        })
        .unwrap();

    let alice_in = master.poll(ALICE);
    let announced_paths: Vec<_> = alice_in
        .iter()
        .filter_map(|msg| match msg {
            ProtocolMessage::FileAnnounce { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        announced_paths,
        vec![p("/src/tree"), p("/src/tree/sub"), p("/src/tree/sub/a.txt")],
        "entering a sub-prefix checkout must announce dir and all descendants top-down: {alice_in:?}"
    );
    assert!(matches!(
        &master.poll(BACKUP)[..],
        [ProtocolMessage::Rename { from, to, .. }]
            if from == &p("/outside/tree") && to == &p("/src/tree")
    ));

    // Move /src/tree -> /archive/tree (leaves ALICE's /src checkout).
    std::fs::create_dir_all(root.join("archive")).unwrap();
    std::fs::rename(root.join("src/tree"), root.join("archive/tree")).unwrap();
    master
        .note_local(LocalEvent::Renamed {
            from: p("/src/tree"),
            to: p("/archive/tree"),
        })
        .unwrap();

    let alice_out = master.poll(ALICE);
    let deleted_paths: Vec<_> = alice_out
        .iter()
        .filter_map(|msg| match msg {
            ProtocolMessage::Delete { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        deleted_paths,
        vec![p("/src/tree/sub/a.txt"), p("/src/tree/sub"), p("/src/tree")],
        "leaving a sub-prefix checkout must emit bottom-up deletes: {alice_out:?}"
    );
    assert!(matches!(
        &master.poll(BACKUP)[..],
        [ProtocolMessage::Rename { from, to, .. }]
            if from == &p("/src/tree") && to == &p("/archive/tree")
    ));
}

#[test]
fn master_hash_outcome_absent_verifies_disk_presence_and_previous_match() {
    use arborsync_core::hashing::{HashDone, HashKey, HashOutcome};

    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();
    let root = sandbox.central_root();

    sandbox.tree(&root).file("src/f.txt", b"v1");
    master
        .note_local(LocalEvent::Changed(p("/src/f.txt")))
        .unwrap();
    let _ = master.poll(BACKUP);
    let v1_meta = master.meta(&p("/src/f.txt")).unwrap().unwrap();

    // 1. Concurrent recreate on disk: file exists with new bytes, stale HashOutcome::Absent arrives.
    std::fs::write(root.join("src/f.txt"), b"recreated").unwrap();
    let plan = master
        .commit_hashed(HashDone {
            key: HashKey::Central(p("/src/f.txt")),
            previous: Some(v1_meta.clone()),
            outcome: HashOutcome::Absent,
        })
        .unwrap();
    assert!(
        master.meta(&p("/src/f.txt")).unwrap().is_some(),
        "must not delete row when file is still present on disk"
    );
    assert!(
        master.poll(BACKUP).is_empty(),
        "must not fan out Delete when file is still present"
    );
    assert_eq!(
        plan.hash.len(),
        1,
        "recheck should schedule hashing the recreated file"
    );
    let dones: Vec<_> = plan.hash.into_iter().map(|n| n.run()).collect();
    master.commit_hashed_batch(dones).unwrap();
    assert_eq!(
        master.meta(&p("/src/f.txt")).unwrap().unwrap().content_hash(),
        hash_bytes(b"recreated")
    );
    let _ = master.poll(BACKUP);

    // 2. Concurrent newer index update: stale HashOutcome::Absent with old `previous = v1_meta`
    //    must not delete the newer v2 row even if disk is momentarily absent.
    let v2_meta = master.meta(&p("/src/f.txt")).unwrap().unwrap();
    assert_ne!(v1_meta, v2_meta);
    let _plan = master
        .commit_hashed(HashDone {
            key: HashKey::Central(p("/src/f.txt")),
            previous: Some(v1_meta),
            outcome: HashOutcome::Absent,
        })
        .unwrap();
    assert_eq!(
        master.meta(&p("/src/f.txt")).unwrap(),
        Some(v2_meta),
        "stale HashOutcome::Absent must not delete a newer index row"
    );
    assert!(master.poll(BACKUP).is_empty());
}

#[test]
fn master_note_renamed_with_recreated_from_indexes_and_fans_out_both() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master
        .handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();
    let root = sandbox.central_root();

    sandbox.tree(&root).file("src/dir/COMMIT", b"old-commit");
    sandbox.tree(&root).file("src/dir/release/store", b"old-store");
    sandbox
        .tree(&root)
        .set_mtime_ns("src/dir", MTIME - 86_400_000_000_000);
    master
        .note_local(LocalEvent::Changed(p("/src/dir")))
        .unwrap();
    let _ = master.poll(BACKUP);

    std::fs::rename(root.join("src/dir"), root.join("src/dir.old")).unwrap();
    std::fs::create_dir_all(root.join("src/dir/release")).unwrap();
    std::fs::write(root.join("src/dir/COMMIT"), b"new-commit").unwrap();
    std::fs::write(root.join("src/dir/release/store"), b"new-store").unwrap();

    master
        .note_local(LocalEvent::Renamed {
            from: p("/src/dir"),
            to: p("/src/dir.old"),
        })
        .unwrap();

    assert_eq!(
        master
            .meta(&p("/src/dir.old/COMMIT"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"old-commit")
    );
    assert_eq!(
        master
            .meta(&p("/src/dir/COMMIT"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"new-commit")
    );
    assert_eq!(
        master
            .meta(&p("/src/dir/release/store"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"new-store")
    );
    let fanout = master.poll(BACKUP);
    assert!(
        fanout.iter().any(|m| matches!(
            m,
            ProtocolMessage::Rename { from, to, .. }
                if from == &p("/src/dir") && to == &p("/src/dir.old")
        )),
        "expected Rename fan-out, got {fanout:?}"
    );
    assert!(
        fanout.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/dir/COMMIT") && new.content_hash() == hash_bytes(b"new-commit")
        )),
        "expected recreated COMMIT fan-out, got {fanout:?}"
    );

    sandbox.tree(&root).file("src/dir2/COMMIT", b"old-2");
    sandbox
        .tree(&root)
        .set_mtime_ns("src/dir2", MTIME - 86_400_000_000_000);
    master
        .note_local(LocalEvent::Changed(p("/src/dir2")))
        .unwrap();
    let _ = master.poll(BACKUP);

    std::fs::rename(root.join("src/dir2"), root.join("src/dir2.old")).unwrap();
    std::fs::create_dir_all(root.join("src/dir2")).unwrap();
    std::fs::write(root.join("src/dir2/COMMIT"), b"new-2").unwrap();

    master
        .note_local(LocalEvent::Changed(p("/src/dir2")))
        .unwrap();
    master
        .note_local(LocalEvent::Renamed {
            from: p("/src/dir2"),
            to: p("/src/dir2.old"),
        })
        .unwrap();

    assert_eq!(
        master
            .meta(&p("/src/dir2/COMMIT"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"new-2")
    );
    assert_eq!(
        master
            .meta(&p("/src/dir2.old/COMMIT"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"old-2")
    );
}

#[test]
fn announce_under_regular_file_ancestor_returns_cas_reject_not_io_error() {
    let sandbox = SyncSandbox::new();
    let mut bodies = MemoryContent::new();
    let blocker = b"i am a file, not a dir";
    let child = b"cannot live under a file";
    bodies.offer(hash_bytes(blocker), blocker.to_vec());
    bodies.offer(hash_bytes(child), child.to_vec());
    let mut master = two_slave_master(&sandbox, bodies);
    master
        .handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    master
        .handle(BACKUP, subscribe("backup-1", &[("src", "/src")]))
        .unwrap();

    // Alice creates `/src/node` as a regular file.
    let blocker_meta = FileMetadata::file(
        blocker.len() as u64,
        1_700_000_000,
        0o100644,
        hash_bytes(blocker),
    );
    assert!(matches!(
        master
            .handle(
                ALICE,
                ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/node"),
                    new: blocker_meta,
                    basis: None,
                },
            )
            .unwrap(),
        Reply::Send(ProtocolMessage::CasAccept { .. })
    ));

    // Backup concurrently tries to create `/src/node/child.txt` beneath the regular file.
    // Must return CasReject cleanly instead of failing with an EEXIST/ENOTDIR IO error.
    let child_meta = FileMetadata::file(
        child.len() as u64,
        1_700_000_001,
        0o100644,
        hash_bytes(child),
    );
    assert!(matches!(
        master
            .handle(
                BACKUP,
                ProtocolMessage::FileAnnounce {
                    checkout_id: "src".into(),
                    path: p("/src/node/child.txt"),
                    new: child_meta,
                    basis: None,
                },
            )
            .unwrap(),
        Reply::Send(ProtocolMessage::CasReject { current: None, .. })
    ));
    assert!(master.meta(&p("/src/node/child.txt")).unwrap().is_none());
}
