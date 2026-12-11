use std::os::unix::fs::PermissionsExt;

use arborsync_core::LoadedSlave;
use arborsync_core::LocalEvent;
use arborsync_core::config::{CheckoutConfig, ReloadError};
use arborsync_core::hash::ContentHash;
use arborsync_core::hashing::HashPlan;
use arborsync_core::keys::format_hex_key;
use arborsync_core::merkle::file_node;
use arborsync_core::meta::{EntryKind, FileMetadata, hash_bytes};
use arborsync_core::path::{RESERVED_CONFLICTS, conflict_sidecar_path};
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::slave::{
    DeleteAction, MemoryContent, ReplicaAction, Reply, Slave, SlaveError, decide_incoming,
    decide_master_won_delete,
};
use arborsync_core::test_support::{
    MASTER_PIN as MASTER, MTIME, SyncSandbox, alice_slave, mem_store, p,
};

fn file(byte: u8) -> FileMetadata {
    FileMetadata::file(3, MTIME, 0o100644, ContentHash::from_bytes([byte; 32]))
}

#[test]
fn incoming_announce_follows_the_replica_table() {
    let live = file(1);
    let incoming = file(2);
    let same = live.clone();

    assert_eq!(decide_incoming(None, None, &incoming), ReplicaAction::Apply);
    assert_eq!(
        decide_incoming(Some(&live), Some(file_node(&live)), &incoming),
        ReplicaAction::Apply
    );
    assert_eq!(
        decide_incoming(Some(&same), None, &same),
        ReplicaAction::NoopRefresh
    );
    assert_eq!(
        decide_incoming(Some(&live), None, &incoming),
        ReplicaAction::SidecarThenApply
    );

    let mut meta_only = live.clone();
    meta_only.mode = 0o100755;
    assert_eq!(
        decide_incoming(Some(&live), None, &meta_only),
        ReplicaAction::ApplyMetaOnly
    );

    let hash = ContentHash::from_bytes([7; 32]);
    let as_file = FileMetadata::file(3, MTIME, 0o100644, hash);
    let as_link = FileMetadata::symlink(3, MTIME, 0o120777, hash);
    assert_eq!(
        decide_incoming(Some(&as_file), None, &as_link),
        ReplicaAction::SidecarThenApply
    );
}

#[test]
fn master_won_delete_sidecars_divergent_content() {
    let live = file(1);
    assert_eq!(
        decide_master_won_delete(None, file_node(&live), None, None),
        DeleteAction::AlreadyGone
    );
    assert_eq!(
        decide_master_won_delete(Some(&live), file_node(&live), None, None),
        DeleteAction::Remove
    );
    assert_eq!(
        decide_master_won_delete(
            Some(&live),
            file_node(&file(9)),
            Some(file_node(&live)),
            None
        ),
        DeleteAction::Remove
    );
    assert_eq!(
        decide_master_won_delete(
            Some(&live),
            file_node(&file(9)),
            Some(file_node(&file(8))),
            None
        ),
        DeleteAction::SidecarThenRemove
    );
    let mut chmodded = live.clone();
    chmodded.mode = 0o100755;
    assert_eq!(
        decide_master_won_delete(
            Some(&chmodded),
            file_node(&live),
            Some(file_node(&live)),
            Some(live.content_hash)
        ),
        DeleteAction::Remove
    );
}

#[test]
fn pin_miss_hangs_up_before_subscribe() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    match slave.pin_check([0x00; 32]) {
        Err(Reply::Hangup { reason }) => assert_eq!(reason, "master pin miss"),
        other => panic!("expected hangup, got {other:?}"),
    }
    slave.pin_check(MASTER).unwrap();
    match slave.subscribe() {
        ProtocolMessage::Subscribe {
            slave_id,
            checkouts,
        } => {
            assert_eq!(slave_id, "dev-alice");
            assert_eq!(checkouts.len(), 1);
            assert_eq!(checkouts[0].id, "src");
            assert_eq!(checkouts[0].central, p("/src"));
        }
        other => panic!("expected Subscribe, got {other:?}"),
    }
}

#[test]
fn local_edit_announces_without_moving_last_synced() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("hello.txt", b"typed");

    let out = slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    match &out[..] {
        [
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new,
                basis,
            },
        ] => {
            assert_eq!(checkout_id, "src");
            assert_eq!(path, &p("/src/hello.txt"));
            assert_eq!(new.content_hash, hash_bytes(b"typed"));
            assert_eq!(*basis, None);
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    }
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        None
    );

    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            file_node: Some(file_node(
                &slave.meta("src", &p("/src/hello.txt")).unwrap().unwrap(),
            )),
        })
        .unwrap();
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        Some(file_node(
            &slave.meta("src", &p("/src/hello.txt")).unwrap().unwrap()
        ))
    );
}

#[test]
fn a_remove_event_for_a_recreated_file_announces_the_new_bytes() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("hello.txt", b"old");
    slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let old = slave.meta("src", &p("/src/hello.txt")).unwrap().unwrap();
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            file_node: Some(file_node(&old)),
        })
        .unwrap();

    let host = local.join("hello.txt");
    std::fs::remove_file(&host).unwrap();
    std::fs::write(&host, b"new").unwrap();

    let out = slave
        .note_local("src", LocalEvent::Removed(p("/src/hello.txt")))
        .unwrap();
    match &out[..] {
        [
            ProtocolMessage::FileAnnounce {
                path, new, basis, ..
            },
        ] => {
            assert_eq!(path, &p("/src/hello.txt"));
            assert_eq!(new.content_hash, hash_bytes(b"new"));
            assert_eq!(*basis, Some(file_node(&old)));
        }
        other => panic!("expected FileAnnounce of the recreated file, got {other:?}"),
    }
    assert_eq!(std::fs::read(&host).unwrap(), b"new");
}

#[test]
fn master_announce_writes_inside_the_checkout_and_sets_last_synced() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);

    match slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: new.clone(),
            basis: None,
        })
        .unwrap()
    {
        Reply::Send(msgs) => assert!(msgs.is_empty()),
        other => panic!("expected empty send, got {other:?}"),
    }

    let local = slave.checkout_local("src").unwrap().to_path_buf();
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), hello);
    assert!(!local.join("src").exists());
    assert_eq!(
        slave.meta("src", &p("/src/hello.txt")).unwrap(),
        Some(new.clone())
    );
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        Some(file_node(&new))
    );
}

#[test]
fn incoming_type_change_file_to_dir_replaces_the_live_file() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let previous = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: previous.clone(),
            basis: None,
        })
        .unwrap();

    let new = FileMetadata::directory(MTIME, 0o040755);
    match slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: new.clone(),
            basis: Some(file_node(&previous)),
        })
        .unwrap()
    {
        Reply::Send(msgs) => assert!(msgs.is_empty()),
        other => panic!("expected empty send, got {other:?}"),
    }

    let host = slave.checkout_local("src").unwrap().join("hello.txt");
    assert!(host.is_dir());
    assert_eq!(
        slave.meta("src", &p("/src/hello.txt")).unwrap(),
        Some(new.clone())
    );
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        Some(file_node(&new))
    );
    assert!(
        !conflict_sidecar_path(
            slave.checkout_local("src").unwrap(),
            &p("/src/hello.txt"),
            &previous.content_hash,
        )
        .exists()
    );

    let out = slave
        .note_local("src", LocalEvent::Removed(p("/src/hello.txt")))
        .unwrap();
    assert!(out.is_empty());
    assert!(host.is_dir());
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        Some(file_node(&new))
    );
}

#[test]
fn incoming_type_change_dir_to_file_replaces_the_directory() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let previous = FileMetadata::directory(MTIME, 0o040755);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: previous.clone(),
            basis: None,
        })
        .unwrap();
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt/child.txt"),
            new: FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash),
            basis: None,
        })
        .unwrap();

    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    match slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: new.clone(),
            basis: Some(file_node(&previous)),
        })
        .unwrap()
    {
        Reply::Send(msgs) => assert!(msgs.is_empty()),
        other => panic!("expected empty send, got {other:?}"),
    }

    let local = slave.checkout_local("src").unwrap().to_path_buf();
    let host = local.join("hello.txt");
    assert_eq!(std::fs::read(&host).unwrap(), hello);
    assert_eq!(
        slave.meta("src", &p("/src/hello.txt")).unwrap(),
        Some(new.clone())
    );
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        Some(file_node(&new))
    );
    assert_eq!(
        slave.meta("src", &p("/src/hello.txt/child.txt")).unwrap(),
        None
    );
    assert!(!local.join("hello.txt/child.txt").exists());
    assert!(!conflict_sidecar_path(&local, &p("/src/hello.txt"), &previous.content_hash).exists());
}

#[test]
fn incoming_type_change_file_to_symlink_replaces_the_live_file() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let target = b"somewhere";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    bodies.offer(hash_bytes(target), target.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let previous = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: previous.clone(),
            basis: None,
        })
        .unwrap();

    let new = FileMetadata::symlink(target.len() as u64, MTIME, 0o120777, hash_bytes(target));
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: new.clone(),
            basis: Some(file_node(&previous)),
        })
        .unwrap();

    let host = slave.checkout_local("src").unwrap().join("hello.txt");
    assert!(host.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(
        std::fs::read_link(&host).unwrap(),
        std::path::Path::new("somewhere")
    );
    assert_eq!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        Some(file_node(&new))
    );
    assert!(
        !conflict_sidecar_path(
            slave.checkout_local("src").unwrap(),
            &p("/src/hello.txt"),
            &previous.content_hash,
        )
        .exists()
    );
}

#[test]
fn cas_reject_sidecars_local_bytes_then_adopts_the_winner() {
    let sandbox = SyncSandbox::new();
    let winner_bytes = b"master";
    let winner_hash = hash_bytes(winner_bytes);
    let mut bodies = MemoryContent::new();
    bodies.offer(winner_hash, winner_bytes.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("hello.txt", b"local");
    slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();

    let winner = FileMetadata::file(winner_bytes.len() as u64, MTIME, 0o100644, winner_hash);
    slave
        .handle(ProtocolMessage::CasReject {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            current: Some(winner.clone()),
        })
        .unwrap();

    let local_hash = hash_bytes(b"local");
    let sidecar = conflict_sidecar_path(&local, &p("/src/hello.txt"), &local_hash);
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"local");
    assert!(sidecar.starts_with(local.join(RESERVED_CONFLICTS)));
    assert_eq!(
        std::fs::read(local.join("hello.txt")).unwrap(),
        winner_bytes
    );
    assert_eq!(
        slave.meta("src", &p("/src/hello.txt")).unwrap(),
        Some(winner)
    );
}

#[test]
fn echo_of_an_applied_announce_does_not_reannounce() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new,
            basis: None,
        })
        .unwrap();

    let out = slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    assert!(out.is_empty());
    let removed = slave
        .note_local("src", LocalEvent::Removed(p("/src/hello.txt")))
        .unwrap();
    assert!(removed.is_empty());
    assert!(
        slave
            .checkout_local("src")
            .unwrap()
            .join("hello.txt")
            .is_file()
    );
}

#[test]
fn reload_adds_a_checkout_and_subscribe_lists_it() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let src = sandbox.add_checkout("dev-alice", "src");
    let docs = sandbox.add_checkout("dev-alice", "docs");
    let next = LoadedSlave::load(&sandbox.write_slave_config(
        "dev-alice",
        vec![
            CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: src.to_string_lossy().into_owned(),
            },
            CheckoutConfig {
                id: "docs".into(),
                central: "/docs".into(),
                local: docs.to_string_lossy().into_owned(),
            },
        ],
        vec![format_hex_key(&MASTER)],
    ))
    .unwrap();

    let plan = slave.reload(next).unwrap();
    assert_eq!(plan.added, vec!["docs".to_string()]);
    assert_eq!(plan.resubscribe, true);
    let docs_local = docs.canonicalize().unwrap();
    assert_eq!(slave.checkout_local("docs"), Some(docs_local.as_path()));

    match slave.subscribe() {
        ProtocolMessage::Subscribe { checkouts, .. } => {
            let mut ids: Vec<_> = checkouts.iter().map(|c| c.id.as_str()).collect();
            ids.sort();
            assert_eq!(ids, ["docs", "src"]);
        }
        other => panic!("expected Subscribe, got {other:?}"),
    }
}

#[test]
fn reload_removes_a_checkout_and_drops_its_index() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("hello.txt", b"keep");
    slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    assert!(slave.meta("src", &p("/src/hello.txt")).unwrap().is_some());

    let next = LoadedSlave::load(&sandbox.write_slave_config(
        "dev-alice",
        vec![],
        vec![format_hex_key(&MASTER)],
    ))
    .unwrap();
    let plan = slave.reload(next).unwrap();
    assert_eq!(plan.removed, vec!["src".to_string()]);
    assert_eq!(slave.checkout_local("src"), None);
    match slave.meta("src", &p("/src/hello.txt")) {
        Err(SlaveError::UnknownCheckout(id)) => assert_eq!(id, "src"),
        other => panic!("expected UnknownCheckout, got {other:?}"),
    }
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), b"keep");
}

#[test]
fn reload_rejects_slave_id_change_and_keeps_checkouts() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let src = slave.checkout_local("src").unwrap().to_path_buf();
    let next = LoadedSlave::load(&sandbox.write_slave_config(
        "dev-bob",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: src.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&MASTER)],
    ))
    .unwrap();
    match slave.reload(next) {
        Err(SlaveError::Reload(ReloadError::RestartRequired { fields })) => {
            assert!(fields.contains(&"slave_id".to_string()));
        }
        other => panic!("expected RestartRequired, got {other:?}"),
    }
    assert_eq!(slave.checkout_local("src"), Some(src.as_path()));
}

fn backup_slave(sandbox: &SyncSandbox, bodies: MemoryContent) -> Slave<MemoryContent> {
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
        vec![format_hex_key(&MASTER)],
    );
    let cfg = LoadedSlave::load(&cfg_path).unwrap();
    Slave::open(cfg, mem_store(), bodies).unwrap()
}

#[test]
fn symlink_resolved_local_overlap_fails_at_open() {
    let sandbox = SyncSandbox::new();
    let real = sandbox.add_checkout("overlap", "real");
    let link_parent = sandbox.slave_root("overlap").join("checkouts");
    let link = link_parent.join("via-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let cfg_path = sandbox.write_slave_config(
        "overlap",
        vec![
            CheckoutConfig {
                id: "a".into(),
                central: "/src".into(),
                local: real.to_string_lossy().into_owned(),
            },
            CheckoutConfig {
                id: "b".into(),
                central: "/docs".into(),
                local: link.to_string_lossy().into_owned(),
            },
        ],
        vec![format_hex_key(&MASTER)],
    );
    match LoadedSlave::load(&cfg_path) {
        Err(arborsync_core::ConfigError::LocalOverlap { a, b }) => {
            let a_path = std::path::PathBuf::from(&a);
            let b_path = std::path::PathBuf::from(&b);
            assert!(a_path.ends_with("real") || b_path.ends_with("real"));
        }
        Ok(cfg) => match Slave::open(cfg, mem_store(), MemoryContent::new()) {
            Err(SlaveError::Config(arborsync_core::ConfigError::LocalOverlap { a, b })) => {
                assert_ne!(a, b);
            }
            Err(err) => panic!("expected LocalOverlap at open, got {err}"),
            Ok(_) => panic!("expected LocalOverlap at open, got Ok"),
        },
        other => panic!("expected LocalOverlap or a loadable config, got {other:?}"),
    }
}

#[test]
fn incoming_delete_same_content_different_mode_writes_no_sidecar() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let applied = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: applied.clone(),
            basis: None,
        })
        .unwrap();
    let mut changed = applied.clone();
    changed.mode = 0o100755;
    match slave
        .handle(ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            basis: file_node(&changed),
        })
        .unwrap()
    {
        Reply::Send(msgs) => assert!(msgs.is_empty()),
        other => panic!("expected empty send, got {other:?}"),
    }
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    let sidecar = conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash);
    assert!(!sidecar.exists());
    assert!(!local.join("hello.txt").exists());
}

#[test]
fn incoming_delete_after_local_chmod_writes_no_sidecar() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let applied = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: applied.clone(),
            basis: None,
        })
        .unwrap();
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    assert!(
        slave
            .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
            .unwrap()
            .is_empty()
    );
    std::fs::set_permissions(
        local.join("hello.txt"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    slave
        .note_local("src", LocalEvent::Metadata(p("/src/hello.txt")))
        .unwrap();
    assert_ne!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        slave
            .meta("src", &p("/src/hello.txt"))
            .unwrap()
            .as_ref()
            .map(file_node)
    );
    match slave
        .handle(ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            basis: file_node(&applied),
        })
        .unwrap()
    {
        Reply::Send(msgs) => assert!(msgs.is_empty()),
        other => panic!("expected empty send, got {other:?}"),
    }
    let sidecar = conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash);
    assert!(!sidecar.exists());
    assert!(!local.join("hello.txt").exists());
}

#[test]
fn dir_create_indexes_a_file_already_under_it() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("dir/x", b"abcd");
    let msgs = slave
        .note_local("src", LocalEvent::Changed(p("/src/dir")))
        .unwrap();
    assert_eq!(
        slave
            .meta("src", &p("/src/dir"))
            .unwrap()
            .map(|meta| meta.kind),
        Some(EntryKind::Dir)
    );
    let child = slave
        .meta("src", &p("/src/dir/x"))
        .unwrap()
        .expect("directory create must index the file already under it");
    assert_eq!(child.kind, EntryKind::File);
    assert_eq!(child.size, 4);
    assert_eq!(child.content_hash, hash_bytes(b"abcd"));
    assert!(msgs.iter().any(|msg| matches!(
        msg,
        ProtocolMessage::FileAnnounce { path, new, .. }
            if path == &p("/src/dir/x") && new.content_hash == hash_bytes(b"abcd")
    )));
}

#[test]
fn directory_delete_removes_nested_file_then_parent() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("nested/child.txt", b"inside");
    slave
        .note_local("src", LocalEvent::Changed(p("/src/nested")))
        .unwrap();
    slave
        .note_local("src", LocalEvent::Changed(p("/src/nested/child.txt")))
        .unwrap();
    let dir_meta = slave.meta("src", &p("/src/nested")).unwrap().unwrap();
    assert_eq!(
        std::fs::read(local.join("nested/child.txt")).unwrap(),
        b"inside"
    );
    slave
        .handle(ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: p("/src/nested"),
            basis: file_node(&dir_meta),
        })
        .unwrap();
    assert!(!local.join("nested/child.txt").exists());
    assert!(!local.join("nested").exists());
}

#[test]
fn subscribe_reject_filters_denied_central_and_hangs_up_when_none_remain() {
    let sandbox = SyncSandbox::new();
    let mut slave = backup_slave(&sandbox, MemoryContent::new());
    match slave.subscribe() {
        ProtocolMessage::Subscribe { checkouts, .. } => {
            let mut centrals: Vec<_> = checkouts.iter().map(|c| c.central.as_str()).collect();
            centrals.sort();
            assert_eq!(centrals, ["/", "/src"]);
        }
        other => panic!("expected Subscribe, got {other:?}"),
    }
    match slave
        .handle(ProtocolMessage::SubscribeReject {
            reason: "central is outside allowed_prefixes".into(),
            denied_centrals: vec![p("/")],
        })
        .unwrap()
    {
        Reply::Send(msgs) => match &msgs[..] {
            [ProtocolMessage::Subscribe { checkouts, .. }] => {
                assert_eq!(checkouts.len(), 1);
                assert_eq!(checkouts[0].id, "src");
                assert_eq!(checkouts[0].central, p("/src"));
            }
            other => panic!("expected filtered Subscribe, got {other:?}"),
        },
        other => panic!("expected Send, got {other:?}"),
    }
    match slave.subscribe() {
        ProtocolMessage::Subscribe { checkouts, .. } => {
            assert_eq!(checkouts.len(), 1);
            assert_eq!(checkouts[0].central, p("/src"));
        }
        other => panic!("expected Subscribe, got {other:?}"),
    }
    match slave
        .handle(ProtocolMessage::SubscribeReject {
            reason: "central is outside allowed_prefixes".into(),
            denied_centrals: vec![p("/src")],
        })
        .unwrap()
    {
        Reply::Hangup { reason } => {
            assert_eq!(reason, "central is outside allowed_prefixes")
        }
        other => panic!("expected Hangup, got {other:?}"),
    }
}

#[test]
fn echo_of_an_applied_dir_or_meta_only_does_not_reannounce() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let dir = FileMetadata::directory(MTIME, 0o040755);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/nested"),
            new: dir.clone(),
            basis: None,
        })
        .unwrap();
    assert_eq!(
        slave.last_synced("src", &p("/src/nested")).unwrap(),
        Some(file_node(&dir))
    );
    assert!(
        slave
            .note_local("src", LocalEvent::Changed(p("/src/nested")))
            .unwrap()
            .is_empty()
    );

    let local = slave.checkout_local("src").unwrap().to_path_buf();
    std::fs::set_permissions(local.join("nested"), std::fs::Permissions::from_mode(0o700)).unwrap();
    match &slave
        .note_local("src", LocalEvent::Changed(p("/src/nested")))
        .unwrap()[..]
    {
        [
            ProtocolMessage::FileAnnounce {
                path, new, basis, ..
            },
        ] => {
            assert_eq!(path, &p("/src/nested"));
            assert_eq!(*basis, Some(file_node(&dir)));
            assert_ne!(file_node(new), file_node(&dir));
        }
        other => panic!("expected chmod FileAnnounce, got {other:?}"),
    }

    let file = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: file.clone(),
            basis: None,
        })
        .unwrap();
    let mut meta_only = file;
    meta_only.mode = 0o100755;
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: meta_only,
            basis: Some(file_node(&FileMetadata::file(
                hello.len() as u64,
                MTIME,
                0o100644,
                hash,
            ))),
        })
        .unwrap();
    assert!(
        slave
            .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn local_file_rename_announces_rename_and_cas_accepts_advance_last_synced() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("old.txt", b"moved");
    let created = slave
        .note_local("src", LocalEvent::Changed(p("/src/old.txt")))
        .unwrap();
    let ProtocolMessage::FileAnnounce { new, .. } = &created[0] else {
        panic!("expected FileAnnounce, got {created:?}");
    };
    let node = file_node(new);
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/old.txt"),
            file_node: Some(node),
        })
        .unwrap();
    assert_eq!(
        slave.last_synced("src", &p("/src/old.txt")).unwrap(),
        Some(node)
    );

    std::fs::rename(local.join("old.txt"), local.join("new.txt")).unwrap();
    let out = slave
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/old.txt"),
                to: p("/src/new.txt"),
            },
        )
        .unwrap();
    match &out[..] {
        [
            ProtocolMessage::Rename {
                checkout_id,
                from,
                to,
                from_basis,
                to_new,
            },
        ] => {
            assert_eq!(checkout_id, "src");
            assert_eq!(from, &p("/src/old.txt"));
            assert_eq!(to, &p("/src/new.txt"));
            assert_eq!(*from_basis, node);
            assert_eq!(to_new.content_hash, hash_bytes(b"moved"));
        }
        other => panic!("expected Rename, got {other:?}"),
    }
    assert_eq!(
        slave.last_synced("src", &p("/src/old.txt")).unwrap(),
        Some(node)
    );
    assert_eq!(slave.last_synced("src", &p("/src/new.txt")).unwrap(), None);

    let to_node = file_node(&slave.meta("src", &p("/src/new.txt")).unwrap().unwrap());
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/new.txt"),
            file_node: Some(to_node),
        })
        .unwrap();
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/old.txt"),
            file_node: None,
        })
        .unwrap();
    assert_eq!(slave.last_synced("src", &p("/src/old.txt")).unwrap(), None);
    assert_eq!(
        slave.last_synced("src", &p("/src/new.txt")).unwrap(),
        Some(to_node)
    );
}

#[test]
fn incoming_rename_moves_the_file_and_sets_last_synced_on_both_paths() {
    let sandbox = SyncSandbox::new();
    let body = b"hello";
    let hash = hash_bytes(body);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, body.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(body.len() as u64, MTIME, 0o100644, hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/old.txt"),
            new: new.clone(),
            basis: None,
        })
        .unwrap();

    match slave
        .handle(ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/src/old.txt"),
            to: p("/src/new.txt"),
            from_basis: file_node(&new),
            to_new: new.clone(),
        })
        .unwrap()
    {
        Reply::Send(msgs) => assert!(msgs.is_empty()),
        other => panic!("expected empty send, got {other:?}"),
    }

    let local = slave.checkout_local("src").unwrap().to_path_buf();
    assert_eq!(std::fs::read(local.join("new.txt")).unwrap(), body);
    assert!(!local.join("old.txt").exists());
    assert_eq!(slave.last_synced("src", &p("/src/old.txt")).unwrap(), None);
    assert_eq!(
        slave.last_synced("src", &p("/src/new.txt")).unwrap(),
        Some(file_node(&new))
    );
}

#[test]
fn incoming_rename_sidecars_a_destination_whose_content_differs() {
    let sandbox = SyncSandbox::new();
    let from_body = b"from-bytes";
    let to_body = b"dest-bytes";
    let from_hash = hash_bytes(from_body);
    let to_hash = hash_bytes(to_body);
    let mut bodies = MemoryContent::new();
    bodies.offer(from_hash, from_body.to_vec());
    bodies.offer(to_hash, to_body.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let from_meta = FileMetadata::file(from_body.len() as u64, MTIME, 0o100644, from_hash);
    let to_meta = FileMetadata::file(to_body.len() as u64, MTIME, 0o100644, to_hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/old.txt"),
            new: from_meta.clone(),
            basis: None,
        })
        .unwrap();
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/new.txt"),
            new: to_meta,
            basis: None,
        })
        .unwrap();

    slave
        .handle(ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/src/old.txt"),
            to: p("/src/new.txt"),
            from_basis: file_node(&from_meta),
            to_new: from_meta,
        })
        .unwrap();

    let local = slave.checkout_local("src").unwrap().to_path_buf();
    assert_eq!(std::fs::read(local.join("new.txt")).unwrap(), from_body);
    let sidecar = conflict_sidecar_path(&local, &p("/src/new.txt"), &to_hash);
    assert!(
        sidecar.exists(),
        "destination bytes were replaced without a sidecar"
    );
    assert_eq!(std::fs::read(&sidecar).unwrap(), to_body);
}

#[test]
fn unpaired_remove_and_change_still_delete_plus_announce() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("old.txt", b"moved");
    let created_old = slave
        .note_local("src", LocalEvent::Changed(p("/src/old.txt")))
        .unwrap();
    let ProtocolMessage::FileAnnounce { new, .. } = &created_old[0] else {
        panic!("expected FileAnnounce, got {created_old:?}");
    };
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/old.txt"),
            file_node: Some(file_node(new)),
        })
        .unwrap();
    std::fs::rename(local.join("old.txt"), local.join("new.txt")).unwrap();

    let removed = slave
        .note_local("src", LocalEvent::Removed(p("/src/old.txt")))
        .unwrap();
    match &removed[..] {
        [ProtocolMessage::Delete { path, .. }] => assert_eq!(path, &p("/src/old.txt")),
        other => panic!("expected Delete, got {other:?}"),
    }
    let created = slave
        .note_local("src", LocalEvent::Changed(p("/src/new.txt")))
        .unwrap();
    match &created[..] {
        [ProtocolMessage::FileAnnounce { path, new, .. }] => {
            assert_eq!(path, &p("/src/new.txt"));
            assert_eq!(new.content_hash, hash_bytes(b"moved"));
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    }
}

#[test]
fn write_event_reuses_hash_when_only_mode_changes() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("hello.txt", b"typed");
    let created = slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let ProtocolMessage::FileAnnounce { new, .. } = &created[0] else {
        panic!("expected FileAnnounce, got {created:?}");
    };
    let hash = new.content_hash;
    let mtime = new.mtime_ns;
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            file_node: Some(file_node(new)),
        })
        .unwrap();
    std::fs::set_permissions(
        local.join("hello.txt"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    sandbox.tree(&local).set_mtime_ns("hello.txt", mtime);
    match &slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap()[..]
    {
        [ProtocolMessage::FileAnnounce { new, .. }] => {
            assert_eq!(new.content_hash, hash);
            assert_ne!(new.mode & 0o777, 0o644);
        }
        other => panic!("expected chmod FileAnnounce, got {other:?}"),
    }
}

#[test]
fn metadata_chmod_announces_new_mode_and_keeps_the_content_hash() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("hello.txt", b"typed");
    let created = slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let ProtocolMessage::FileAnnounce { new, .. } = &created[0] else {
        panic!("expected FileAnnounce, got {created:?}");
    };
    let hash = new.content_hash;
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            file_node: Some(file_node(new)),
        })
        .unwrap();
    std::fs::set_permissions(
        local.join("hello.txt"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    match &slave
        .note_local("src", LocalEvent::Metadata(p("/src/hello.txt")))
        .unwrap()[..]
    {
        [ProtocolMessage::FileAnnounce { new, .. }] => {
            assert_eq!(new.content_hash, hash);
            assert_ne!(new.mode & 0o777, 0o644);
        }
        other => panic!("expected chmod FileAnnounce, got {other:?}"),
    }
}

#[test]
fn echo_of_an_applied_rename_does_not_reannounce() {
    let sandbox = SyncSandbox::new();
    let body = b"hello";
    let hash = hash_bytes(body);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, body.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let new = FileMetadata::file(body.len() as u64, MTIME, 0o100644, hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/old.txt"),
            new: new.clone(),
            basis: None,
        })
        .unwrap();
    slave
        .handle(ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/src/old.txt"),
            to: p("/src/new.txt"),
            from_basis: file_node(&new),
            to_new: new,
        })
        .unwrap();
    assert!(
        slave
            .note_local("src", LocalEvent::Changed(p("/src/new.txt")))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn hashed_siblings_announce_with_matching_index_rows() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    let tree = sandbox.tree(&local);
    tree.file("a.txt", b"aaa");
    tree.file("b.txt", b"bbb");
    tree.file("nested/c.txt", b"ccc");

    let mut plan = HashPlan::default();
    for path in ["/src/a.txt", "/src/b.txt", "/src/nested/c.txt"] {
        plan.append(
            slave
                .plan_local("src", LocalEvent::Changed(p(path)))
                .unwrap(),
        );
    }
    assert!(
        plan.send.is_empty(),
        "new files should need a hash job, got {:?}",
        plan.send
    );
    let mut dones = Vec::new();
    for need in plan.hash {
        slave.start_hashed(&need.key);
        dones.push(need.run());
    }
    let out = slave.commit_hashed_batch(dones).unwrap();
    let hashes: Vec<(&str, ContentHash)> = out
        .iter()
        .map(|msg| match msg {
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new,
                basis,
            } => {
                assert_eq!(checkout_id, "src");
                assert_eq!(*basis, None);
                (path.as_str(), new.content_hash)
            }
            other => panic!("expected FileAnnounce, got {other:?}"),
        })
        .collect();
    assert_eq!(
        hashes,
        [
            ("/src/a.txt", hash_bytes(b"aaa")),
            ("/src/b.txt", hash_bytes(b"bbb")),
            ("/src/nested/c.txt", hash_bytes(b"ccc")),
        ]
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/a.txt"))
            .unwrap()
            .unwrap()
            .content_hash,
        hash_bytes(b"aaa")
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/b.txt"))
            .unwrap()
            .unwrap()
            .content_hash,
        hash_bytes(b"bbb")
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/nested/c.txt"))
            .unwrap()
            .unwrap()
            .content_hash,
        hash_bytes(b"ccc")
    );
    assert_eq!(slave.last_synced("src", &p("/src/a.txt")).unwrap(), None);
}

#[test]
fn cas_reject_after_a_failed_rename_undo_clears_the_path_that_still_has_the_bytes() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("locked/old.txt", b"loser");
    let created = slave
        .note_local("src", LocalEvent::Changed(p("/src/locked/old.txt")))
        .unwrap();
    let ProtocolMessage::FileAnnounce { new, .. } = &created[0] else {
        panic!("expected FileAnnounce, got {created:?}");
    };
    let node = file_node(new);
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/locked/old.txt"),
            file_node: Some(node),
        })
        .unwrap();

    std::fs::rename(local.join("locked/old.txt"), local.join("new.txt")).unwrap();
    slave
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/locked/old.txt"),
                to: p("/src/new.txt"),
            },
        )
        .unwrap();
    std::fs::set_permissions(local.join("locked"), std::fs::Permissions::from_mode(0o555)).unwrap();

    slave
        .handle(ProtocolMessage::CasReject {
            checkout_id: "src".into(),
            path: p("/src/new.txt"),
            current: None,
        })
        .unwrap();

    std::fs::set_permissions(local.join("locked"), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        !local.join("new.txt").exists(),
        "rejected rename left the bytes at the destination"
    );
    let sidecar = conflict_sidecar_path(&local, &p("/src/new.txt"), &hash_bytes(b"loser"));
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"loser");
}

#[test]
fn reserved_tmp_rename_produces_no_message() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file(".arborsync-tmp/x", b"tmp");
    assert!(
        slave
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/.arborsync-tmp/x"),
                    to: p("/src/.arborsync-tmp/y"),
                },
            )
            .unwrap()
            .is_empty()
    );
}

#[test]
fn an_inbound_reserved_name_is_not_applied() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    let path = p("/src/.arborsync-tmp/scratch");
    let reply = slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: path.clone(),
            new: FileMetadata::directory(MTIME, 0o040755),
            basis: None,
        })
        .unwrap();
    assert!(matches!(reply, Reply::Send(msgs) if msgs.is_empty()));
    assert_eq!(slave.meta("src", &path).unwrap(), None);
    assert!(!local.join(".arborsync-tmp/scratch").exists());

    slave
        .handle(ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: path.clone(),
            basis: file_node(&FileMetadata::directory(MTIME, 0o040755)),
        })
        .unwrap();
    slave
        .handle(ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/src/keep.txt"),
            to: path,
            from_basis: file_node(&file(1)),
            to_new: file(1),
        })
        .unwrap();
    assert!(!local.join(".arborsync-tmp").exists());
}

#[test]
fn cas_reject_adopts_a_winner_of_a_different_kind() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("hello.txt", b"local");
    slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();

    let winner = FileMetadata::directory(MTIME, 0o040755);
    slave
        .handle(ProtocolMessage::CasReject {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            current: Some(winner.clone()),
        })
        .unwrap();

    let sidecar = conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash_bytes(b"local"));
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"local");
    assert!(local.join("hello.txt").is_dir());
    assert_eq!(
        slave.meta("src", &p("/src/hello.txt")).unwrap(),
        Some(winner)
    );
}

#[test]
fn reload_overlap_failure_keeps_index_and_cfg() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let src = slave.checkout_local("src").unwrap().to_path_buf();
    let docs = sandbox.add_checkout("dev-alice", "docs");
    sandbox.tree(&src).file("hello.txt", b"keep");
    slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    let with_docs = LoadedSlave::load(&sandbox.write_slave_config(
        "dev-alice",
        vec![
            CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: src.to_string_lossy().into_owned(),
            },
            CheckoutConfig {
                id: "docs".into(),
                central: "/docs".into(),
                local: docs.to_string_lossy().into_owned(),
            },
        ],
        vec![format_hex_key(&MASTER)],
    ))
    .unwrap();
    slave.reload(with_docs).unwrap();
    sandbox.tree(&docs).file("a.txt", b"docs");
    slave
        .note_local("docs", LocalEvent::Changed(p("/docs/a.txt")))
        .unwrap();
    assert!(slave.meta("docs", &p("/docs/a.txt")).unwrap().is_some());

    let link = sandbox
        .slave_root("dev-alice")
        .join("checkouts")
        .join("via-link");
    // Path must not exist at load so parse keeps the unreolved spelling.
    let bad = LoadedSlave::load(&sandbox.write_slave_config(
        "dev-alice",
        vec![
            CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: src.to_string_lossy().into_owned(),
            },
            CheckoutConfig {
                id: "evil".into(),
                central: "/evil".into(),
                local: link.to_string_lossy().into_owned(),
            },
        ],
        vec![format_hex_key(&MASTER)],
    ))
    .unwrap();
    std::os::unix::fs::symlink(&src, &link).unwrap();
    match slave.reload(bad) {
        Err(SlaveError::Config(arborsync_core::ConfigError::LocalOverlap { .. })) => {}
        other => panic!("expected LocalOverlap, got {other:?}"),
    }
    let docs_canon = docs.canonicalize().unwrap();
    assert_eq!(slave.checkout_local("docs"), Some(docs_canon.as_path()));
    assert!(slave.meta("docs", &p("/docs/a.txt")).unwrap().is_some());
    assert_eq!(slave.checkout_local("evil"), None);
    assert!(slave.meta("src", &p("/src/hello.txt")).unwrap().is_some());
}

#[test]
fn failed_apply_disarms_inflight() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let hash = hash_bytes(hello);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, hello.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    let blocker = local.join("hello.txt");
    std::fs::create_dir_all(&blocker).unwrap();
    std::fs::set_permissions(&blocker, std::fs::Permissions::from_mode(0o555)).unwrap();

    let new = FileMetadata::file(hello.len() as u64, MTIME, 0o100644, hash);
    let err = slave.handle(ProtocolMessage::FileAnnounce {
        checkout_id: "src".into(),
        path: p("/src/hello.txt"),
        new,
        basis: None,
    });
    assert!(err.is_err(), "replace over a directory must fail");

    std::fs::set_permissions(&blocker, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::remove_dir(&blocker).unwrap();
    sandbox.tree(&local).file("hello.txt", hello);
    let out = slave
        .note_local("src", LocalEvent::Changed(p("/src/hello.txt")))
        .unwrap();
    assert!(
        out.iter().any(|msg| {
            matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/hello.txt")
            )
        }),
        "failed apply must disarm inflight so a real write announces; got {out:?}"
    );
}

#[test]
fn open_rescans_when_checkout_root_is_dirty() {
    use arborsync_core::hash::DirNode;
    use arborsync_core::storage::CheckoutId;

    let sandbox = SyncSandbox::new();
    let local = sandbox.add_checkout("dev-alice", "src");
    sandbox.tree(&local).file("hello.txt", b"hello");
    let cfg_path = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&MASTER)],
    );
    let cfg = LoadedSlave::load(&cfg_path).unwrap();
    let store = mem_store();
    let ck = CheckoutId::new("src");
    store
        .write_batch(|batch| batch.put_dir_node(&ck, &p("/"), DirNode::from_bytes([0xAB; 32])))
        .unwrap();
    let slave = Slave::open(cfg, store, MemoryContent::new()).unwrap();
    let found = slave.meta("src", &p("/src/hello.txt")).unwrap();
    assert!(
        found.is_some(),
        "dirty root on open must rescan before network CAS"
    );
}

#[test]
fn incoming_directory_delete_sidecars_modified_and_unsynced_descendants() {
    let sandbox = SyncSandbox::new();
    let clean = b"clean-synced";
    let v1 = b"edited-v1";
    let v2 = b"edited-v2-local";
    let brand_new = b"brand-new-unsynced";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(clean), clean.to_vec());
    bodies.offer(hash_bytes(v1), v1.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let dir_meta = FileMetadata::directory(MTIME, 0o040755);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/project"),
            new: dir_meta.clone(),
            basis: None,
        })
        .unwrap();
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/project/clean.txt"),
            new: FileMetadata::file(clean.len() as u64, MTIME, 0o100644, hash_bytes(clean)),
            basis: None,
        })
        .unwrap();
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/project/edited.txt"),
            new: FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1)),
            basis: None,
        })
        .unwrap();

    // Edit one synced file and create a brand-new nested file locally.
    std::fs::write(local.join("project/edited.txt"), v2).unwrap();
    slave
        .note_local("src", LocalEvent::Changed(p("/src/project/edited.txt")))
        .unwrap();
    sandbox.tree(&local).file("project/sub/new.txt", brand_new);
    slave
        .note_local("src", LocalEvent::Changed(p("/src/project/sub/new.txt")))
        .unwrap();

    slave
        .handle(ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: p("/src/project"),
            basis: file_node(&dir_meta),
        })
        .unwrap();

    assert!(!local.join("project").exists());
    let edited_sidecar =
        conflict_sidecar_path(&local, &p("/src/project/edited.txt"), &hash_bytes(v2));
    assert_eq!(
        std::fs::read(&edited_sidecar).unwrap(),
        v2,
        "locally edited file inside deleted dir must be sidecared"
    );
    let new_sidecar = conflict_sidecar_path(
        &local,
        &p("/src/project/sub/new.txt"),
        &hash_bytes(brand_new),
    );
    assert_eq!(
        std::fs::read(&new_sidecar).unwrap(),
        brand_new,
        "unsynced file inside deleted dir must be sidecared"
    );
    let clean_sidecar =
        conflict_sidecar_path(&local, &p("/src/project/clean.txt"), &hash_bytes(clean));
    assert!(
        !clean_sidecar.exists(),
        "unmodified synced file should not be sidecared"
    );
}

#[test]
fn incoming_type_change_dir_to_file_sidecars_modified_and_unsynced_descendants() {
    let sandbox = SyncSandbox::new();
    let v1 = b"v1-synced";
    let v2 = b"v2-local-edit";
    let brand_new = b"brand-new-file";
    let replacement = b"now-a-file";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(v1), v1.to_vec());
    bodies.offer(hash_bytes(replacement), replacement.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let dir_meta = FileMetadata::directory(MTIME, 0o040755);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/project"),
            new: dir_meta.clone(),
            basis: None,
        })
        .unwrap();
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/project/edited.txt"),
            new: FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1)),
            basis: None,
        })
        .unwrap();

    std::fs::write(local.join("project/edited.txt"), v2).unwrap();
    slave
        .note_local("src", LocalEvent::Changed(p("/src/project/edited.txt")))
        .unwrap();
    sandbox.tree(&local).file("project/sub/new.txt", brand_new);
    slave
        .note_local("src", LocalEvent::Changed(p("/src/project/sub/new.txt")))
        .unwrap();

    let file_meta = FileMetadata::file(
        replacement.len() as u64,
        MTIME + 1,
        0o100644,
        hash_bytes(replacement),
    );
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/project"),
            new: file_meta,
            basis: Some(file_node(&dir_meta)),
        })
        .unwrap();

    assert_eq!(std::fs::read(local.join("project")).unwrap(), replacement);
    let edited_sidecar =
        conflict_sidecar_path(&local, &p("/src/project/edited.txt"), &hash_bytes(v2));
    assert_eq!(std::fs::read(&edited_sidecar).unwrap(), v2);
    let new_sidecar = conflict_sidecar_path(
        &local,
        &p("/src/project/sub/new.txt"),
        &hash_bytes(brand_new),
    );
    assert_eq!(std::fs::read(&new_sidecar).unwrap(), brand_new);
}

#[test]
fn local_rename_with_edit_falls_back_to_delete_and_announce() {
    let sandbox = SyncSandbox::new();
    let v1 = b"v1-original";
    let v2 = b"v2-modified-in-same-window";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(v1), v1.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let v1_meta = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1));
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            new: v1_meta,
            basis: None,
        })
        .unwrap();

    // Rename a.txt -> b.txt and edit b.txt inside the same debounce window.
    std::fs::rename(local.join("a.txt"), local.join("b.txt")).unwrap();
    std::fs::write(local.join("b.txt"), v2).unwrap();

    let out = slave
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/a.txt"),
                to: p("/src/b.txt"),
            },
        )
        .unwrap();

    assert!(
        !out.iter()
            .any(|msg| matches!(msg, ProtocolMessage::Rename { .. })),
        "edited rename must not emit ProtocolMessage::Rename, got {out:?}"
    );
    assert!(
        out.iter().any(
            |msg| matches!(msg, ProtocolMessage::Delete { path, .. } if path == &p("/src/a.txt"))
        ),
        "expected Delete for /src/a.txt, got {out:?}"
    );
    assert!(
        out.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/b.txt") && new.content_hash == hash_bytes(v2)
        )),
        "expected FileAnnounce for edited /src/b.txt, got {out:?}"
    );
}

#[test]
fn cas_reject_on_rename_from_sidecars_moved_back_file() {
    let sandbox = SyncSandbox::new();
    let v1 = b"v1-original";
    let v2_master = b"v2-from-master";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(v1), v1.to_vec());
    bodies.offer(hash_bytes(v2_master), v2_master.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let v1_meta = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1));
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            new: v1_meta,
            basis: None,
        })
        .unwrap();

    std::fs::rename(local.join("a.txt"), local.join("b.txt")).unwrap();
    slave
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/a.txt"),
                to: p("/src/b.txt"),
            },
        )
        .unwrap();

    // Master rejects on `from` because master updated /src/a.txt to v2_master.
    let v2_meta = FileMetadata::file(
        v2_master.len() as u64,
        MTIME + 1,
        0o100644,
        hash_bytes(v2_master),
    );
    slave
        .handle(ProtocolMessage::CasReject {
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            current: Some(v2_meta),
        })
        .unwrap();

    assert_eq!(std::fs::read(local.join("a.txt")).unwrap(), v2_master);
    assert!(!local.join("b.txt").exists());
    assert_eq!(slave.meta("src", &p("/src/b.txt")).unwrap(), None);
    let sidecar = conflict_sidecar_path(&local, &p("/src/a.txt"), &hash_bytes(v1));
    assert_eq!(
        std::fs::read(&sidecar).unwrap(),
        v1,
        "local file undone back to `from` must be sidecared before adopting winner"
    );
}

#[test]
fn cas_reject_on_rename_to_restores_from_and_adopts_winner_at_to() {
    let sandbox = SyncSandbox::new();
    let v1 = b"v1-moved";
    let winner_to = b"winner-at-destination";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(v1), v1.to_vec());
    bodies.offer(hash_bytes(winner_to), winner_to.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let v1_meta = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1));
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            new: v1_meta,
            basis: None,
        })
        .unwrap();

    std::fs::rename(local.join("a.txt"), local.join("b.txt")).unwrap();
    slave
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/a.txt"),
                to: p("/src/b.txt"),
            },
        )
        .unwrap();

    // Master rejects on `to` because /src/b.txt already exists on master.
    let winner_meta = FileMetadata::file(
        winner_to.len() as u64,
        MTIME + 1,
        0o100644,
        hash_bytes(winner_to),
    );
    slave
        .handle(ProtocolMessage::CasReject {
            checkout_id: "src".into(),
            path: p("/src/b.txt"),
            current: Some(winner_meta),
        })
        .unwrap();

    assert_eq!(std::fs::read(local.join("a.txt")).unwrap(), v1);
    assert_eq!(std::fs::read(local.join("b.txt")).unwrap(), winner_to);
    assert!(slave.meta("src", &p("/src/a.txt")).unwrap().is_some());
    assert_eq!(
        slave
            .meta("src", &p("/src/b.txt"))
            .unwrap()
            .unwrap()
            .content_hash,
        hash_bytes(winner_to)
    );
}

#[test]
fn incoming_rename_create_at_to_sidecars_existing_destination() {
    let sandbox = SyncSandbox::new();
    let local_to = b"local-file-at-to";
    let incoming = b"master-renamed-file";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(incoming), incoming.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    sandbox.tree(&local).file("to.txt", local_to);
    slave
        .note_local("src", LocalEvent::Changed(p("/src/to.txt")))
        .unwrap();

    let to_new = FileMetadata::file(incoming.len() as u64, MTIME, 0o100644, hash_bytes(incoming));
    slave
        .handle(ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/src/absent_from.txt"),
            to: p("/src/to.txt"),
            from_basis: file_node(&to_new),
            to_new,
        })
        .unwrap();

    assert_eq!(std::fs::read(local.join("to.txt")).unwrap(), incoming);
    let sidecar = conflict_sidecar_path(&local, &p("/src/to.txt"), &hash_bytes(local_to));
    assert_eq!(
        std::fs::read(&sidecar).unwrap(),
        local_to,
        "CreateAtTo must sidecar existing local destination before overwriting"
    );
}

#[test]
fn incoming_rename_with_diverged_from_pulls_master_bytes_instead_of_renaming_local_bytes() {
    let sandbox = SyncSandbox::new();
    let master_v1 = b"master-v1-bytes";
    let local_v2 = b"local-v2-diverg"; // same length as master_v1!
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(master_v1), master_v1.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let v1_meta = FileMetadata::file(
        master_v1.len() as u64,
        MTIME,
        0o100644,
        hash_bytes(master_v1),
    );
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/from.txt"),
            new: v1_meta.clone(),
            basis: None,
        })
        .unwrap();

    // User edits from.txt locally to local_v2.
    std::fs::write(local.join("from.txt"), local_v2).unwrap();
    slave
        .note_local("src", LocalEvent::Changed(p("/src/from.txt")))
        .unwrap();

    // Master renames v1 from /src/from.txt to /src/to.txt.
    slave
        .handle(ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/src/from.txt"),
            to: p("/src/to.txt"),
            from_basis: file_node(&v1_meta),
            to_new: v1_meta,
        })
        .unwrap();

    assert!(!local.join("from.txt").exists());
    assert_eq!(
        std::fs::read(local.join("to.txt")).unwrap(),
        master_v1,
        "destination must hold master's bytes, not diverged local bytes"
    );
    let sidecar = conflict_sidecar_path(&local, &p("/src/from.txt"), &hash_bytes(local_v2));
    assert_eq!(std::fs::read(&sidecar).unwrap(), local_v2);
}

#[test]
fn unreadable_file_on_watch_event_does_not_emit_delete() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    sandbox.tree(&local).file("secret.txt", b"top-secret");
    sandbox
        .tree(&local)
        .file("gated/inner.txt", b"inner-secret");
    slave.rescan("src").unwrap();
    for path in ["/src/secret.txt", "/src/gated/inner.txt"] {
        let m = slave.meta("src", &p(path)).unwrap().unwrap();
        slave
            .handle(ProtocolMessage::CasAccept {
                checkout_id: "src".into(),
                path: p(path),
                file_node: Some(file_node(&m)),
            })
            .unwrap();
    }

    // Case A: file modified then chmod 000 (hits PermissionDenied during hash_file).
    let secret_host = local.join("secret.txt");
    std::fs::write(&secret_host, b"top-secret-updated").unwrap();
    std::fs::set_permissions(&secret_host, std::fs::Permissions::from_mode(0o000)).unwrap();
    let changed_out = slave.note_local("src", LocalEvent::Changed(p("/src/secret.txt")));
    std::fs::set_permissions(&secret_host, std::fs::Permissions::from_mode(0o644)).unwrap();
    let changed_out = changed_out.unwrap();
    assert!(
        !changed_out
            .iter()
            .any(|msg| matches!(msg, ProtocolMessage::Delete { .. })),
        "PermissionDenied during hash must not emit Delete, got {changed_out:?}"
    );
    assert!(slave.meta("src", &p("/src/secret.txt")).unwrap().is_some());

    // Case B: parent dir chmod 000 (hits PermissionDenied during symlink_metadata).
    let gated_dir = local.join("gated");
    std::fs::set_permissions(&gated_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let dir_changed = slave.note_local("src", LocalEvent::Changed(p("/src/gated/inner.txt")));
    let dir_meta = slave.note_local("src", LocalEvent::Metadata(p("/src/gated/inner.txt")));
    std::fs::set_permissions(&gated_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let dir_changed = dir_changed.unwrap();
    let dir_meta = dir_meta.unwrap();
    assert!(
        !dir_changed
            .iter()
            .any(|msg| matches!(msg, ProtocolMessage::Delete { .. })),
        "PermissionDenied on Changed must not emit Delete, got {dir_changed:?}"
    );
    assert!(
        !dir_meta
            .iter()
            .any(|msg| matches!(msg, ProtocolMessage::Delete { .. })),
        "PermissionDenied on Metadata must not emit Delete, got {dir_meta:?}"
    );
    assert!(
        slave
            .meta("src", &p("/src/gated/inner.txt"))
            .unwrap()
            .is_some()
    );
}

#[test]
fn incoming_announce_sidecars_unindexed_local_edit() {
    let sandbox = SyncSandbox::new();
    let v1 = b"v1-synced";
    let v2 = b"v2-unindexed-debounce-edit";
    let v3 = b"v3-from-master";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(v1), v1.to_vec());
    bodies.offer(hash_bytes(v3), v3.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let v1_meta = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1));
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/doc.txt"),
            new: v1_meta.clone(),
            basis: None,
        })
        .unwrap();

    // Local edit on disk before watcher debounce fires (index still holds v1).
    std::fs::write(local.join("doc.txt"), v2).unwrap();

    let v3_meta = FileMetadata::file(v3.len() as u64, MTIME + 1, 0o100644, hash_bytes(v3));
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/doc.txt"),
            new: v3_meta,
            basis: Some(file_node(&v1_meta)),
        })
        .unwrap();

    assert_eq!(std::fs::read(local.join("doc.txt")).unwrap(), v3);
    let sidecar = conflict_sidecar_path(&local, &p("/src/doc.txt"), &hash_bytes(v2));
    assert_eq!(
        std::fs::read(&sidecar).unwrap(),
        v2,
        "unindexed local edit must be sidecared before incoming announce overwrites it"
    );
}

#[test]
fn incoming_announce_sidecars_unindexed_local_create() {
    let sandbox = SyncSandbox::new();
    let local_new = b"local-unindexed-new-file";
    let master_new = b"master-new-file";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(master_new), master_new.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    // User creates file on disk, not yet indexed.
    std::fs::write(local.join("new.txt"), local_new).unwrap();
    assert_eq!(slave.meta("src", &p("/src/new.txt")).unwrap(), None);

    let master_meta = FileMetadata::file(
        master_new.len() as u64,
        MTIME,
        0o100644,
        hash_bytes(master_new),
    );
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/new.txt"),
            new: master_meta,
            basis: None,
        })
        .unwrap();

    assert_eq!(std::fs::read(local.join("new.txt")).unwrap(), master_new);
    let sidecar = conflict_sidecar_path(&local, &p("/src/new.txt"), &hash_bytes(local_new));
    assert_eq!(
        std::fs::read(&sidecar).unwrap(),
        local_new,
        "unindexed local create must be sidecared before incoming announce overwrites it"
    );
}

#[test]
fn incoming_delete_sidecars_unindexed_local_edit() {
    let sandbox = SyncSandbox::new();
    let v1 = b"v1-synced";
    let v2 = b"v2-unindexed-local-edit";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(v1), v1.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let v1_meta = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, hash_bytes(v1));
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/doc.txt"),
            new: v1_meta.clone(),
            basis: None,
        })
        .unwrap();

    // Edit on disk before watcher indexes it.
    std::fs::write(local.join("doc.txt"), v2).unwrap();

    slave
        .handle(ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: p("/src/doc.txt"),
            basis: file_node(&v1_meta),
        })
        .unwrap();

    assert!(!local.join("doc.txt").exists());
    let sidecar = conflict_sidecar_path(&local, &p("/src/doc.txt"), &hash_bytes(v2));
    assert_eq!(
        std::fs::read(&sidecar).unwrap(),
        v2,
        "unindexed local edit must be sidecared before incoming delete removes it"
    );
}

#[test]
fn mid_bulk_pull_local_edit_is_sidecared_before_overwrite() {
    use arborsync_core::protocol::{BulkEncoding, BulkHeader};
    use arborsync_core::slave::WholeFileLater;

    let sandbox = SyncSandbox::new();
    let local = sandbox.add_checkout("dev-alice", "src");
    let cfg_path = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&MASTER)],
    );
    let cfg = LoadedSlave::load(&cfg_path).unwrap();
    let mut slave = Slave::open(cfg, mem_store(), WholeFileLater).unwrap();
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let v1 = b"v1-synced";
    let v2 = b"v2-edited-during-bulk-download";
    let v3 = b"v3-downloaded-from-master";
    std::fs::write(local.join("doc.txt"), v1).unwrap();
    slave.rescan("src").unwrap();
    let v1_meta = slave.meta("src", &p("/src/doc.txt")).unwrap().unwrap();
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/doc.txt"),
            file_node: Some(file_node(&v1_meta)),
        })
        .unwrap();

    let v3_meta = FileMetadata::file(v3.len() as u64, MTIME + 1, 0o100644, hash_bytes(v3));
    match slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/doc.txt"),
            new: v3_meta,
            basis: Some(file_node(&v1_meta)),
        })
        .unwrap()
    {
        Reply::Send(msgs) if matches!(&msgs[..], [ProtocolMessage::SignatureRequest { .. }]) => {}
        other => panic!("expected SignatureRequest, got {other:?}"),
    }

    // While bulk transfer is in flight, user edits doc.txt locally.
    std::fs::write(local.join("doc.txt"), v2).unwrap();

    slave
        .apply_bulk(
            BulkHeader {
                path: p("/src/doc.txt"),
                checkout_id: "src".into(),
                want_hash: hash_bytes(v3),
                encoding: BulkEncoding::Whole,
                size: v3.len() as u64,
            },
            v3,
        )
        .unwrap();

    assert_eq!(std::fs::read(local.join("doc.txt")).unwrap(), v3);
    let sidecar = conflict_sidecar_path(&local, &p("/src/doc.txt"), &hash_bytes(v2));
    assert_eq!(
        std::fs::read(&sidecar).unwrap(),
        v2,
        "local edit made during bulk pull must be sidecared before apply"
    );
}

#[test]
fn deleting_checkout_central_preserves_checkout_dir_and_conflicts_sidecars() {
    let sandbox = SyncSandbox::new();
    let synced = b"synced-file";
    let unsynced = b"unsynced-local-file";
    let mut bodies = MemoryContent::new();
    bodies.offer(hash_bytes(synced), synced.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/hello.txt"),
            new: FileMetadata::file(synced.len() as u64, MTIME, 0o100644, hash_bytes(synced)),
            basis: None,
        })
        .unwrap();
    sandbox.tree(&local).file("unsynced.txt", unsynced);
    slave
        .note_local("src", LocalEvent::Changed(p("/src/unsynced.txt")))
        .unwrap();

    // Existing historical conflict sidecar inside checkout's .arborsync-conflicts.
    let prior_sidecar = local
        .join(RESERVED_CONFLICTS)
        .join("src/older.txt--0123456789abcdef");
    std::fs::create_dir_all(prior_sidecar.parent().unwrap()).unwrap();
    std::fs::write(&prior_sidecar, b"historical-conflict").unwrap();

    let src_meta = slave
        .meta("src", &p("/src"))
        .unwrap()
        .expect("/src indexed");
    slave
        .handle(ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: p("/src"),
            basis: file_node(&src_meta),
        })
        .unwrap();

    assert!(
        local.is_dir(),
        "checkout root directory must remain on disk"
    );
    assert!(!local.join("hello.txt").exists());
    assert!(!local.join("unsynced.txt").exists());
    assert_eq!(
        std::fs::read(&prior_sidecar).unwrap(),
        b"historical-conflict",
        "pre-existing conflict sidecars must not be deleted"
    );
    let new_sidecar = conflict_sidecar_path(&local, &p("/src/unsynced.txt"), &hash_bytes(unsynced));
    assert_eq!(
        std::fs::read(&new_sidecar).unwrap(),
        unsynced,
        "unsynced file under deleted checkout root must stay sidecared"
    );
}

#[test]
fn apply_meta_updates_regular_file_in_place_preserving_inode_and_suppresses_echo() {
    use std::os::unix::fs::MetadataExt;

    let sandbox = SyncSandbox::new();
    let payload = b"large-file-payload-stays-in-place";
    let hash = hash_bytes(payload);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, payload.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let v1 = FileMetadata::file(payload.len() as u64, MTIME, 0o100644, hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/data.bin"),
            new: v1,
            basis: None,
        })
        .unwrap();

    let host = local.join("data.bin");
    let orig_ino = std::fs::symlink_metadata(&host).unwrap().ino();

    // Send an ApplyMetaOnly announce (mismatched basis=None, same content_hash, new mode & mtime).
    let new_mtime = MTIME + 5_000_000_000;
    let v2 = FileMetadata::file(payload.len() as u64, new_mtime, 0o100755, hash);
    let reply = slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/data.bin"),
            new: v2.clone(),
            basis: None,
        })
        .unwrap();
    match reply {
        Reply::Send(msgs) => assert!(
            msgs.is_empty(),
            "ApplyMetaOnly should not pull bytes: {msgs:?}"
        ),
        other => panic!("expected empty Reply::Send, got {other:?}"),
    }

    let md = std::fs::symlink_metadata(&host).unwrap();
    assert_eq!(
        md.ino(),
        orig_ino,
        "apply_meta must update regular file in place without replacing inode"
    );
    assert_eq!(md.mode() & 0o7777, 0o755);
    assert_eq!(md.mtime() * 1_000_000_000 + md.mtime_nsec(), new_mtime);
    assert_eq!(std::fs::read(&host).unwrap(), payload);
    assert_eq!(
        slave.meta("src", &p("/src/data.bin")).unwrap(),
        Some(v2.clone())
    );
    assert_eq!(
        slave.last_synced("src", &p("/src/data.bin")).unwrap(),
        Some(file_node(&v2))
    );

    // Watcher metadata echo must be suppressed without re-announcing.
    assert!(
        slave
            .note_local("src", LocalEvent::Metadata(p("/src/data.bin")))
            .unwrap()
            .is_empty()
    );
    assert!(
        slave
            .note_local("src", LocalEvent::Changed(p("/src/data.bin")))
            .unwrap()
            .is_empty()
    );

    // Symlink ApplyMetaOnly updates symlink mtime without following target.
    let link_bytes = b"target.txt";
    let link_hash = hash_bytes(link_bytes);
    let mut bodies2 = MemoryContent::new();
    bodies2.offer(link_hash, link_bytes.to_vec());
    let mut slave2 = alice_slave(&sandbox, bodies2);
    let local2 = slave2.checkout_local("src").unwrap().to_path_buf();
    let target = local2.join("target.txt");
    std::fs::write(&target, b"target").unwrap();
    let fixed_target_mtime = filetime::FileTime::from_unix_time(1_600_000_000, 0);
    filetime::set_file_mtime(&target, fixed_target_mtime).unwrap();
    let target_mtime_before = std::fs::symlink_metadata(&target).unwrap().mtime();
    assert_eq!(target_mtime_before, 1_600_000_000);
    let link_v1 = FileMetadata::symlink(link_bytes.len() as u64, MTIME, 0o120777, link_hash);
    slave2
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/alias"),
            new: link_v1,
            basis: None,
        })
        .unwrap();
    let link_v2 = FileMetadata::symlink(link_bytes.len() as u64, new_mtime, 0o120777, link_hash);
    slave2
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/alias"),
            new: link_v2.clone(),
            basis: None,
        })
        .unwrap();
    let link_md = std::fs::symlink_metadata(local2.join("alias")).unwrap();
    assert!(link_md.file_type().is_symlink());
    assert_eq!(
        link_md.mtime() * 1_000_000_000 + link_md.mtime_nsec(),
        new_mtime
    );
    assert_eq!(
        std::fs::symlink_metadata(&target).unwrap().mtime(),
        target_mtime_before
    );
    assert_eq!(
        slave2.last_synced("src", &p("/src/alias")).unwrap(),
        Some(file_node(&link_v2))
    );
}

#[test]
fn directory_rename_remaps_descendants_and_last_synced_without_rehashing() {
    use arborsync_core::merkle::{DirChild, dir_node};
    use arborsync_core::path::EntryName;
    use arborsync_core::storage::CheckoutId;

    let sandbox = SyncSandbox::new();
    let child_bytes = b"nested-synced-file";
    let child_hash = hash_bytes(child_bytes);
    let mut bodies = MemoryContent::new();
    bodies.offer(child_hash, child_bytes.to_vec());

    let local = sandbox.add_checkout("dev-alice", "src");
    let cfg_path = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "src".into(),
            central: "/src".into(),
            local: local.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&MASTER)],
    );
    let store = mem_store();
    let ck = CheckoutId::new("src");
    let mut slave =
        Slave::open(LoadedSlave::load(&cfg_path).unwrap(), store.clone(), bodies).unwrap();

    let dir_meta = FileMetadata::directory(MTIME, 0o040755);
    let nested_meta = FileMetadata::directory(MTIME, 0o040755);
    let child_meta = FileMetadata::file(child_bytes.len() as u64, MTIME, 0o100644, child_hash);
    for (path, meta) in [
        ("/src/dir", dir_meta.clone()),
        ("/src/dir/nested", nested_meta.clone()),
        ("/src/dir/nested/file.txt", child_meta.clone()),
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

    // Make child unreadable so any attempt to re-hash from disk during rename would fail/skip it.
    let child_host = local.join("dir/nested/file.txt");
    std::fs::set_permissions(&child_host, std::fs::Permissions::from_mode(0o000)).unwrap();

    // 1. Incoming remote directory rename: /src/dir -> /src/moved
    slave
        .handle(ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/src/dir"),
            to: p("/src/moved"),
            from_basis: file_node(&dir_meta),
            to_new: dir_meta.clone(),
        })
        .unwrap();

    assert_eq!(slave.meta("src", &p("/src/dir")).unwrap(), None);
    assert_eq!(slave.meta("src", &p("/src/dir/nested")).unwrap(), None);
    assert_eq!(
        slave.meta("src", &p("/src/dir/nested/file.txt")).unwrap(),
        None
    );
    assert_eq!(slave.last_synced("src", &p("/src/dir")).unwrap(), None);
    assert_eq!(
        slave.last_synced("src", &p("/src/dir/nested")).unwrap(),
        None
    );
    assert_eq!(
        slave
            .last_synced("src", &p("/src/dir/nested/file.txt"))
            .unwrap(),
        None
    );

    assert_eq!(
        slave.meta("src", &p("/src/moved")).unwrap(),
        Some(dir_meta.clone())
    );
    assert_eq!(
        slave.meta("src", &p("/src/moved/nested")).unwrap(),
        Some(nested_meta.clone())
    );
    assert_eq!(
        slave.meta("src", &p("/src/moved/nested/file.txt")).unwrap(),
        Some(child_meta.clone())
    );
    assert_eq!(
        slave
            .last_synced("src", &p("/src/moved/nested/file.txt"))
            .unwrap(),
        Some(file_node(&child_meta))
    );
    let expected_nested_node = dir_node(&[DirChild::File {
        name: EntryName::parse("file.txt").unwrap(),
        node: file_node(&child_meta),
    }]);
    let expected_dir_node = dir_node(&[DirChild::Directory {
        name: EntryName::parse("nested").unwrap(),
        node: expected_nested_node,
    }]);
    assert_eq!(store.get_dir_node(&ck, &p("/src/dir")).unwrap(), None);
    assert_eq!(
        store.get_dir_node(&ck, &p("/src/dir/nested")).unwrap(),
        None
    );
    assert_eq!(
        store.get_dir_node(&ck, &p("/src/moved/nested")).unwrap(),
        Some(expected_nested_node)
    );
    assert_eq!(
        store.get_dir_node(&ck, &p("/src/moved")).unwrap(),
        Some(expected_dir_node)
    );

    // 2. Local directory rename: /src/moved -> /src/local_moved
    std::fs::rename(local.join("moved"), local.join("local_moved")).unwrap();
    let out = slave
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/moved"),
                to: p("/src/local_moved"),
            },
        )
        .unwrap();
    assert!(
        matches!(&out[..], [ProtocolMessage::Rename { from, to, .. }] if from == &p("/src/moved") && to == &p("/src/local_moved")),
        "expected single Rename message, got {out:?}"
    );
    // Descendant last_synced moved immediately (no orphan at /src/moved/...), while /src/moved keeps its own until CasAccept.
    assert_eq!(
        slave
            .last_synced("src", &p("/src/moved/nested/file.txt"))
            .unwrap(),
        None
    );
    assert_eq!(
        slave
            .last_synced("src", &p("/src/local_moved/nested/file.txt"))
            .unwrap(),
        Some(file_node(&child_meta))
    );
    assert_eq!(
        slave
            .meta("src", &p("/src/local_moved/nested/file.txt"))
            .unwrap(),
        Some(child_meta.clone())
    );
    assert_eq!(store.get_dir_node(&ck, &p("/src/moved")).unwrap(), None);
    assert_eq!(
        store.get_dir_node(&ck, &p("/src/local_moved")).unwrap(),
        Some(expected_dir_node)
    );

    // 3. CasReject on `to` undoes the directory rename back to /src/moved, restoring descendants and last_synced.
    let winner_meta = FileMetadata::directory(MTIME + 1, 0o040755);
    slave
        .handle(ProtocolMessage::CasReject {
            checkout_id: "src".into(),
            path: p("/src/local_moved"),
            current: Some(winner_meta),
        })
        .unwrap();
    assert_eq!(
        slave.meta("src", &p("/src/moved/nested/file.txt")).unwrap(),
        Some(child_meta.clone())
    );
    assert_eq!(
        slave
            .last_synced("src", &p("/src/moved/nested/file.txt"))
            .unwrap(),
        Some(file_node(&child_meta))
    );
    assert_eq!(
        slave
            .last_synced("src", &p("/src/local_moved/nested/file.txt"))
            .unwrap(),
        None
    );
    assert_eq!(
        store.get_dir_node(&ck, &p("/src/moved")).unwrap(),
        Some(expected_dir_node)
    );

    let _ = std::fs::set_permissions(
        local.join("moved/nested/file.txt"),
        std::fs::Permissions::from_mode(0o644),
    );
}

#[test]
fn slave_on_rename_rejects_self_descendant_and_checks_live_meta_and_can_move_local() {
    let sandbox = SyncSandbox::new();
    let v1 = b"version-one";
    let v2 = b"version-two-from-master";
    let h1 = hash_bytes(v1);
    let h2 = hash_bytes(v2);
    let mut bodies = MemoryContent::new();
    bodies.offer(h1, v1.to_vec());
    bodies.offer(h2, v2.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    // 1. Self-descendant rename must be rejected with invalid_rename.
    let dir_meta = FileMetadata::directory(MTIME, 0o040755);
    match slave
        .handle(ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/src/dir"),
            to: p("/src/dir/sub"),
            from_basis: file_node(&dir_meta),
            to_new: dir_meta,
        })
        .unwrap()
    {
        Reply::Send(msgs) => match &msgs[..] {
            [ProtocolMessage::Error { code, .. }] => assert_eq!(code, "invalid_rename"),
            other => panic!("expected invalid_rename error, got {other:?}"),
        },
        other => panic!("expected Send(invalid_rename), got {other:?}"),
    }

    // 2. Apply arm with `last_synced == from_local` (v1) while master renamed v2 -> to:
    //    can_move_local is false, so slave must remove `from` and install v2 (not rename v1 bytes!).
    let m1 = FileMetadata::file(v1.len() as u64, MTIME, 0o100644, h1);
    let m2 = FileMetadata::file(v2.len() as u64, MTIME + 1, 0o100644, h2);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/a.txt"),
            new: m1.clone(),
            basis: None,
        })
        .unwrap();
    slave
        .handle(ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/src/a.txt"),
            to: p("/src/b.txt"),
            from_basis: file_node(&m2),
            to_new: m2.clone(),
        })
        .unwrap();
    assert!(!local.join("a.txt").exists());
    assert_eq!(std::fs::read(local.join("b.txt")).unwrap(), v2);
    assert_eq!(slave.meta("src", &p("/src/b.txt")).unwrap(), Some(m2));

    // 3. Unindexed local edit on `from` before Rename arrives:
    //    `live_meta` detects the edit, sidecars it, removes `from`, and applies master's `to_new`.
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/c.txt"),
            new: m1.clone(),
            basis: None,
        })
        .unwrap();
    let local_edit = b"unindexed-local-edit";
    std::fs::write(local.join("c.txt"), local_edit).unwrap();
    slave
        .handle(ProtocolMessage::Rename {
            checkout_id: "src".into(),
            from: p("/src/c.txt"),
            to: p("/src/d.txt"),
            from_basis: file_node(&m1),
            to_new: m1.clone(),
        })
        .unwrap();
    assert!(!local.join("c.txt").exists());
    assert_eq!(std::fs::read(local.join("d.txt")).unwrap(), v1);
    let sidecar = conflict_sidecar_path(&local, &p("/src/c.txt"), &hash_bytes(local_edit));
    assert_eq!(
        std::fs::read(&sidecar).unwrap(),
        local_edit,
        "unindexed local edit on `from` must be sidecared instead of silently renamed"
    );
}

#[test]
fn cas_reject_on_rename_from_with_failed_undo_targets_from_not_to() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("locked/old.txt", b"loser");
    let created = slave
        .note_local("src", LocalEvent::Changed(p("/src/locked/old.txt")))
        .unwrap();
    let ProtocolMessage::FileAnnounce { new, .. } = &created[0] else {
        panic!("expected FileAnnounce, got {created:?}");
    };
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/locked/old.txt"),
            file_node: Some(file_node(new)),
        })
        .unwrap();

    std::fs::rename(local.join("locked/old.txt"), local.join("new.txt")).unwrap();
    slave
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/locked/old.txt"),
                to: p("/src/new.txt"),
            },
        )
        .unwrap();
    std::fs::set_permissions(local.join("locked"), std::fs::Permissions::from_mode(0o555)).unwrap();

    let winner = FileMetadata::file(6, MTIME + 5, 0o100644, hash_bytes(b"winner"));
    let reply = slave
        .handle(ProtocolMessage::CasReject {
            checkout_id: "src".into(),
            path: p("/src/locked/old.txt"),
            current: Some(winner.clone()),
        })
        .unwrap();
    std::fs::set_permissions(local.join("locked"), std::fs::Permissions::from_mode(0o755)).unwrap();

    // `to` must be sidecared and cleared, and the winner pull must target `from` (NOT `to`).
    assert!(!local.join("new.txt").exists());
    let sidecar = conflict_sidecar_path(&local, &p("/src/new.txt"), &hash_bytes(b"loser"));
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"loser");
    match reply {
        Reply::Send(msgs) => match &msgs[..] {
            [
                ProtocolMessage::SignatureRequest {
                    path, want_hash, ..
                },
            ] => {
                assert_eq!(path, &p("/src/locked/old.txt"));
                assert_eq!(*want_hash, winner.content_hash);
            }
            other => panic!("expected SignatureRequest for `from`, got {other:?}"),
        },
        other => panic!("expected Reply::Send, got {other:?}"),
    }
}

#[test]
fn slave_note_removed_does_not_swallow_genuine_delete_while_inflight_armed() {
    let sandbox = SyncSandbox::new();
    let payload = b"freshly-applied";
    let hash = hash_bytes(payload);
    let mut bodies = MemoryContent::new();
    bodies.offer(hash, payload.to_vec());
    let mut slave = alice_slave(&sandbox, bodies);
    let local = slave.checkout_local("src").unwrap().to_path_buf();

    let meta = FileMetadata::file(payload.len() as u64, MTIME, 0o100644, hash);
    slave
        .handle(ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/fresh.txt"),
            new: meta.clone(),
            basis: None,
        })
        .unwrap();

    // Immediately delete the file while inflight is still armed.
    std::fs::remove_file(local.join("fresh.txt")).unwrap();
    let out = slave
        .note_local("src", LocalEvent::Removed(p("/src/fresh.txt")))
        .unwrap();
    assert!(
        matches!(&out[..], [ProtocolMessage::Delete { path, basis, .. }]
            if path == &p("/src/fresh.txt") && *basis == file_node(&meta)),
        "genuine delete after apply must emit Delete instead of being swallowed by inflight: {out:?}"
    );
    assert_eq!(slave.meta("src", &p("/src/fresh.txt")).unwrap(), None);
}

#[test]
fn slave_hash_outcome_absent_does_not_delete_concurrently_recreated_file() {
    use arborsync_core::hashing::{HashDone, HashKey, HashOutcome};

    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("f.txt", b"v1");
    let _ = slave
        .note_local("src", LocalEvent::Changed(p("/src/f.txt")))
        .unwrap();
    let v1_meta = slave.meta("src", &p("/src/f.txt")).unwrap().unwrap();
    slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/f.txt"),
            file_node: Some(file_node(&v1_meta)),
        })
        .unwrap();

    // Recreate file with new content before stale HashOutcome::Absent arrives.
    std::fs::write(local.join("f.txt"), b"v2-recreated").unwrap();
    let out = slave
        .commit_hashed(HashDone {
            key: HashKey::Checkout {
                id: "src".into(),
                path: p("/src/f.txt"),
            },
            previous: Some(v1_meta),
            outcome: HashOutcome::Absent,
        })
        .unwrap();
    assert!(
        !out.iter()
            .any(|msg| matches!(msg, ProtocolMessage::Delete { .. })),
        "must not emit Delete when file is still present on disk: {out:?}"
    );
    let follow = slave.drain_hashes().unwrap();
    assert!(follow.iter().any(|msg| matches!(
        msg,
        ProtocolMessage::FileAnnounce { path, new, .. }
            if path == &p("/src/f.txt") && new.content_hash == hash_bytes(b"v2-recreated")
    )));
}

#[test]
fn hot_removed_checkout_does_not_abort_in_flight_hash_batch_handle_or_bulk() {
    use arborsync_core::protocol::{BulkEncoding, BulkHeader};

    let sandbox = SyncSandbox::new();
    let src_dir = sandbox.add_checkout("dev-alice", "src");
    let docs_dir = sandbox.add_checkout("dev-alice", "docs");
    let cfg_path = sandbox.write_slave_config(
        "dev-alice",
        vec![
            CheckoutConfig {
                id: "src".into(),
                central: "/src".into(),
                local: src_dir.to_string_lossy().into_owned(),
            },
            CheckoutConfig {
                id: "docs".into(),
                central: "/docs".into(),
                local: docs_dir.to_string_lossy().into_owned(),
            },
        ],
        vec![format_hex_key(&MASTER)],
    );
    let mut slave = Slave::open(
        LoadedSlave::load(&cfg_path).unwrap(),
        mem_store(),
        MemoryContent::new(),
    )
    .unwrap();

    sandbox.tree(&src_dir).file("a.txt", b"from-src");
    sandbox.tree(&docs_dir).file("b.txt", b"from-docs");
    let mut needs = slave
        .plan_local("src", LocalEvent::Changed(p("/src/a.txt")))
        .unwrap()
        .hash;
    needs.extend(
        slave
            .plan_local("docs", LocalEvent::Changed(p("/docs/b.txt")))
            .unwrap()
            .hash,
    );
    assert_eq!(needs.len(), 2);

    // Hot-remove `src` via reload while hashes for both checkouts are in flight.
    let next_cfg = sandbox.write_slave_config(
        "dev-alice",
        vec![CheckoutConfig {
            id: "docs".into(),
            central: "/docs".into(),
            local: docs_dir.to_string_lossy().into_owned(),
        }],
        vec![format_hex_key(&MASTER)],
    );
    let plan = slave.reload(LoadedSlave::load(&next_cfg).unwrap()).unwrap();
    assert_eq!(plan.removed, vec!["src".to_string()]);

    // Committing the mixed batch must skip `src` and still commit `docs`.
    let dones: Vec<_> = needs.into_iter().map(|n| n.run()).collect();
    let out = slave.commit_hashed_batch(dones).unwrap();
    assert!(matches!(
        &out[..],
        [ProtocolMessage::FileAnnounce { checkout_id, path, .. }]
            if checkout_id == "docs" && path == &p("/docs/b.txt")
    ));

    // Late inbound wire messages and bulk for the removed checkout are silently ignored.
    let stale_meta = FileMetadata::file(4, MTIME, 0o100644, hash_bytes(b"late"));
    for msg in [
        ProtocolMessage::FileAnnounce {
            checkout_id: "src".into(),
            path: p("/src/late.txt"),
            new: stale_meta.clone(),
            basis: None,
        },
        ProtocolMessage::Delete {
            checkout_id: "src".into(),
            path: p("/src/late.txt"),
            basis: file_node(&stale_meta),
        },
        ProtocolMessage::RootAck {
            checkout_id: "src".into(),
            path: p("/src"),
            matched: true,
            master_root: arborsync_core::merkle::empty_dir_node().into(),
        },
    ] {
        match slave.handle(msg).unwrap() {
            Reply::Send(msgs) => assert!(msgs.is_empty()),
            other => panic!("expected empty Reply::Send for removed checkout, got {other:?}"),
        }
    }
    match slave
        .apply_bulk(
            BulkHeader {
                checkout_id: "src".into(),
                path: p("/src/late.txt"),
                want_hash: stale_meta.content_hash,
                encoding: BulkEncoding::Whole,
                size: 4,
            },
            b"late",
        )
        .unwrap()
    {
        Reply::Send(msgs) => assert!(msgs.is_empty()),
        other => panic!("expected empty Reply::Send for removed checkout bulk, got {other:?}"),
    }
}

#[test]
fn commit_hashed_batch_deduplicates_identical_concurrent_hashes() {
    use arborsync_core::hashing::{HashDone, HashKey, HashOutcome};

    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).file("dup.txt", b"payload");
    let found = FileMetadata::file(7, MTIME, 0o100644, hash_bytes(b"payload"));
    let make_done = || HashDone {
        key: HashKey::Checkout {
            id: "src".into(),
            path: p("/src/dup.txt"),
        },
        previous: None,
        outcome: HashOutcome::File(found.clone()),
    };

    let out = slave
        .commit_hashed_batch([make_done(), make_done()])
        .unwrap();
    assert_eq!(
        out.len(),
        1,
        "duplicate HashDone in one batch must emit only one FileAnnounce: {out:?}"
    );
    assert!(matches!(
        &out[0],
        ProtocolMessage::FileAnnounce { path, new, .. } if path == &p("/src/dup.txt") && new == &found
    ));
}

#[test]
fn mkdir_nested_in_same_window_defers_duplicate_dir_announce_until_cas_accept() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.checkout_local("src").unwrap().to_path_buf();
    sandbox.tree(&local).mkdir("a/b");

    let first = slave
        .note_local("src", LocalEvent::Changed(p("/src/a")))
        .unwrap();
    let first_b = first
        .iter()
        .find_map(|msg| match msg {
            ProtocolMessage::FileAnnounce {
                path, new, basis, ..
            } if path == &p("/src/a/b") => Some((new.clone(), *basis)),
            _ => None,
        })
        .expect("parent walk should announce /src/a/b");
    assert_eq!(first_b.1, None);

    let dup = slave
        .note_local("src", LocalEvent::Changed(p("/src/a/b")))
        .unwrap();
    assert!(
        dup.is_empty(),
        "duplicate dir event while FileAnnounce is in flight must defer: {dup:?}"
    );

    sandbox
        .tree(&local)
        .set_mtime_ns("a/b", first_b.0.mtime_ns + 5_000_000_000);
    let bump = slave
        .note_local("src", LocalEvent::Changed(p("/src/a/b")))
        .unwrap();
    assert!(bump.is_empty());

    let first_b_node = file_node(&first_b.0);
    let follow = match slave
        .handle(ProtocolMessage::CasAccept {
            checkout_id: "src".into(),
            path: p("/src/a/b"),
            file_node: Some(first_b_node),
        })
        .unwrap()
    {
        Reply::Send(msgs) => msgs,
        other => panic!("expected Reply::Send, got {other:?}"),
    };
    assert!(
        matches!(
            &follow[..],
            [ProtocolMessage::FileAnnounce { path, new, basis, .. }]
                if path == &p("/src/a/b")
                    && *basis == Some(first_b_node)
                    && new.mtime_ns == first_b.0.mtime_ns + 5_000_000_000
        ),
        "expected follow-up dir FileAnnounce with accepted basis, got {follow:?}"
    );
}
