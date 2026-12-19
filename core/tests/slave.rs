use std::os::unix::fs::{MetadataExt, PermissionsExt};

use arborsync_core::LoadedSlave;
use arborsync_core::LocalEvent;
use arborsync_core::config::ReloadError;
use arborsync_core::hash::ContentHash;
use arborsync_core::hashing::{HashDone, HashKey, HashOutcome, HashPlan};
use arborsync_core::merkle::{dir_node, empty_dir_node, file_node};
use arborsync_core::meta::{EntryKind, FileMetadata, hash_bytes};
use arborsync_core::path::{RESERVED_CONFLICTS, conflict_sidecar_path};
use arborsync_core::protocol::{
    ProtocolMessage, TransferFailure, TransferOutcome, TransferResult,
};
use arborsync_core::slave::{
    DeleteAction, ReplicaAction, Reply, Slave, SlaveError, decide_incoming,
    decide_master_won_delete,
};
use arborsync_core::storage::CheckoutId;
use arborsync_core::cdc::FastCdc;
use arborsync_core::test_support::{
    MASTER_PIN as MASTER, MTIME, MemoryContent, SyncSandbox, alice_slave, announce, backup_slave,
    bulk_chunks_for_bytes, cas_accept, cas_reject, delete_msg, dir_child_dir, dir_file, dir_meta,
    dir_meta_at, fake_file, file_meta, file_meta_at, mem_store, msg_transfer_id, p, rename_msg,
    root_ack, symlink_meta,
};

fn assert_sidecar(local: &std::path::Path, path: &str, expected: &[u8]) {
    let sc = conflict_sidecar_path(local, &p(path), &hash_bytes(expected));
    assert_eq!(std::fs::read(&sc).unwrap(), expected);
}

#[test]
fn incoming_announce_follows_the_replica_table() {
    let (live, incoming) = (fake_file(1), fake_file(2));
    assert_eq!(decide_incoming(None, None, &incoming), ReplicaAction::Apply);
    assert_eq!(decide_incoming(Some(&live), Some(file_node(&live)), &incoming), ReplicaAction::Apply);
    assert_eq!(decide_incoming(Some(&live), None, &live), ReplicaAction::NoopRefresh);
    assert_eq!(decide_incoming(Some(&live), None, &incoming), ReplicaAction::SidecarThenApply);
    assert_eq!(decide_incoming(Some(&live), None, &live.clone().with_mode(0o100755)), ReplicaAction::ApplyMetaOnly);

    let hash = ContentHash::from_bytes([7; 32]);
    let as_file = FileMetadata::file(3, MTIME, 0o100644, hash);
    let as_link = FileMetadata::symlink(3, MTIME, 0o120777, hash);
    assert_eq!(decide_incoming(Some(&as_file), None, &as_link), ReplicaAction::SidecarThenApply);
}

#[test]
fn master_won_delete_sidecars_divergent_content() {
    let live = fake_file(1);
    assert_eq!(decide_master_won_delete(None, file_node(&live), None, None), DeleteAction::AlreadyGone);
    assert_eq!(decide_master_won_delete(Some(&live), file_node(&live), None, None), DeleteAction::Remove);
    assert_eq!(decide_master_won_delete(Some(&live), file_node(&fake_file(9)), Some(file_node(&live)), None), DeleteAction::Remove);
    assert_eq!(decide_master_won_delete(Some(&live), file_node(&fake_file(9)), Some(file_node(&fake_file(8))), None), DeleteAction::SidecarThenRemove);
    let chmodded = live.clone().with_mode(0o100755);
    assert_eq!(
        decide_master_won_delete(Some(&chmodded), file_node(&live), Some(file_node(&live)), Some(live.content_hash())),
        DeleteAction::Remove
    );
}

#[test]
fn pin_miss_hangs_up_before_subscribe() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    assert!(matches!(slave.pin_check([0; 32]), Err(Reply::Hangup { reason }) if reason == "master pin miss"));
    slave.pin_check(MASTER).unwrap();
    match slave.subscribe() {
        ProtocolMessage::Subscribe { slave_id, checkouts } => {
            assert_eq!(slave_id, "dev-alice");
            assert_eq!(checkouts.len(), 1);
            assert_eq!((checkouts[0].id.as_str(), &checkouts[0].central), ("src", &p("/src")));
        }
        other => panic!("expected Subscribe, got {other:?}"),
    }
}

#[test]
fn local_edit_announces_without_moving_last_synced() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file("hello.txt", b"typed");

    let out = slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    let out = slave.settle_offers(out);
    let id = match &out[..] {
        [ProtocolMessage::FileAnnounce { transfer_id, checkout_id, path, new, basis: None, .. }]
            if checkout_id == "src" && path == &p("/src/hello.txt") && new.content_hash() == hash_bytes(b"typed") =>
        {
            *transfer_id
        }
        other => panic!("expected FileAnnounce, got {other:?}"),
    };
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), None);

    let node = file_node(&slave.meta("src", &p("/src/hello.txt")).unwrap().unwrap());
    slave.send(cas_accept(id, "src", "/src/hello.txt", Some(node)));
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(node));
}

#[test]
fn a_remove_event_for_a_recreated_file_announces_the_new_bytes() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let old = slave.seed_local_src("hello.txt", b"old");

    let host = slave.local("src").join("hello.txt");
    std::fs::remove_file(&host).unwrap();
    std::fs::write(&host, b"new").unwrap();
    let out = slave.note_local("src", LocalEvent::Removed(p("/src/hello.txt"))).unwrap();
    let out = slave.settle_offers(out);
    assert!(matches!(
        &out[..],
        [ProtocolMessage::FileAnnounce { path, new, basis, .. }]
            if path == &p("/src/hello.txt") && new.content_hash() == hash_bytes(b"new") && *basis == Some(file_node(&old))
    ));
    assert_eq!(std::fs::read(&host).unwrap(), b"new");
}

#[test]
fn master_announce_writes_inside_the_checkout_and_sets_last_synced() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let new = slave.seed_remote_file("src", "/src/hello.txt", b"hello");

    let local = slave.local("src");
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), b"hello");
    assert!(!local.join("src").exists());
    assert_eq!(slave.meta("src", &p("/src/hello.txt")).unwrap(), Some(new.clone()));
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&new)));
}

#[test]
fn incoming_type_change_file_to_dir_replaces_the_live_file() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let prev = slave.seed_remote_file("src", "/src/hello.txt", b"hello");

    let new = dir_meta();
    assert!(slave.send(announce("src", "/src/hello.txt", new.clone(), Some(file_node(&prev)))).is_empty());

    let local = slave.local("src");
    let host = local.join("hello.txt");
    assert!(host.is_dir());
    assert_eq!(slave.meta("src", &p("/src/hello.txt")).unwrap(), Some(new.clone()));
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&new)));
    assert!(!conflict_sidecar_path(&local, &p("/src/hello.txt"), &prev.content_hash()).exists());

    assert!(slave.note_local("src", LocalEvent::Removed(p("/src/hello.txt"))).unwrap().is_empty());
    assert!(host.is_dir());
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&new)));
}

#[test]
fn incoming_type_change_dir_to_file_replaces_the_directory() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let prev = slave.seed_remote_dir("src", "/src/hello.txt");
    slave.seed_remote_file("src", "/src/hello.txt/child.txt", b"hello");

    let new = file_meta(b"hello");
    assert!(slave.send(announce("src", "/src/hello.txt", new.clone(), Some(file_node(&prev)))).is_empty());

    let local = slave.local("src");
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), b"hello");
    assert_eq!(slave.meta("src", &p("/src/hello.txt")).unwrap(), Some(new.clone()));
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&new)));
    assert_eq!(slave.meta("src", &p("/src/hello.txt/child.txt")).unwrap(), None);
    assert!(!local.join("hello.txt/child.txt").exists());
    assert!(!conflict_sidecar_path(&local, &p("/src/hello.txt"), &prev.content_hash()).exists());
}

#[test]
fn incoming_type_change_file_to_symlink_replaces_the_live_file() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[b"somewhere"]));
    let prev = slave.seed_remote_file("src", "/src/hello.txt", b"hello");

    let new = symlink_meta(b"somewhere");
    slave.send(announce("src", "/src/hello.txt", new.clone(), Some(file_node(&prev))));

    let local = slave.local("src");
    let host = local.join("hello.txt");
    assert!(host.symlink_metadata().unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read_link(&host).unwrap(), std::path::Path::new("somewhere"));
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&new)));
    assert!(!conflict_sidecar_path(&local, &p("/src/hello.txt"), &prev.content_hash()).exists());
}

#[test]
fn cas_reject_sidecars_local_bytes_then_adopts_the_winner() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[b"master"]));
    let local = slave.local("src");
    sandbox.tree(&local).file("hello.txt", b"local");
    let out = slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    let out = slave.settle_offers(out);
    let id = msg_transfer_id(&out[0]);

    let winner = file_meta(b"master");
    slave.send(cas_reject(id, "src", "/src/hello.txt", Some(winner.clone())));

    let sc = conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash_bytes(b"local"));
    assert_eq!(std::fs::read(&sc).unwrap(), b"local");
    assert!(sc.starts_with(local.join(RESERVED_CONFLICTS)));
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), b"master");
    assert_eq!(slave.meta("src", &p("/src/hello.txt")).unwrap(), Some(winner));
}

#[test]
fn echo_of_an_applied_announce_does_not_reannounce() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_remote_file("src", "/src/hello.txt", b"hello");
    assert!(slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap().is_empty());
    assert!(slave.note_local("src", LocalEvent::Removed(p("/src/hello.txt"))).unwrap().is_empty());
    assert!(slave.local("src").join("hello.txt").is_file());
}

#[test]
fn reload_adds_a_checkout_and_subscribe_lists_it() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let (src, docs) = (sandbox.add_checkout("dev-alice", "src"), sandbox.add_checkout("dev-alice", "docs"));
    let cfg = sandbox.write_slave_checkouts("dev-alice", &[("src", "/src", &src), ("docs", "/docs", &docs)]);

    let plan = slave.reload(LoadedSlave::load(&cfg).unwrap()).unwrap();
    assert_eq!(plan.added, vec!["docs".to_string()]);
    assert!(plan.resubscribe);
    assert_eq!(slave.checkout_local("docs"), Some(docs.canonicalize().unwrap().as_path()));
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
    let local = slave.local("src");
    sandbox.tree(&local).file("hello.txt", b"keep");
    slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    assert!(slave.meta("src", &p("/src/hello.txt")).unwrap().is_some());

    let cfg = sandbox.write_slave_checkouts("dev-alice", &[]);
    assert_eq!(slave.reload(LoadedSlave::load(&cfg).unwrap()).unwrap().removed, vec!["src".to_string()]);
    assert_eq!(slave.checkout_local("src"), None);
    assert!(matches!(slave.meta("src", &p("/src/hello.txt")), Err(SlaveError::UnknownCheckout(id)) if id == "src"));
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), b"keep");
}

#[test]
fn reload_rejects_slave_id_change_and_keeps_checkouts() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let src = slave.local("src");
    let cfg = sandbox.write_slave_checkouts("dev-bob", &[("src", "/src", &src)]);
    assert!(matches!(
        slave.reload(LoadedSlave::load(&cfg).unwrap()),
        Err(SlaveError::Reload(ReloadError::RestartRequired { fields })) if fields.contains(&"slave_id".to_string())
    ));
    assert_eq!(slave.checkout_local("src"), Some(src.as_path()));
}

#[test]
fn symlink_resolved_local_overlap_fails_at_open() {
    let sandbox = SyncSandbox::new();
    let real = sandbox.add_checkout("overlap", "real");
    let link = sandbox.slave_root("overlap").join("checkouts/via-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let cfg_path = sandbox.write_slave_checkouts("overlap", &[("a", "/src", &real), ("b", "/docs", &link)]);
    match LoadedSlave::load(&cfg_path) {
        Err(arborsync_core::ConfigError::LocalOverlap { a, b }) => {
            assert!(std::path::PathBuf::from(&a).ends_with("real") || std::path::PathBuf::from(&b).ends_with("real"));
        }
        Ok(cfg) => assert!(matches!(
            Slave::open(cfg, mem_store()),
            Err(SlaveError::Config(arborsync_core::ConfigError::LocalOverlap { a, b })) if a != b
        )),
        other => panic!("expected LocalOverlap, got {other:?}"),
    }
}

#[test]
fn incoming_delete_same_content_different_mode_writes_no_sidecar() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let applied = slave.seed_remote_file("src", "/src/hello.txt", b"hello");
    assert!(slave.send(delete_msg("src", "/src/hello.txt", file_node(&applied.with_mode(0o100755)))).is_empty());
    let local = slave.local("src");
    assert!(!conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash_bytes(b"hello")).exists());
    assert!(!local.join("hello.txt").exists());
}

#[test]
fn incoming_delete_after_local_chmod_writes_no_sidecar() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let applied = slave.seed_remote_file("src", "/src/hello.txt", b"hello");
    let local = slave.local("src");
    assert!(slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap().is_empty());
    std::fs::set_permissions(local.join("hello.txt"), std::fs::Permissions::from_mode(0o755)).unwrap();
    slave.note_local("src", LocalEvent::Metadata(p("/src/hello.txt"))).unwrap();
    assert_ne!(
        slave.last_synced("src", &p("/src/hello.txt")).unwrap(),
        slave.meta("src", &p("/src/hello.txt")).unwrap().as_ref().map(file_node)
    );

    assert!(slave.send(delete_msg("src", "/src/hello.txt", file_node(&applied))).is_empty());
    assert!(!conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash_bytes(b"hello")).exists());
    assert!(!local.join("hello.txt").exists());
}

#[test]
fn dir_create_indexes_a_file_already_under_it() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file("dir/x", b"abcd");
    let msgs = slave.note_local("src", LocalEvent::Changed(p("/src/dir"))).unwrap();
    let msgs = slave.settle_offers(msgs);

    assert_eq!(slave.meta("src", &p("/src/dir")).unwrap().map(|m| m.kind()), Some(EntryKind::Dir));
    let child = slave.meta("src", &p("/src/dir/x")).unwrap().expect("child indexed");
    assert_eq!((child.kind(), child.size(), child.content_hash()), (EntryKind::File, 4, hash_bytes(b"abcd")));
    assert!(msgs.iter().any(|m| matches!(
        m, ProtocolMessage::FileAnnounce { path, new, .. } if path == &p("/src/dir/x") && new.content_hash() == hash_bytes(b"abcd")
    )));
}

#[test]
fn directory_delete_removes_nested_file_then_parent() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    sandbox.tree(&local).file("nested/child.txt", b"inside");
    slave.note_local("src", LocalEvent::Changed(p("/src/nested"))).unwrap();
    slave.note_local("src", LocalEvent::Changed(p("/src/nested/child.txt"))).unwrap();
    let dir_m = slave.meta("src", &p("/src/nested")).unwrap().unwrap();

    slave.send(delete_msg("src", "/src/nested", file_node(&dir_m)));
    assert!(!local.join("nested/child.txt").exists() && !local.join("nested").exists());
}

#[test]
fn subscribe_reject_filters_denied_central_and_hangs_up_when_none_remain() {
    let sandbox = SyncSandbox::new();
    let mut slave = backup_slave(&sandbox, MemoryContent::new());
    match slave.subscribe() {
        ProtocolMessage::Subscribe { checkouts, .. } => {
            let mut cs: Vec<_> = checkouts.iter().map(|c| c.central.as_str()).collect();
            cs.sort();
            assert_eq!(cs, ["/", "/src"]);
        }
        other => panic!("expected Subscribe, got {other:?}"),
    }
    let reason = "central is outside allowed_prefixes";
    match &slave.send(ProtocolMessage::SubscribeReject { reason: reason.into(), denied_centrals: vec![p("/")] })[..] {
        [ProtocolMessage::Subscribe { checkouts, .. }] => {
            assert_eq!(checkouts.len(), 1);
            assert_eq!((checkouts[0].id.as_str(), &checkouts[0].central), ("src", &p("/src")));
        }
        other => panic!("expected filtered Subscribe, got {other:?}"),
    }
    assert!(matches!(slave.subscribe(), ProtocolMessage::Subscribe { checkouts, .. } if checkouts.len() == 1 && checkouts[0].central == p("/src")));
    assert!(matches!(
        slave.handle(ProtocolMessage::SubscribeReject { reason: reason.into(), denied_centrals: vec![p("/src")] }).unwrap(),
        Reply::Hangup { reason: r } if r == reason
    ));
}

#[test]
fn echo_of_an_applied_dir_or_meta_only_does_not_reannounce() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let dir = slave.seed_remote_dir("src", "/src/nested");
    assert_eq!(slave.last_synced("src", &p("/src/nested")).unwrap(), Some(file_node(&dir)));
    assert!(slave.note_local("src", LocalEvent::Changed(p("/src/nested"))).unwrap().is_empty());

    std::fs::set_permissions(slave.local("src").join("nested"), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        &slave.note_local("src", LocalEvent::Changed(p("/src/nested"))).unwrap()[..],
        [ProtocolMessage::FileAnnounce { path, new, basis, .. }]
            if path == &p("/src/nested") && *basis == Some(file_node(&dir)) && file_node(new) != file_node(&dir)
    ));

    let f = slave.seed_remote_file("src", "/src/hello.txt", b"hello");
    slave.send(announce("src", "/src/hello.txt", f.clone().with_mode(0o100755), Some(file_node(&f))));
    assert!(slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap().is_empty());
}

#[test]
fn local_file_rename_announces_rename_and_cas_accepts_advance_last_synced() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let old = slave.seed_local_src("old.txt", b"moved");
    let node = file_node(&old);
    assert_eq!(slave.last_synced("src", &p("/src/old.txt")).unwrap(), Some(node));

    let local = slave.local("src");
    std::fs::rename(local.join("old.txt"), local.join("new.txt")).unwrap();
    let out = slave.note_local("src", LocalEvent::Renamed { from: p("/src/old.txt"), to: p("/src/new.txt") }).unwrap();
    let id = match &out[..] {
        [ProtocolMessage::Rename { transfer_id, checkout_id, from, to, from_basis, to_new, .. }]
            if checkout_id == "src" && from == &p("/src/old.txt") && to == &p("/src/new.txt")
                && *from_basis == node && to_new.content_hash() == hash_bytes(b"moved") =>
        {
            *transfer_id
        }
        other => panic!("expected Rename, got {other:?}"),
    };
    assert_eq!(slave.last_synced("src", &p("/src/old.txt")).unwrap(), Some(node));
    assert_eq!(slave.last_synced("src", &p("/src/new.txt")).unwrap(), None);

    let to_node = file_node(&slave.meta("src", &p("/src/new.txt")).unwrap().unwrap());
    slave.send(cas_accept(id, "src", "/src/new.txt", Some(to_node)));
    assert_eq!(slave.last_synced("src", &p("/src/old.txt")).unwrap(), None);
    assert_eq!(slave.last_synced("src", &p("/src/new.txt")).unwrap(), Some(to_node));
}

#[test]
fn incoming_rename_moves_the_file_and_sets_last_synced_on_both_paths() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let new = slave.seed_remote_file("src", "/src/old.txt", b"hello");

    assert!(slave.send(rename_msg("src", "/src/old.txt", "/src/new.txt", file_node(&new), new.clone())).is_empty());
    let local = slave.local("src");
    assert_eq!(std::fs::read(local.join("new.txt")).unwrap(), b"hello");
    assert!(!local.join("old.txt").exists());
    assert_eq!(slave.last_synced("src", &p("/src/old.txt")).unwrap(), None);
    assert_eq!(slave.last_synced("src", &p("/src/new.txt")).unwrap(), Some(file_node(&new)));
}

#[test]
fn incoming_rename_sidecars_a_destination_whose_content_differs() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let from_meta = slave.seed_remote_file("src", "/src/old.txt", b"from-bytes");
    slave.seed_remote_file("src", "/src/new.txt", b"dest-bytes");

    slave.send(rename_msg("src", "/src/old.txt", "/src/new.txt", file_node(&from_meta), from_meta));
    let local = slave.local("src");
    assert_eq!(std::fs::read(local.join("new.txt")).unwrap(), b"from-bytes");
    assert_sidecar(&local, "/src/new.txt", b"dest-bytes");
}

#[test]
fn unpaired_remove_and_change_still_delete_plus_announce() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_local_src("old.txt", b"moved");
    let local = slave.local("src");
    std::fs::rename(local.join("old.txt"), local.join("new.txt")).unwrap();

    assert!(matches!(
        &slave.note_local("src", LocalEvent::Removed(p("/src/old.txt"))).unwrap()[..],
        [ProtocolMessage::Delete { path, .. }] if path == &p("/src/old.txt")
    ));
    let created = slave.note_local("src", LocalEvent::Changed(p("/src/new.txt"))).unwrap();
    let announces = slave.settle_offers(created);
    assert!(matches!(
        &announces[..],
        [ProtocolMessage::FileAnnounce { path, new, .. }]
            if path == &p("/src/new.txt") && new.content_hash() == hash_bytes(b"moved")
    ));
}

#[test]
fn write_event_reuses_hash_when_only_mode_changes() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let old = slave.seed_local_src("hello.txt", b"typed");
    let local = slave.local("src");
    std::fs::set_permissions(local.join("hello.txt"), std::fs::Permissions::from_mode(0o755)).unwrap();
    sandbox.tree(&local).set_mtime_ns("hello.txt", old.mtime_ns());

    assert!(matches!(
        &slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap()[..],
        [ProtocolMessage::FileAnnounce { new, .. }]
            if new.content_hash() == old.content_hash() && (new.mode() & 0o777) != 0o644
    ));
}

#[test]
fn metadata_chmod_announces_new_mode_and_keeps_the_content_hash() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let old = slave.seed_local_src("hello.txt", b"typed");
    std::fs::set_permissions(slave.local("src").join("hello.txt"), std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(matches!(
        &slave.note_local("src", LocalEvent::Metadata(p("/src/hello.txt"))).unwrap()[..],
        [ProtocolMessage::FileAnnounce { new, .. }]
            if new.content_hash() == old.content_hash() && (new.mode() & 0o777) != 0o644
    ));
}

#[test]
fn echo_of_an_applied_rename_does_not_reannounce() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let new = slave.seed_remote_file("src", "/src/old.txt", b"hello");
    slave.send(rename_msg("src", "/src/old.txt", "/src/new.txt", file_node(&new), new));
    assert!(slave.note_local("src", LocalEvent::Renamed { from: p("/src/old.txt"), to: p("/src/new.txt") }).unwrap().is_empty());
    assert!(slave.note_local("src", LocalEvent::Changed(p("/src/new.txt"))).unwrap().is_empty());
}

#[test]
fn hashed_siblings_announce_with_matching_index_rows() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let tree = sandbox.tree(&slave.local("src"));
    let fixtures = [("/src/a.txt", "a.txt", b"aaa".as_slice()), ("/src/b.txt", "b.txt", b"bbb"), ("/src/nested/c.txt", "nested/c.txt", b"ccc")];
    for (_, rel, body) in fixtures {
        tree.file(rel, body);
    }

    let mut plan = HashPlan::default();
    for (canon, _, _) in fixtures {
        plan.append(slave.plan_local("src", LocalEvent::Changed(p(canon))).unwrap());
    }
    assert!(plan.send.is_empty());
    let dones: Vec<_> = plan.hash.into_iter().map(|n| { slave.start_hashed(&n.key); n.run() }).collect();
    let out = slave.commit_hashed_batch(dones).unwrap();
    let out = slave.settle_offers(out);
    let hashes: Vec<_> = out
        .iter()
        .map(|m| match m {
            ProtocolMessage::FileAnnounce { checkout_id, path, new, basis: None, .. } => {
                assert_eq!(checkout_id, "src");
                (path.as_str(), new.content_hash())
            }
            other => panic!("expected FileAnnounce, got {other:?}"),
        })
        .collect();
    assert_eq!(hashes, fixtures.iter().map(|(c, _, b)| (*c, hash_bytes(b))).collect::<Vec<_>>());
    for (canon, _, body) in fixtures {
        assert_eq!(slave.meta("src", &p(canon)).unwrap().unwrap().content_hash(), hash_bytes(body));
    }
    assert_eq!(slave.last_synced("src", &p("/src/a.txt")).unwrap(), None);
}

fn running_as_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[test]
fn cas_reject_after_a_failed_rename_undo_clears_the_path_that_still_has_the_bytes() {
    if running_as_root() {
        eprintln!("skipping permission-denied rename-undo test under root (geteuid() == 0)");
        return;
    }
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_local_src("locked/old.txt", b"loser");
    let local = slave.local("src");
    std::fs::rename(local.join("locked/old.txt"), local.join("new.txt")).unwrap();
    let out = slave.note_local("src", LocalEvent::Renamed { from: p("/src/locked/old.txt"), to: p("/src/new.txt") }).unwrap();
    let id = msg_transfer_id(&out[0]);
    std::fs::set_permissions(local.join("locked"), std::fs::Permissions::from_mode(0o555)).unwrap();

    slave.send(cas_reject(id, "src", "/src/new.txt", None));
    std::fs::set_permissions(local.join("locked"), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!local.join("new.txt").exists());
    assert_sidecar(&local, "/src/new.txt", b"loser");
}

#[test]
fn reserved_tmp_rename_produces_no_message() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file(".arborsync-tmp/x", b"tmp");
    assert!(slave
        .note_local("src", LocalEvent::Renamed { from: p("/src/.arborsync-tmp/x"), to: p("/src/.arborsync-tmp/y") })
        .unwrap()
        .is_empty());
}

#[test]
fn an_inbound_reserved_name_is_not_applied() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    let target = "/src/.arborsync-tmp/scratch";
    assert!(slave.send(announce("src", target, dir_meta(), None)).is_empty());
    assert_eq!(slave.meta("src", &p(target)).unwrap(), None);
    assert!(!local.join(".arborsync-tmp/scratch").exists());

    slave.send(delete_msg("src", target, file_node(&dir_meta())));
    slave.send(rename_msg("src", "/src/keep.txt", target, file_node(&fake_file(1)), fake_file(1)));
    assert!(!local.join(".arborsync-tmp").exists());
}

#[test]
fn cas_reject_adopts_a_winner_of_a_different_kind() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    sandbox.tree(&local).file("hello.txt", b"local");
    let out = slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    let out = slave.settle_offers(out);
    let id = msg_transfer_id(&out[0]);

    let winner = dir_meta();
    slave.send(cas_reject(id, "src", "/src/hello.txt", Some(winner.clone())));
    assert_sidecar(&local, "/src/hello.txt", b"local");
    assert!(local.join("hello.txt").is_dir());
    assert_eq!(slave.meta("src", &p("/src/hello.txt")).unwrap(), Some(winner));
}

#[test]
fn reload_overlap_failure_keeps_index_and_cfg() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let (src, docs) = (slave.local("src"), sandbox.add_checkout("dev-alice", "docs"));
    sandbox.tree(&src).file("hello.txt", b"keep");
    slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();

    let cfg = sandbox.write_slave_checkouts("dev-alice", &[("src", "/src", &src), ("docs", "/docs", &docs)]);
    slave.reload(LoadedSlave::load(&cfg).unwrap()).unwrap();
    sandbox.tree(&docs).file("a.txt", b"docs");
    slave.note_local("docs", LocalEvent::Changed(p("/docs/a.txt"))).unwrap();
    assert!(slave.meta("docs", &p("/docs/a.txt")).unwrap().is_some());

    let link = sandbox.slave_root("dev-alice").join("checkouts/via-link");
    let bad = LoadedSlave::load(sandbox.write_slave_checkouts("dev-alice", &[("src", "/src", &src), ("evil", "/evil", &link)])).unwrap();
    std::os::unix::fs::symlink(&src, &link).unwrap();
    assert!(matches!(slave.reload(bad), Err(SlaveError::Config(arborsync_core::ConfigError::LocalOverlap { .. }))));

    assert_eq!(slave.checkout_local("docs"), Some(docs.canonicalize().unwrap().as_path()));
    assert!(slave.meta("docs", &p("/docs/a.txt")).unwrap().is_some());
    assert_eq!(slave.checkout_local("evil"), None);
    assert!(slave.meta("src", &p("/src/hello.txt")).unwrap().is_some());
}

#[test]
fn failed_apply_does_not_suppress_subsequent_local_change() {
    if running_as_root() {
        eprintln!("skipping unreadable-blocker apply test under root (geteuid() == 0)");
        return;
    }
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[b"hello"]));
    let local = slave.local("src");
    let blocker = local.join("hello.txt");
    std::fs::write(&blocker, b"unreadable-local").unwrap();
    std::fs::set_permissions(&blocker, std::fs::Permissions::from_mode(0o000)).unwrap();

    // Refuses to discard an unreadable local file, rolls it back intact, and leaves
    // the index untouched so subsequent local changes still announce.
    assert!(slave.handle(announce("src", "/src/hello.txt", file_meta(b"hello"), None)).is_err());
    std::fs::set_permissions(&blocker, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(std::fs::read(&blocker).unwrap(), b"unreadable-local");
    std::fs::remove_file(&blocker).unwrap();

    sandbox.tree(&local).file("hello.txt", b"hello");
    let out = slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    let out = slave.settle_offers(out);
    assert!(out.iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/hello.txt"))));
}

#[test]
fn open_indexes_brand_new_checkout_with_consistent_dir_nodes() {
    let sandbox = SyncSandbox::new();
    let local = sandbox.add_checkout("dev-alice", "src");
    std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o755)).unwrap();
    sandbox.tree(&local).file("hello.txt", b"hello");
    let store = mem_store();
    let ck = CheckoutId::new("src");
    assert_eq!(store.get_dir_node(&ck, &p("/")).unwrap(), None);

    let slave = sandbox.open_slave_with_store("dev-alice", &[("src", "/src", &local)], store.clone(), MemoryContent::new());
    let indexed = slave.meta("src", &p("/src/hello.txt")).unwrap().expect("indexed on initial open");
    let expected_src = dir_node(&[dir_file("hello.txt", &indexed)]);
    assert_eq!(store.get_dir_node(&ck, &p("/src")).unwrap(), Some(expected_src));
    assert_eq!(
        store.get_dir_node(&ck, &p("/")).unwrap(),
        Some(dir_node(&[dir_child_dir("src", expected_src)]))
    );
}

#[test]
fn incoming_directory_delete_sidecars_modified_and_unsynced_descendants() {
    let sandbox = SyncSandbox::new();
    let (clean, v2, brand_new) = (b"clean-synced", b"edited-v2-local", b"brand-new-unsynced");
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");

    let dir_m = slave.seed_remote_dir("src", "/src/project");
    slave.seed_remote_file("src", "/src/project/clean.txt", clean);
    slave.seed_remote_file("src", "/src/project/edited.txt", b"edited-v1");
    std::fs::write(local.join("project/edited.txt"), v2).unwrap();
    slave.note_local("src", LocalEvent::Changed(p("/src/project/edited.txt"))).unwrap();
    sandbox.tree(&local).file("project/sub/new.txt", brand_new);
    slave.note_local("src", LocalEvent::Changed(p("/src/project/sub/new.txt"))).unwrap();

    slave.send(delete_msg("src", "/src/project", file_node(&dir_m)));
    assert!(!local.join("project").exists());
    assert_sidecar(&local, "/src/project/edited.txt", v2);
    assert_sidecar(&local, "/src/project/sub/new.txt", brand_new);
    assert!(!conflict_sidecar_path(&local, &p("/src/project/clean.txt"), &hash_bytes(clean)).exists());
}

#[test]
fn incoming_type_change_dir_to_file_sidecars_modified_and_unsynced_descendants() {
    let sandbox = SyncSandbox::new();
    let (v2, brand_new, replacement) = (b"v2-local-edit", b"brand-new-file", b"now-a-file");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[replacement]));
    let local = slave.local("src");

    let dir_m = slave.seed_remote_dir("src", "/src/project");
    slave.seed_remote_file("src", "/src/project/edited.txt", b"v1-synced");
    std::fs::write(local.join("project/edited.txt"), v2).unwrap();
    slave.note_local("src", LocalEvent::Changed(p("/src/project/edited.txt"))).unwrap();
    sandbox.tree(&local).file("project/sub/new.txt", brand_new);
    slave.note_local("src", LocalEvent::Changed(p("/src/project/sub/new.txt"))).unwrap();

    slave.send(announce("src", "/src/project", file_meta_at(replacement, MTIME + 1, 0o100644), Some(file_node(&dir_m))));
    assert_eq!(std::fs::read(local.join("project")).unwrap(), replacement);
    assert_sidecar(&local, "/src/project/edited.txt", v2);
    assert_sidecar(&local, "/src/project/sub/new.txt", brand_new);
}

#[test]
fn local_rename_with_edit_falls_back_to_delete_and_announce() {
    let sandbox = SyncSandbox::new();
    let v2 = b"v2-modified-in-same-window";
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    slave.seed_remote_file("src", "/src/a.txt", b"v1-original");

    std::fs::rename(local.join("a.txt"), local.join("b.txt")).unwrap();
    std::fs::write(local.join("b.txt"), v2).unwrap();
    let out = slave.note_local("src", LocalEvent::Renamed { from: p("/src/a.txt"), to: p("/src/b.txt") }).unwrap();
    let out = slave.settle_offers(out);
    assert!(!out.iter().any(|m| matches!(m, ProtocolMessage::Rename { .. })));
    assert!(out.iter().any(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p("/src/a.txt"))));
    assert!(out.iter().any(|m| matches!(
        m, ProtocolMessage::FileAnnounce { path, new, .. } if path == &p("/src/b.txt") && new.content_hash() == hash_bytes(v2)
    )));
}

#[test]
fn cas_reject_on_rename_from_sidecars_moved_back_file() {
    let sandbox = SyncSandbox::new();
    let (v1, v2) = (b"v1-original", b"v2-from-master");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[v2]));
    let local = slave.local("src");
    slave.seed_remote_file("src", "/src/a.txt", v1);
    std::fs::rename(local.join("a.txt"), local.join("b.txt")).unwrap();
    let out = slave.note_local("src", LocalEvent::Renamed { from: p("/src/a.txt"), to: p("/src/b.txt") }).unwrap();
    let out = slave.settle_offers(out);
    let id = msg_transfer_id(&out[0]);

    slave.send(cas_reject(id, "src", "/src/a.txt", Some(file_meta_at(v2, MTIME + 1, 0o100644))));
    assert_eq!(std::fs::read(local.join("a.txt")).unwrap(), v2);
    assert!(!local.join("b.txt").exists() && slave.meta("src", &p("/src/b.txt")).unwrap().is_none());
    assert_sidecar(&local, "/src/a.txt", v1);
}

#[test]
fn cas_reject_on_rename_to_restores_from_and_adopts_winner_at_to() {
    let sandbox = SyncSandbox::new();
    let (v1, winner) = (b"v1-moved", b"winner-at-destination");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[winner]));
    let local = slave.local("src");
    slave.seed_remote_file("src", "/src/a.txt", v1);
    std::fs::rename(local.join("a.txt"), local.join("b.txt")).unwrap();
    let out = slave.note_local("src", LocalEvent::Renamed { from: p("/src/a.txt"), to: p("/src/b.txt") }).unwrap();
    let out = slave.settle_offers(out);
    let id = msg_transfer_id(&out[0]);

    slave.send(cas_reject(id, "src", "/src/b.txt", Some(file_meta_at(winner, MTIME + 1, 0o100644))));
    assert_eq!(std::fs::read(local.join("a.txt")).unwrap(), v1);
    assert_eq!(std::fs::read(local.join("b.txt")).unwrap(), winner);
    assert!(slave.meta("src", &p("/src/a.txt")).unwrap().is_some());
    assert_eq!(slave.meta("src", &p("/src/b.txt")).unwrap().unwrap().content_hash(), hash_bytes(winner));
}

#[test]
fn incoming_rename_create_at_to_sidecars_existing_destination() {
    let sandbox = SyncSandbox::new();
    let (local_to, incoming) = (b"local-file-at-to", b"master-renamed-file");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[incoming]));
    let local = slave.local("src");
    sandbox.tree(&local).file("to.txt", local_to);
    slave.note_local("src", LocalEvent::Changed(p("/src/to.txt"))).unwrap();

    let to_new = file_meta(incoming);
    slave.send(rename_msg("src", "/src/absent_from.txt", "/src/to.txt", file_node(&to_new), to_new));
    assert_eq!(std::fs::read(local.join("to.txt")).unwrap(), incoming);
    assert_sidecar(&local, "/src/to.txt", local_to);
}

#[test]
fn incoming_rename_with_diverged_from_pulls_master_bytes_instead_of_renaming_local_bytes() {
    let sandbox = SyncSandbox::new();
    let (master_v1, local_v2) = (b"master-v1-bytes", b"local-v2-diverg");
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    let v1_meta = slave.seed_remote_file("src", "/src/from.txt", master_v1);

    std::fs::write(local.join("from.txt"), local_v2).unwrap();
    slave.note_local("src", LocalEvent::Changed(p("/src/from.txt"))).unwrap();
    slave.send(rename_msg("src", "/src/from.txt", "/src/to.txt", file_node(&v1_meta), v1_meta));

    assert!(!local.join("from.txt").exists());
    assert_eq!(std::fs::read(local.join("to.txt")).unwrap(), master_v1);
    assert_sidecar(&local, "/src/from.txt", local_v2);
}

#[test]
fn unreadable_file_on_watch_event_does_not_emit_delete() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    sandbox.tree(&local).file("secret.txt", b"top-secret");
    sandbox.tree(&local).file("gated/inner.txt", b"inner-secret");
    let scanned = slave.rescan("src").unwrap();
    let scanned = slave.settle_offers(scanned);
    for path in ["/src/secret.txt", "/src/gated/inner.txt"] {
        let m = slave.meta("src", &p(path)).unwrap().unwrap();
        let id = scanned
            .iter()
            .find_map(|msg| match msg {
                ProtocolMessage::FileAnnounce { transfer_id, path: mp, .. } if mp == &p(path) => Some(*transfer_id),
                _ => None,
            })
            .expect("rescan announced path");
        slave.send(cas_accept(id, "src", path, Some(file_node(&m))));
    }

    let secret_host = local.join("secret.txt");
    std::fs::write(&secret_host, b"top-secret-updated").unwrap();
    std::fs::set_permissions(&secret_host, std::fs::Permissions::from_mode(0o000)).unwrap();
    let out = slave.note_local("src", LocalEvent::Changed(p("/src/secret.txt")));
    std::fs::set_permissions(&secret_host, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!out.unwrap().iter().any(|m| matches!(m, ProtocolMessage::Delete { .. })));
    assert!(slave.meta("src", &p("/src/secret.txt")).unwrap().is_some());

    let gated = local.join("gated");
    std::fs::set_permissions(&gated, std::fs::Permissions::from_mode(0o000)).unwrap();
    let c = slave.note_local("src", LocalEvent::Changed(p("/src/gated/inner.txt")));
    let m = slave.note_local("src", LocalEvent::Metadata(p("/src/gated/inner.txt")));
    std::fs::set_permissions(&gated, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!c.unwrap().iter().any(|msg| matches!(msg, ProtocolMessage::Delete { .. })));
    assert!(!m.unwrap().iter().any(|msg| matches!(msg, ProtocolMessage::Delete { .. })));
    assert!(slave.meta("src", &p("/src/gated/inner.txt")).unwrap().is_some());
}

#[test]
fn incoming_announce_sidecars_unindexed_local_edit() {
    let sandbox = SyncSandbox::new();
    let (v2, v3) = (b"v2-unindexed-debounce-edit", b"v3-from-master");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[v3]));
    let local = slave.local("src");
    let v1_meta = slave.seed_remote_file("src", "/src/doc.txt", b"v1-synced");

    std::fs::write(local.join("doc.txt"), v2).unwrap();
    slave.send(announce("src", "/src/doc.txt", file_meta_at(v3, MTIME + 1, 0o100644), Some(file_node(&v1_meta))));
    assert_eq!(std::fs::read(local.join("doc.txt")).unwrap(), v3);
    assert_sidecar(&local, "/src/doc.txt", v2);
}

#[test]
fn incoming_announce_sidecars_unindexed_local_create() {
    let sandbox = SyncSandbox::new();
    let (local_new, master_new) = (b"local-unindexed-new-file", b"master-new-file");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[master_new]));
    let local = slave.local("src");

    std::fs::write(local.join("new.txt"), local_new).unwrap();
    assert_eq!(slave.meta("src", &p("/src/new.txt")).unwrap(), None);
    slave.send(announce("src", "/src/new.txt", file_meta(master_new), None));
    assert_eq!(std::fs::read(local.join("new.txt")).unwrap(), master_new);
    assert_sidecar(&local, "/src/new.txt", local_new);
}

#[test]
fn incoming_delete_sidecars_unindexed_local_edit() {
    let sandbox = SyncSandbox::new();
    let v2 = b"v2-unindexed-local-edit";
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    let v1_meta = slave.seed_remote_file("src", "/src/doc.txt", b"v1-synced");

    std::fs::write(local.join("doc.txt"), v2).unwrap();
    slave.send(delete_msg("src", "/src/doc.txt", file_node(&v1_meta)));
    assert!(!local.join("doc.txt").exists());
    assert_sidecar(&local, "/src/doc.txt", v2);
}

#[test]
fn mid_bulk_pull_local_edit_is_sidecared_before_overwrite() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    let (v1, v2, v3) = (b"v1-synced", b"v2-edited-during-bulk-download", b"v3-downloaded-from-master");
    let v1_meta = slave.seed_local_src("doc.txt", v1);

    let req = slave.send(announce("src", "/src/doc.txt", file_meta_at(v3, MTIME + 1, 0o100644), Some(file_node(&v1_meta))));
    let want_hash = match &req[..] {
        [ProtocolMessage::NeedBlob { content_hash }] => *content_hash,
        other => panic!("expected NeedBlob, got {other:?}"),
    };
    let manifest = FastCdc::default().chunk_bytes(v3);
    assert_eq!(want_hash, manifest.content_hash);
    let need = slave.send(ProtocolMessage::BlobManifest {
        content_hash: manifest.content_hash,
        size: manifest.size,
        chunks: manifest.chunks,
    });
    assert!(matches!(&need[..], [ProtocolMessage::NeedChunks { .. }]));

    std::fs::write(local.join("doc.txt"), v2).unwrap();
    let (hdr, wire) = bulk_chunks_for_bytes(v3);
    slave.apply_bulk(hdr, &wire).unwrap();
    assert_eq!(std::fs::read(local.join("doc.txt")).unwrap(), v3);
    assert_sidecar(&local, "/src/doc.txt", v2);
}

#[test]
fn deleting_checkout_central_preserves_checkout_dir_and_conflicts_sidecars() {
    let sandbox = SyncSandbox::new();
    let unsynced = b"unsynced-local-file";
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    slave.seed_remote_file("src", "/src/hello.txt", b"synced-file");
    sandbox.tree(&local).file("unsynced.txt", unsynced);
    slave.note_local("src", LocalEvent::Changed(p("/src/unsynced.txt"))).unwrap();

    let prior = local.join(RESERVED_CONFLICTS).join("src/older.txt--0123456789abcdef");
    std::fs::create_dir_all(prior.parent().unwrap()).unwrap();
    std::fs::write(&prior, b"historical-conflict").unwrap();

    let src_meta = slave.meta("src", &p("/src")).unwrap().expect("/src indexed");
    slave.send(delete_msg("src", "/src", file_node(&src_meta)));

    assert!(local.is_dir() && !local.join("hello.txt").exists() && !local.join("unsynced.txt").exists());
    assert_eq!(std::fs::read(&prior).unwrap(), b"historical-conflict");
    assert_sidecar(&local, "/src/unsynced.txt", unsynced);
}

#[test]
fn apply_meta_updates_regular_file_in_place_preserving_inode_and_suppresses_echo() {
    let sandbox = SyncSandbox::new();
    let payload = b"large-file-payload-stays-in-place";
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_remote_file("src", "/src/data.bin", payload);

    let host = slave.local("src").join("data.bin");
    let orig_ino = std::fs::symlink_metadata(&host).unwrap().ino();
    let new_mtime = MTIME + 5_000_000_000;
    let v2 = file_meta_at(payload, new_mtime, 0o100755);
    assert!(slave.send(announce("src", "/src/data.bin", v2.clone(), None)).is_empty());

    let md = std::fs::symlink_metadata(&host).unwrap();
    assert_eq!((md.ino(), md.mode() & 0o7777, md.mtime() * 1_000_000_000 + md.mtime_nsec()), (orig_ino, 0o755, new_mtime));
    assert_eq!(std::fs::read(&host).unwrap(), payload);
    assert_eq!(slave.meta("src", &p("/src/data.bin")).unwrap(), Some(v2.clone()));
    assert_eq!(slave.last_synced("src", &p("/src/data.bin")).unwrap(), Some(file_node(&v2)));
    assert!(slave.note_local("src", LocalEvent::Metadata(p("/src/data.bin"))).unwrap().is_empty());
    assert!(slave.note_local("src", LocalEvent::Changed(p("/src/data.bin"))).unwrap().is_empty());

    // Symlink ApplyMetaOnly updates symlink mtime without following target.
    let link_bytes = b"target.txt";
    let mut slave2 = alice_slave(&sandbox, MemoryContent::with_bodies(&[link_bytes]));
    let local2 = slave2.local("src");
    let target = local2.join("target.txt");
    std::fs::write(&target, b"target").unwrap();
    filetime::set_file_mtime(&target, filetime::FileTime::from_unix_time(1_600_000_000, 0)).unwrap();
    let target_mtime_before = std::fs::symlink_metadata(&target).unwrap().mtime();

    slave2.send(announce("src", "/src/alias", symlink_meta(link_bytes), None));
    let link_v2 = FileMetadata::symlink(link_bytes.len() as u64, new_mtime, 0o120777, hash_bytes(link_bytes));
    slave2.send(announce("src", "/src/alias", link_v2.clone(), None));
    let lmd = std::fs::symlink_metadata(local2.join("alias")).unwrap();
    assert!(lmd.file_type().is_symlink());
    assert_eq!(lmd.mtime() * 1_000_000_000 + lmd.mtime_nsec(), new_mtime);
    assert_eq!(std::fs::symlink_metadata(&target).unwrap().mtime(), target_mtime_before);
    assert_eq!(slave2.last_synced("src", &p("/src/alias")).unwrap(), Some(file_node(&link_v2)));
}

#[test]
fn directory_rename_remaps_descendants_and_last_synced_without_rehashing() {
    let sandbox = SyncSandbox::new();
    let local = sandbox.add_checkout("dev-alice", "src");
    let store = mem_store();
    let ck = CheckoutId::new("src");
    let mut slave = sandbox.open_slave_with_store("dev-alice", &[("src", "/src", &local)], store.clone(), MemoryContent::new());

    let dir_m = slave.seed_remote_dir("src", "/src/dir");
    let nested_m = slave.seed_remote_dir("src", "/src/dir/nested");
    let child_m = slave.seed_remote_file("src", "/src/dir/nested/file.txt", b"nested-synced-file");
    std::fs::set_permissions(local.join("dir/nested/file.txt"), std::fs::Permissions::from_mode(0o000)).unwrap();

    // 1. Incoming remote directory rename.
    slave.send(rename_msg("src", "/src/dir", "/src/moved", file_node(&dir_m), dir_m.clone()));
    for old in ["/src/dir", "/src/dir/nested", "/src/dir/nested/file.txt"] {
        assert_eq!(slave.meta("src", &p(old)).unwrap(), None);
        assert_eq!(slave.last_synced("src", &p(old)).unwrap(), None);
    }
    assert_eq!(slave.meta("src", &p("/src/moved")).unwrap(), Some(dir_m));
    assert_eq!(slave.meta("src", &p("/src/moved/nested")).unwrap(), Some(nested_m));
    assert_eq!(slave.meta("src", &p("/src/moved/nested/file.txt")).unwrap(), Some(child_m.clone()));
    assert_eq!(slave.last_synced("src", &p("/src/moved/nested/file.txt")).unwrap(), Some(file_node(&child_m)));

    let exp_nested = dir_node(&[dir_file("file.txt", &child_m)]);
    let exp_dir = dir_node(&[dir_child_dir("nested", exp_nested)]);
    assert_eq!(store.get_dir_node(&ck, &p("/src/dir")).unwrap(), None);
    assert_eq!(store.get_dir_node(&ck, &p("/src/dir/nested")).unwrap(), None);
    assert_eq!(store.get_dir_node(&ck, &p("/src/moved/nested")).unwrap(), Some(exp_nested));
    assert_eq!(store.get_dir_node(&ck, &p("/src/moved")).unwrap(), Some(exp_dir));

    // 2. Local directory rename.
    std::fs::rename(local.join("moved"), local.join("local_moved")).unwrap();
    let out = slave.note_local("src", LocalEvent::Renamed { from: p("/src/moved"), to: p("/src/local_moved") }).unwrap();
    let id = match &out[..] {
        [ProtocolMessage::Rename { transfer_id, from, to, .. }]
            if from == &p("/src/moved") && to == &p("/src/local_moved") =>
        {
            *transfer_id
        }
        other => panic!("expected Rename, got {other:?}"),
    };
    assert_eq!(slave.last_synced("src", &p("/src/moved/nested/file.txt")).unwrap(), None);
    assert_eq!(slave.last_synced("src", &p("/src/local_moved/nested/file.txt")).unwrap(), Some(file_node(&child_m)));
    assert_eq!(slave.meta("src", &p("/src/local_moved/nested/file.txt")).unwrap(), Some(child_m.clone()));
    assert_eq!(store.get_dir_node(&ck, &p("/src/moved")).unwrap(), None);
    assert_eq!(store.get_dir_node(&ck, &p("/src/local_moved")).unwrap(), Some(exp_dir));

    // 3. CasReject on `to` undoes directory rename back to /src/moved.
    slave.send(cas_reject(id, "src", "/src/local_moved", Some(dir_meta_at(MTIME + 1, 0o040755))));
    assert_eq!(slave.meta("src", &p("/src/moved/nested/file.txt")).unwrap(), Some(child_m.clone()));
    assert_eq!(slave.last_synced("src", &p("/src/moved/nested/file.txt")).unwrap(), Some(file_node(&child_m)));
    assert_eq!(slave.last_synced("src", &p("/src/local_moved/nested/file.txt")).unwrap(), None);
    assert_eq!(store.get_dir_node(&ck, &p("/src/moved")).unwrap(), Some(exp_dir));
    let _ = std::fs::set_permissions(local.join("moved/nested/file.txt"), std::fs::Permissions::from_mode(0o644));
}

#[test]
fn slave_on_rename_rejects_self_descendant_and_checks_live_meta_and_can_move_local() {
    let sandbox = SyncSandbox::new();
    let (v1, v2) = (b"version-one", b"version-two-from-master");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[v2]));
    let local = slave.local("src");

    // 1. Self-descendant rename rejected with invalid_rename.
    let dm = dir_meta();
    assert!(matches!(
        &slave.send(rename_msg("src", "/src/dir", "/src/dir/sub", file_node(&dm), dm))[..],
        [ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::InvalidRename),
            ..
        })]
    ));

    // 2. Apply arm where master renamed v2 while local holds v1: installs v2.
    let m1 = slave.seed_remote_file("src", "/src/a.txt", v1);
    let m2 = file_meta_at(v2, MTIME + 1, 0o100644);
    slave.send(rename_msg("src", "/src/a.txt", "/src/b.txt", file_node(&m2), m2.clone()));
    assert!(!local.join("a.txt").exists());
    assert_eq!(std::fs::read(local.join("b.txt")).unwrap(), v2);
    assert_eq!(slave.meta("src", &p("/src/b.txt")).unwrap(), Some(m2));

    // 3. Unindexed local edit on `from` before Rename: sidecars local edit and installs v1 at `to`.
    slave.seed_remote_file("src", "/src/c.txt", v1);
    let local_edit = b"unindexed-local-edit";
    std::fs::write(local.join("c.txt"), local_edit).unwrap();
    slave.send(rename_msg("src", "/src/c.txt", "/src/d.txt", file_node(&m1), m1));
    assert!(!local.join("c.txt").exists());
    assert_eq!(std::fs::read(local.join("d.txt")).unwrap(), v1);
    assert_sidecar(&local, "/src/c.txt", local_edit);
}

#[test]
fn cas_reject_on_rename_from_with_failed_undo_targets_from_not_to() {
    if running_as_root() {
        eprintln!("skipping permission-denied rename-undo test under root (geteuid() == 0)");
        return;
    }
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_local_src("locked/old.txt", b"loser");
    let local = slave.local("src");
    std::fs::rename(local.join("locked/old.txt"), local.join("new.txt")).unwrap();
    let out = slave.note_local("src", LocalEvent::Renamed { from: p("/src/locked/old.txt"), to: p("/src/new.txt") }).unwrap();
    let id = msg_transfer_id(&out[0]);
    std::fs::set_permissions(local.join("locked"), std::fs::Permissions::from_mode(0o555)).unwrap();

    let winner = file_meta_at(b"winner", MTIME + 5, 0o100644);
    let out = slave.send(cas_reject(id, "src", "/src/locked/old.txt", Some(winner.clone())));
    std::fs::set_permissions(local.join("locked"), std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(!local.join("new.txt").exists());
    assert_sidecar(&local, "/src/new.txt", b"loser");
    assert!(matches!(
        &out[..],
        [ProtocolMessage::NeedBlob { content_hash }]
            if *content_hash == winner.content_hash()
    ));
}

#[test]
fn slave_note_removed_does_not_swallow_genuine_delete_right_after_apply() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let meta = slave.seed_remote_file("src", "/src/fresh.txt", b"freshly-applied");

    // A stale Removed while the file is still on disk matching the index is a no-op.
    assert!(slave.note_local("src", LocalEvent::Removed(p("/src/fresh.txt"))).unwrap().is_empty());

    std::fs::remove_file(slave.local("src").join("fresh.txt")).unwrap();
    let out = slave.note_local("src", LocalEvent::Removed(p("/src/fresh.txt"))).unwrap();
    assert!(matches!(
        &out[..],
        [ProtocolMessage::Delete { path, basis, .. }] if path == &p("/src/fresh.txt") && *basis == file_node(&meta)
    ));
    assert_eq!(slave.meta("src", &p("/src/fresh.txt")).unwrap(), None);
}

#[test]
fn slave_hash_outcome_absent_does_not_delete_concurrently_recreated_file() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let v1_meta = slave.seed_local_src("f.txt", b"v1");

    std::fs::write(slave.local("src").join("f.txt"), b"v2-recreated").unwrap();
    let out = slave
        .commit_hashed(HashDone {
            key: HashKey::Checkout { id: "src".into(), path: p("/src/f.txt") },
            previous: Some(v1_meta),
            generation: 0,
            outcome: HashOutcome::Absent,
            stat: None,
        })
        .unwrap();
    assert!(!out.iter().any(|m| matches!(m, ProtocolMessage::Delete { .. })));
    let drained = slave.drain_hashes().unwrap();
    let drained = slave.settle_offers(drained);
    assert!(drained.iter().any(|m| matches!(
        m, ProtocolMessage::FileAnnounce { path, new, .. } if path == &p("/src/f.txt") && new.content_hash() == hash_bytes(b"v2-recreated")
    )));
}

#[test]
fn hot_removed_checkout_does_not_abort_in_flight_hash_batch_handle_or_bulk() {
    let sandbox = SyncSandbox::new();
    let (src_dir, docs_dir) = (sandbox.add_checkout("dev-alice", "src"), sandbox.add_checkout("dev-alice", "docs"));
    let mut slave = sandbox.open_slave_with_store(
        "dev-alice", &[("src", "/src", &src_dir), ("docs", "/docs", &docs_dir)], mem_store(), MemoryContent::new(),
    );

    sandbox.tree(&src_dir).file("a.txt", b"from-src");
    sandbox.tree(&docs_dir).file("b.txt", b"from-docs");
    let mut pre_reload = slave.plan_local("src", LocalEvent::Changed(p("/src/a.txt"))).unwrap().hash;
    pre_reload.extend(slave.plan_local("docs", LocalEvent::Changed(p("/docs/b.txt"))).unwrap().hash);
    assert_eq!(pre_reload.len(), 2);

    let next_cfg = sandbox.write_slave_checkouts("dev-alice", &[("docs", "/docs", &docs_dir)]);
    assert_eq!(slave.reload(LoadedSlave::load(&next_cfg).unwrap()).unwrap().removed, vec!["src".to_string()]);

    // Pre-reload hashes are invalidated cleanly by the reload/reset without aborting.
    assert!(slave.commit_hashed_batch(pre_reload.iter().cloned().map(|n| n.run())).unwrap().is_empty());

    // A mixed batch carrying a stale hash for the removed checkout alongside a live
    // post-reload hash skips `src` without aborting and commits `docs`.
    let mut mixed = vec![pre_reload[0].clone()];
    mixed.extend(slave.plan_local("docs", LocalEvent::Changed(p("/docs/b.txt"))).unwrap().hash);
    let out = slave.commit_hashed_batch(mixed.into_iter().map(|n| n.run())).unwrap();
    let out = slave.settle_offers(out);
    assert!(matches!(
        &out[..],
        [ProtocolMessage::FileAnnounce { checkout_id, path, .. }] if checkout_id == "docs" && path == &p("/docs/b.txt")
    ));

    let stale = file_meta(b"late");
    for msg in [
        announce("src", "/src/late.txt", stale.clone(), None),
        delete_msg("src", "/src/late.txt", file_node(&stale)),
        root_ack("src", "/src", true, empty_dir_node().into(), 0),
    ] {
        assert!(slave.send(msg).is_empty());
    }
    let (late_hdr, late_wire) = bulk_chunks_for_bytes(b"late");
    assert!(matches!(slave.apply_bulk(late_hdr, &late_wire).unwrap(), Reply::Send(m) if m.is_empty()));
}

#[test]
fn commit_hashed_batch_deduplicates_identical_concurrent_hashes() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file("dup.txt", b"payload");
    let found = file_meta(b"payload");
    let make = || HashDone {
        key: HashKey::Checkout { id: "src".into(), path: p("/src/dup.txt") },
        previous: None,
        generation: 0,
        outcome: HashOutcome::File(found.clone()),
        stat: None,
    };
    let out = slave.commit_hashed_batch([make(), make()]).unwrap();
    let out = slave.settle_offers(out);
    assert!(matches!(&out[..], [ProtocolMessage::FileAnnounce { path, new, .. }] if path == &p("/src/dup.txt") && new == &found));
}

#[test]
fn mkdir_nested_in_same_window_defers_duplicate_dir_announce_until_cas_accept() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    sandbox.tree(&local).mkdir("a/b");
    std::fs::set_permissions(local.join("a/b"), std::fs::Permissions::from_mode(0o755)).unwrap();

    let first = slave.note_local("src", LocalEvent::Changed(p("/src/a"))).unwrap();
    let (first_id, first_b, basis) = first
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::FileAnnounce { transfer_id, path, new, basis, .. } if path == &p("/src/a/b") => Some((*transfer_id, new.clone(), *basis)),
            _ => None,
        })
        .expect("parent walk announces /src/a/b");
    assert_eq!(basis, None);

    assert!(slave.note_local("src", LocalEvent::Changed(p("/src/a/b"))).unwrap().is_empty());
    std::fs::set_permissions(local.join("a/b"), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(slave.note_local("src", LocalEvent::Changed(p("/src/a/b"))).unwrap().is_empty());

    let first_b_node = file_node(&first_b);
    let follow = slave.send(cas_accept(first_id, "src", "/src/a/b", Some(first_b_node)));
    assert!(matches!(
        &follow[..],
        [ProtocolMessage::FileAnnounce { path, new, basis, .. }]
            if path == &p("/src/a/b") && *basis == Some(first_b_node) && (new.mode() & 0o777) == 0o700
    ));
}

#[test]
fn subscribe_reports_checkout_case_insensitivity() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());

    slave.set_checkout_case_insensitive("src", true).unwrap();
    assert_eq!(slave.checkout_case_insensitive("src"), Some(true));
    let sub = slave.subscribe();
    assert!(matches!(
        sub,
        ProtocolMessage::Subscribe { ref checkouts, .. }
            if checkouts.len() == 1 && checkouts[0].id == "src" && checkouts[0].case_insensitive
    ));

    slave.set_checkout_case_insensitive("src", false).unwrap();
    let sub = slave.subscribe();
    assert!(matches!(
        sub,
        ProtocolMessage::Subscribe { ref checkouts, .. }
            if checkouts.len() == 1 && checkouts[0].id == "src" && !checkouts[0].case_insensitive
    ));
}

#[test]
fn case_insensitive_slave_diverts_colliding_remote_entry_to_conflicts() {
    let sandbox = SyncSandbox::new();
    let first_body = b"original-README-content";
    let second_body = b"colliding-readme-content";
    let mut slave = alice_slave(
        &sandbox,
        MemoryContent::with_bodies(&[first_body, second_body]),
    );
    slave.set_checkout_case_insensitive("src", true).unwrap();
    let local = slave.local("src");

    // 1. Seed /src/README on the slave.
    let first_meta = slave.seed_remote_file("src", "/src/README", first_body);
    assert_eq!(std::fs::read(local.join("README")).unwrap(), first_body);
    assert_eq!(slave.meta("src", &p("/src/README")).unwrap(), Some(first_meta.clone()));

    // 2. Remote announces colliding /src/readme (different case).
    let second_meta = file_meta_at(second_body, MTIME + 1, 0o100644);
    let _ = slave.send(announce("src", "/src/readme", second_meta, None));

    // Original README must remain untouched on disk and in the index.
    assert_eq!(std::fs::read(local.join("README")).unwrap(), first_body);
    assert_eq!(slave.meta("src", &p("/src/README")).unwrap(), Some(first_meta));
    // Incoming colliding readme must be diverted into .arborsync-conflicts/ instead of overwriting README.
    assert_sidecar(&local, "/src/readme", second_body);
    assert_eq!(slave.meta("src", &p("/src/readme")).unwrap(), None);

    // 3. Remote announces colliding directory /src/DOCS when /src/docs exists.
    let _ = slave.send(announce("src", "/src/docs", dir_meta(), None));
    assert!(local.join("docs").is_dir());
    let _ = slave.send(announce("src", "/src/DOCS", dir_meta(), None));
    let dir_sidecar = arborsync_core::path::conflict_sidecar_path(
        &local,
        &p("/src/DOCS"),
        &dir_meta().content_hash(),
    );
    assert!(dir_sidecar.is_dir(), "colliding dir should be diverted to .arborsync-conflicts/");
    assert_eq!(slave.meta("src", &p("/src/DOCS")).unwrap(), None);
}

#[test]
fn slave_syncs_nfd_disk_file_as_nfc_on_wire_preserving_disk_spelling() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");

    let nfd = "cafe\u{0301}.txt";
    let nfc = "caf\u{00e9}.txt";
    std::fs::write(local.join(nfd), b"nfd-on-disk").unwrap();

    // Rescan discovers the NFD file and announces it under NFC on the wire.
    let out = slave.rescan("src").unwrap();
    let out = slave.settle_offers(out);
    assert!(
        out.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, .. } if path.as_str() == format!("/src/{nfc}")
        )),
        "expected NFC FileAnnounce for /src/{nfc}, got {out:?}"
    );
    assert!(slave.meta("src", &p(&format!("/src/{nfc}"))).unwrap().is_some());
}
