use std::os::unix::fs::PermissionsExt;

use arborsync_core::LocalEvent;
use arborsync_core::merkle::{dir_node, empty_dir_node, file_node};
use arborsync_core::meta::{self, FileMetadata, hash_bytes};
use arborsync_core::path::{RESERVED_TMP, conflict_sidecar_path};
use arborsync_core::protocol::ProtocolMessage;
use arborsync_core::recovery::{AppliedEpochRecord, ClearedEpoch, EpochId};
use arborsync_core::slave::RescanStat;
use arborsync_core::storage::CheckoutId;
use arborsync_core::test_support::{
    MTIME, MemoryContent, SyncSandbox, alice_slave, announce, backup_slave, cas_accept,
    delete_msg, dir_child_dir, dir_file, dir_list_resp, file_meta, file_meta_at, mem_store, name,
    p, root_ack, sealed_epoch, subscribe_ack, subscribe_ack_empty,
};

fn sub_ack() -> ProtocolMessage {
    subscribe_ack_empty("src", "/src")
}

fn empty_list(path: &str) -> ProtocolMessage {
    dir_list_resp("src", path, None, vec![], false)
}

fn cleared(ck: &str, prefix: &str, epoch_id: EpochId, seq: u64) -> ProtocolMessage {
    ProtocolMessage::EpochCleared {
        checkout_id: ck.into(),
        epochs: vec![ClearedEpoch { prefix: p(prefix), epoch_id, seq }],
    }
}

#[test]
fn subscribe_ack_on_empty_checkout_reports_empty_dir() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    assert!(matches!(
        &slave.send(sub_ack())[..],
        [ProtocolMessage::RootReport { checkout_id, path, root }]
            if checkout_id == "src" && path == &p("/src") && *root == empty_dir_node().into()
    ));
}

#[test]
fn subscribe_ack_rescans_leftover_disk_file_into_meta() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file("leftover.txt", b"mine");

    let first = slave.send_and_drain(sub_ack());
    assert!(first.iter().any(|m| matches!(m, ProtocolMessage::RootReport { path, .. } if path == &p("/src"))));
    assert!(first.iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/leftover.txt"))));
    assert_eq!(slave.meta("src", &p("/src/leftover.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"mine"));
}

#[test]
fn take_rescan_stats_batches_unstated_names_before_apply() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file("leftover.txt", b"mine");

    slave.request_rescan("src").unwrap();
    let batch = slave.take_rescan_stats().unwrap();
    assert!(batch.iter().any(|n| n.host().file_name().and_then(|s| s.to_str()) == Some("leftover.txt")));
    assert!(slave.take_rescan_stats().unwrap().is_empty());
    assert!(slave.meta("src", &p("/src/leftover.txt")).unwrap().is_none());

    slave.apply_rescan_stats(batch.into_iter().map(RescanStat::inspect).collect()).unwrap();
    let hashed = slave.drain_hashes().unwrap();
    assert!(hashed.iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/leftover.txt"))));
    assert_eq!(slave.meta("src", &p("/src/leftover.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"mine"));
    assert!(matches!(
        &slave.crawl_step().unwrap()[..],
        [ProtocolMessage::RootReport { checkout_id, path, .. }] if checkout_id == "src" && path == &p("/src")
    ));
}

#[test]
fn take_rescan_stats_announces_every_file_in_a_wide_directory() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let tree = sandbox.tree(&slave.local("src"));
    for i in 0..200 {
        tree.file(&format!("f{i:03}"), b"x");
    }
    let out = slave.run_rescan_stats("src");
    let announced = out
        .iter()
        .filter(|m| matches!(m, ProtocolMessage::FileAnnounce { path, .. } if path.as_str().contains("/f")))
        .count();
    assert_eq!(announced, 200);
    for i in 0..200 {
        assert!(slave.meta("src", &p(&format!("/src/f{i:03}"))).unwrap().is_some());
    }
}

#[test]
fn dir_list_does_not_delete_while_rescan_is_still_walking() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_remote_file("src", "/src/hello.txt", b"hello");

    slave.request_rescan("src").unwrap();
    assert!(slave.send(empty_list("/src")).iter().all(|m| !matches!(m, ProtocolMessage::Delete { .. })));
    assert!(slave.meta("src", &p("/src/hello.txt")).unwrap().is_some());

    loop {
        let batch = slave.take_rescan_stats().unwrap();
        if batch.is_empty() {
            break;
        }
        slave.apply_rescan_stats(batch.into_iter().map(RescanStat::inspect).collect()).unwrap();
        let _ = slave.drain_hashes().unwrap();
    }
    let _ = slave.crawl_step().unwrap();

    assert!(matches!(
        &slave.send(empty_list("/src"))[..],
        [ProtocolMessage::FileAnnounce { path, basis: None, .. }] if path == &p("/src/hello.txt")
    ));
}

#[test]
fn dir_list_skips_delete_when_cas_accept_landed_after_the_request() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let new = slave.seed_remote_file("src", "/src/hello.txt", b"hello");

    slave.send(root_ack("src", "/src", false, empty_dir_node().into()));
    slave.send(cas_accept("src", "/src/hello.txt", Some(file_node(&new))));
    assert!(slave.send(empty_list("/src")).iter().all(|m| !matches!(m, ProtocolMessage::Delete { .. })));
    assert!(slave.meta("src", &p("/src/hello.txt")).unwrap().is_some());

    slave.send(root_ack("src", "/src", false, empty_dir_node().into()));
    assert!(matches!(
        &slave.send(empty_list("/src"))[..],
        [ProtocolMessage::FileAnnounce { path, basis: None, .. }] if path == &p("/src/hello.txt")
    ));
}

#[test]
fn root_ack_matched_true_emits_no_dir_list() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.send(sub_ack());
    assert!(slave.send(root_ack("src", "/src", true, empty_dir_node().into())).is_empty());
}

#[test]
fn root_ack_matched_false_requests_central_listing() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.send(sub_ack());
    assert!(matches!(
        &slave.send(root_ack("src", "/src", false, empty_dir_node().into()))[..],
        [ProtocolMessage::DirListRequest { checkout_id, path, .. }] if checkout_id == "src" && path == &p("/src")
    ));
}

#[test]
fn dir_list_master_only_file_pulls_without_conflict_sidecar() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[hello]));
    slave.send(sub_ack());

    let new = file_meta(hello);
    assert!(matches!(
        &slave.send(dir_list_resp("src", "/src", None, vec![dir_file("hello.txt", &new)], false))[..],
        [ProtocolMessage::DirListRequest { checkout_id, path, .. }] if checkout_id == "src" && path == &p("/src/hello.txt")
    ));
    slave.send(announce("src", "/src/hello.txt", new, None));

    let local = slave.local("src");
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), hello);
    assert!(!conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash_bytes(hello)).exists());
}

#[test]
fn dir_list_kind_change_file_to_dir_replaces_the_local_file() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_remote_file("src", "/src/hello.txt", b"hello");

    assert!(matches!(
        &slave.send(dir_list_resp("src", "/src", None, vec![dir_child_dir("hello.txt", empty_dir_node())], false))[..],
        [ProtocolMessage::DirListRequest { path, .. }] if path == &p("/src/hello.txt")
    ));
    let host = slave.local("src").join("hello.txt");
    assert!(host.is_dir() && std::fs::read(&host).is_err());
}

#[test]
fn dir_list_slave_only_leftover_announces_create() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file("leftover.txt", b"mine");
    slave.note_local("src", LocalEvent::Changed(p("/src/leftover.txt"))).unwrap();

    assert!(matches!(
        &slave.send(empty_list("/src"))[..],
        [ProtocolMessage::FileAnnounce { checkout_id, path, new, basis: None }]
            if checkout_id == "src" && path == &p("/src/leftover.txt") && new.content_hash() == hash_bytes(b"mine")
    ));
}

#[test]
fn dir_list_slave_only_nested_dir_announces_the_nested_file() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file("photos/album/shot.jpg", b"img");
    slave.send(sub_ack());

    for (dir, child) in [("/src", "/src/photos"), ("/src/photos", "/src/photos/album")] {
        assert!(matches!(
            &slave.send(empty_list(dir))[..],
            [ProtocolMessage::FileAnnounce { path, basis: None, .. }, ProtocolMessage::DirListRequest { path: walk, after: None, .. }]
                if path == &p(child) && walk == &p(child)
        ));
    }
    assert!(matches!(
        &slave.send_and_drain(empty_list("/src/photos/album"))[..],
        [ProtocolMessage::FileAnnounce { path, new, basis: None, .. }]
            if path == &p("/src/photos/album/shot.jpg") && new.content_hash() == hash_bytes(b"img")
    ));
}

#[test]
fn dir_list_slave_only_nested_dir_does_not_duplicate_announces() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file("a/b/c/leaf.txt", b"leaf");
    slave.rescan("src").unwrap();

    let mut queue = std::collections::VecDeque::from([p("/src")]);
    let mut announced = Vec::new();
    while let Some(dir) = queue.pop_front() {
        for msg in slave.send_and_drain(empty_list(dir.as_str())) {
            match msg {
                ProtocolMessage::FileAnnounce { path, .. } => announced.push(path),
                ProtocolMessage::DirListRequest { path, .. } => queue.push_back(path),
                other => panic!("unexpected message: {other:?}"),
            }
        }
    }
    assert_eq!(announced, vec![p("/src/a"), p("/src/a/b"), p("/src/a/b/c"), p("/src/a/b/c/leaf.txt")]);
}

#[test]
fn dir_list_slave_only_with_last_synced_equal_local_announces() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let new = slave.seed_remote_file("src", "/src/hello.txt", b"hello");
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&new)));

    assert!(matches!(
        &slave.send_and_drain(empty_list("/src"))[..],
        [ProtocolMessage::FileAnnounce { checkout_id, path, new: a, basis: None }]
            if checkout_id == "src" && path == &p("/src/hello.txt") && a.content_hash() == hash_bytes(b"hello")
    ));
    assert!(slave.local("src").join("hello.txt").is_file());
}

#[test]
fn dir_list_under_an_unapplied_epoch_drops_the_local_file() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_remote_file("src", "/src/hello.txt", b"hello");
    slave.send(sealed_epoch("/src", EpochId::random(), 1));

    assert!(slave.send_and_drain(empty_list("/src")).is_empty());
    assert!(!slave.local("src").join("hello.txt").exists());
}

#[test]
fn a_matched_root_ack_stores_the_generation_so_the_file_stays() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_remote_file("src", "/src/hello.txt", b"hello");

    let epoch_id = EpochId::random();
    let epochs = sealed_epoch("/src", epoch_id, 1);
    slave.send(epochs.clone());
    assert!(slave.send(cleared("src", "/src", epoch_id, 1)).is_empty());
    let _ = slave.subscribe();
    slave.send(epochs);

    assert!(matches!(
        &slave.send_and_drain(empty_list("/src"))[..],
        [ProtocolMessage::FileAnnounce { path, basis: None, .. }] if path == &p("/src/hello.txt")
    ));
    assert!(slave.local("src").join("hello.txt").is_file());
}

#[test]
fn dir_list_outside_the_epoch_still_announces_with_basis_none() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_remote_file("src", "/src/hello.txt", b"hello");
    slave.send(sealed_epoch("/other", EpochId::random(), 1));

    assert!(matches!(
        &slave.send_and_drain(empty_list("/src"))[..],
        [ProtocolMessage::FileAnnounce { path, new, basis: None, .. }]
            if path == &p("/src/hello.txt") && new.content_hash() == hash_bytes(b"hello")
    ));
    assert!(slave.local("src").join("hello.txt").is_file());
}

#[test]
fn dir_list_slave_only_dir_with_last_synced_equal_local_announces() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let dir = slave.seed_remote_dir("src", "/src/nested");
    assert_eq!(slave.last_synced("src", &p("/src/nested")).unwrap(), Some(file_node(&dir)));

    assert!(matches!(
        &slave.send_and_drain(empty_list("/src"))[..],
        [
            ProtocolMessage::FileAnnounce { checkout_id, path, basis: None, .. },
            ProtocolMessage::DirListRequest { path: walk, .. },
        ] if checkout_id == "src" && path == &p("/src/nested") && walk == &p("/src/nested")
    ));
}

#[test]
fn dir_list_page_with_more_does_not_delete_later_names() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let new = slave.seed_remote_file("src", "/src/hello.txt", b"hello");

    assert!(matches!(
        &slave.send(dir_list_resp("src", "/src", None, vec![dir_file("aaa", &new)], true))[..],
        [
            ProtocolMessage::DirListRequest { path: pull, after: None, .. },
            ProtocolMessage::DirListRequest { path: again, after: Some(cursor), .. },
        ] if pull == &p("/src/aaa") && again == &p("/src") && cursor.as_str() == "aaa"
    ));
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&new)));
}

#[test]
fn subscribe_ack_reports_and_announces_before_walk_finishes() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let tree = sandbox.tree(&slave.local("src"));
    for i in 0..80 {
        tree.file(&format!("f{i:02}.txt"), format!("b{i}").as_bytes());
    }

    let first = slave.send(sub_ack());
    assert!(slave.crawl_pending());
    assert!(first.iter().any(|m| matches!(m, ProtocolMessage::RootReport { .. })));
    assert!(slave.drain_hashes().unwrap().iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { .. })));

    let rest = slave.finish_crawl().unwrap();
    assert!(rest.iter().any(|m| matches!(
        m, ProtocolMessage::RootReport { path, root, .. } if path == &p("/src") && *root != empty_dir_node().into()
    )));
    assert!(!slave.crawl_pending());
    assert!(slave.meta("src", &p("/src/f79.txt")).unwrap().is_some());
}

#[test]
fn second_subscribe_ack_emits_root_report_again() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let first = slave.send(sub_ack());
    let second = slave.send(sub_ack());
    assert!(matches!(
        (&first[..], &second[..]),
        ([ProtocolMessage::RootReport { root: a, .. }], [ProtocolMessage::RootReport { root: b, path, .. }])
            if a == b && path == &p("/src")
    ));
}

#[test]
fn rescan_skips_arborsync_tmp_under_checkout_local() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let tree = sandbox.tree(&slave.local("src"));
    tree.file(&format!("{RESERVED_TMP}/scratch"), b"tmp");
    tree.file("keep.txt", b"keep");
    slave.rescan("src").unwrap();
    assert!(slave.meta("src", &p("/src/keep.txt")).unwrap().is_some());
    assert!(slave.meta("src", &p("/src/.arborsync-tmp/scratch")).unwrap().is_none());
}

#[test]
fn rescan_does_not_change_last_synced() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let new = slave.seed_remote_file("src", "/src/hello.txt", b"hello");
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&new)));
    slave.rescan("src").unwrap();
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&new)));
}

#[test]
fn a_write_after_rescan_keeps_last_synced_when_a_sibling_was_deleted() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");

    let keep = slave.seed_local_src("keep.txt", b"keep");
    slave.seed_local_src("gone.txt", b"gone");
    std::fs::remove_file(local.join("gone.txt")).unwrap();
    slave.rescan("src").unwrap();
    assert!(slave.meta("src", &p("/src/gone.txt")).unwrap().is_none());

    std::fs::write(local.join("keep.txt"), b"keep-2").unwrap();
    slave.note_local("src", LocalEvent::Changed(p("/src/keep.txt"))).unwrap();
    slave.rescan("src").unwrap();
    assert_eq!(slave.last_synced("src", &p("/src/keep.txt")).unwrap(), Some(file_node(&keep)));
}

#[test]
fn rescan_keeps_a_file_when_the_checkout_cannot_be_listed() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    let tree = sandbox.tree(&local);
    tree.file("keep.txt", b"keep");
    tree.file("gone.txt", b"gone");
    slave.rescan("src").unwrap();
    std::fs::remove_file(local.join("gone.txt")).unwrap();
    slave.rescan("src").unwrap();
    assert!(slave.meta("src", &p("/src/gone.txt")).unwrap().is_none());
    assert!(slave.meta("src", &p("/src/keep.txt")).unwrap().is_some());

    std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o000)).unwrap();
    let rescanned = slave.rescan("src");
    std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o755)).unwrap();
    rescanned.unwrap();
    assert!(slave.meta("src", &p("/src/keep.txt")).unwrap().is_some());
}

#[test]
fn subscribe_ack_repairs_a_stale_parent_before_listing() {
    let sandbox = SyncSandbox::new();
    let local = sandbox.add_checkout("dev-alice", "src");
    let tree = sandbox.tree(&local);
    for i in 0..80 {
        tree.file(&format!("f{i:02}.txt"), format!("b{i}").as_bytes());
    }
    tree.file("mid/brief.md", b"brief");
    let mid = local.join("mid");

    let ck = CheckoutId::new("src");
    let empty = empty_dir_node();
    let stale_src = dir_node(&[dir_child_dir("mid", empty)]);
    let stale_root = dir_node(&[dir_child_dir("src", stale_src)]);
    let store = mem_store();
    store
        .write_batch(|b| {
            b.put_meta(&ck, &p("/"), &FileMetadata::directory(0, 0o040755))?;
            b.put_meta(&ck, &p("/src"), &meta::collect_from_path(&local).unwrap().unwrap())?;
            b.put_meta(&ck, &p("/src/mid"), &meta::collect_from_path(&mid).unwrap().unwrap())?;
            b.put_meta(&ck, &p("/src/mid/brief.md"), &meta::collect_from_path(&mid.join("brief.md")).unwrap().unwrap())?;
            b.put_dir_node(&ck, &p("/src/mid"), empty)?;
            b.put_dir_node(&ck, &p("/src"), stale_src)?;
            b.put_dir_node(&ck, &p("/"), stale_root)?;
            Ok(())
        })
        .unwrap();

    let mut slave = sandbox.open_slave_with_store("dev-alice", &[("src", "/src", &local)], store, MemoryContent::new());
    slave.send(sub_ack());
    let listed = slave.send(dir_list_resp("src", "/src", None, vec![dir_child_dir("mid", empty)], false));
    assert!(listed.iter().any(|m| matches!(m, ProtocolMessage::DirListRequest { path, .. } if path == &p("/src/mid"))));
}

#[test]
fn subscribe_ack_dir_list_does_not_overwrite_offline_edit_before_hash_finishes() {
    let sandbox = SyncSandbox::new();
    let (v2, v3) = (b"v2-master", b"v3-offline-edit");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[v2]));
    let local = slave.local("src");

    slave.seed_remote_file("src", "/src/doc.txt", b"v1-synced");
    std::fs::write(local.join("doc.txt"), v3).unwrap();
    let _ = slave.send(sub_ack());

    let v2_meta = file_meta_at(v2, MTIME + 1, 0o100644);
    let reqs = slave.send(dir_list_resp("src", "/src", None, vec![dir_file("doc.txt", &v2_meta)], false));
    if reqs.iter().any(|m| matches!(m, ProtocolMessage::DirListRequest { path, .. } if path == &p("/src/doc.txt"))) {
        slave.send(announce("src", "/src/doc.txt", v2_meta, None));
    }

    let sidecar = conflict_sidecar_path(&local, &p("/src/doc.txt"), &hash_bytes(v3));
    assert!(std::fs::read(local.join("doc.txt")).unwrap() == v3 || sidecar.is_file());
}

#[test]
fn subscribe_ack_dir_list_does_not_overwrite_unwalked_local_file() {
    let sandbox = SyncSandbox::new();
    let (master_bytes, local_bytes) = (b"master-copy", b"local-unwalked-copy");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[master_bytes]));
    let local = slave.local("src");
    for i in 0..80 {
        sandbox.tree(&local).file(&format!("f{i:02}.txt"), local_bytes);
    }

    let _ = slave.send(sub_ack());
    let target_name = (0..80)
        .map(|i| format!("f{i:02}.txt"))
        .find(|n| slave.meta("src", &p(&format!("/src/{n}"))).unwrap().is_none())
        .expect("at least one unindexed file");
    let target_str = format!("/src/{target_name}");
    let master_meta = file_meta(master_bytes);
    let reqs = slave.send(dir_list_resp("src", "/src", None, vec![dir_file(&target_name, &master_meta)], false));
    if reqs.iter().any(|m| matches!(m, ProtocolMessage::DirListRequest { path, .. } if path == &p(&target_str))) {
        slave.send(announce("src", &target_str, master_meta, None));
    }

    let sidecar = conflict_sidecar_path(&local, &p(&target_str), &hash_bytes(local_bytes));
    assert!(std::fs::read(local.join(&target_name)).unwrap() == local_bytes || sidecar.is_file());
}

#[test]
fn pending_pull_announce_sidecars_local_edit_made_before_announce_arrives() {
    let sandbox = SyncSandbox::new();
    let (v2, v3) = (b"v2-master", b"v3-local-edit");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[v2]));
    let local = slave.local("src");
    slave.seed_remote_file("src", "/src/doc.txt", b"v1-synced");

    let v2_meta = file_meta_at(v2, MTIME + 1, 0o100644);
    let reqs = slave.send(dir_list_resp("src", "/src", None, vec![dir_file("doc.txt", &v2_meta)], false));
    assert!(reqs.iter().any(|m| matches!(m, ProtocolMessage::DirListRequest { path, .. } if path == &p("/src/doc.txt"))));

    std::fs::write(local.join("doc.txt"), v3).unwrap();
    slave.note_local("src", LocalEvent::Changed(p("/src/doc.txt"))).unwrap();
    slave.send(announce("src", "/src/doc.txt", v2_meta, None));

    assert_eq!(std::fs::read(local.join("doc.txt")).unwrap(), v2);
    assert_eq!(std::fs::read(conflict_sidecar_path(&local, &p("/src/doc.txt"), &hash_bytes(v3))).unwrap(), v3);
}

#[test]
fn restore_drop_local_sidecars_unsynced_file() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    let unsynced = b"brand-new-unsynced-notes";
    sandbox.tree(&local).file("notes.txt", unsynced);
    slave.note_local("src", LocalEvent::Changed(p("/src/notes.txt"))).unwrap();
    assert_eq!(slave.last_synced("src", &p("/src/notes.txt")).unwrap(), None);

    slave.send(sealed_epoch("/src", EpochId::random(), 1));
    assert_eq!(slave.adopt_central("src", None, true).unwrap().0, 1);
    slave.send(empty_list("/src"));

    assert!(!local.join("notes.txt").exists());
    assert_eq!(std::fs::read(conflict_sidecar_path(&local, &p("/src/notes.txt"), &hash_bytes(unsynced))).unwrap(), unsynced);
}

#[test]
fn restore_drop_local_sidecars_modified_and_unsynced_files_inside_dir() {
    let sandbox = SyncSandbox::new();
    let (v2, brand_new) = (b"v2-edited-locally", b"brand-new-in-dir");
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");

    slave.seed_remote_dir("src", "/src/folder");
    slave.seed_remote_file("src", "/src/folder/edited.txt", b"v1-synced");
    std::fs::write(local.join("folder/edited.txt"), v2).unwrap();
    slave.note_local("src", LocalEvent::Changed(p("/src/folder/edited.txt"))).unwrap();
    sandbox.tree(&local).file("folder/sub/new.txt", brand_new);
    slave.note_local("src", LocalEvent::Changed(p("/src/folder/sub/new.txt"))).unwrap();

    slave.send(sealed_epoch("/src", EpochId::random(), 1));
    slave.send(empty_list("/src"));

    assert!(!local.join("folder").exists());
    assert_eq!(std::fs::read(conflict_sidecar_path(&local, &p("/src/folder/edited.txt"), &hash_bytes(v2))).unwrap(), v2);
    assert_eq!(std::fs::read(conflict_sidecar_path(&local, &p("/src/folder/sub/new.txt"), &hash_bytes(brand_new))).unwrap(), brand_new);
}

#[test]
fn steady_kind_mismatch_without_last_synced_does_not_wipe_local_dir_without_sidecar() {
    let sandbox = SyncSandbox::new();
    let (local_bytes, master_bytes) = (b"important-local-child", b"master-file-at-same-name");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[master_bytes]));
    let local = slave.local("src");

    sandbox.tree(&local).file("item/keep.txt", local_bytes);
    slave.rescan("src").unwrap();
    assert_eq!(slave.last_synced("src", &p("/src/item")).unwrap(), None);

    let out = slave.send(dir_list_resp("src", "/src", None, vec![dir_file("item", &file_meta(master_bytes))], false));
    let sidecar = conflict_sidecar_path(&local, &p("/src/item/keep.txt"), &hash_bytes(local_bytes));
    assert!(local.join("item/keep.txt").is_file() || sidecar.is_file(), "wiped local dir without sidecar; out={out:?}");
}

#[test]
fn matched_root_ack_on_one_checkout_does_not_mark_epoch_applied_for_overlapping_checkout() {
    let sandbox = SyncSandbox::new();
    let mut slave = backup_slave(&sandbox, MemoryContent::new());
    slave.seed_remote_file("bak", "/src/old.txt", b"pre-restore-deleted-file");
    assert!(slave.local("bak").join("src/old.txt").is_file());

    let epoch_id = EpochId::random();
    let epochs = sealed_epoch("/src", epoch_id, 1);
    slave.send(epochs.clone());
    slave.send(cleared("src", "/src", epoch_id, 1));

    let _ = slave.subscribe();
    slave.send(epochs);

    let out = slave.send_and_drain(dir_list_resp("bak", "/src", None, vec![], false));
    assert!(!out.iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { .. })), "out={out:?}");
    assert!(!slave.local("bak").join("src/old.txt").exists());
}

#[test]
fn reset_session_state_unblocks_rescan_after_aborted_mid_stat_and_mid_hash() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    sandbox.tree(&local).file("a.txt", b"alpha");
    sandbox.tree(&local).file("b.txt", b"beta");

    // 1) Abort mid-stat.
    slave.request_rescan("src").unwrap();
    let dropped = slave.take_rescan_stats().unwrap();
    assert!(!dropped.is_empty() && !slave.rescan_wants_stat());
    drop(dropped);

    slave.reset_session_state();
    let _ = slave.subscribe();
    let _ = slave.send(sub_ack());
    let _ = slave.drain_hashes().unwrap();
    let _ = slave.finish_crawl().unwrap();
    assert_eq!(slave.meta("src", &p("/src/a.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"alpha"));
    assert_eq!(slave.meta("src", &p("/src/b.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"beta"));

    // 2) Abort mid-hash.
    sandbox.tree(&local).file("c.txt", b"gamma");
    sandbox.tree(&local).file("d.txt", b"delta");
    slave.request_rescan("src").unwrap();
    while let batch = slave.take_rescan_stats().unwrap() && !batch.is_empty() {
        slave.apply_rescan_stats(batch.into_iter().map(RescanStat::inspect).collect()).unwrap();
    }
    let dropped_jobs = slave.take_hash_jobs();
    assert_eq!(dropped_jobs.len(), 2);
    drop(dropped_jobs);
    assert!(!slave.should_step_crawl(false));

    slave.reset_session_state();
    assert!(!slave.crawl_pending());
    let _ = slave.subscribe();
    let _ = slave.send(sub_ack());
    let _ = slave.drain_hashes().unwrap();
    let _ = slave.finish_crawl().unwrap();
    assert_eq!(slave.meta("src", &p("/src/c.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"gamma"));
    assert_eq!(slave.meta("src", &p("/src/d.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"delta"));
}

#[test]
fn apply_rescan_stats_mid_batch_error_aborts_walk_instead_of_wedging() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let local = slave.local("src");
    sandbox.tree(&local).file("good.txt", b"ok");
    sandbox.tree(&local).file("locked/secret.txt", b"hidden");

    slave.request_rescan("src").unwrap();
    let locked_dir = local.join("locked");
    let mut hit_err = false;
    loop {
        let batch = slave.take_rescan_stats().unwrap();
        if batch.is_empty() {
            break;
        }
        if batch.iter().any(|s| s.host().file_name().and_then(|n| n.to_str()) == Some("secret.txt")) {
            std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
            let stated = batch.into_iter().map(RescanStat::inspect).collect();
            std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            if slave.apply_rescan_stats(stated).is_err() {
                hit_err = true;
                break;
            }
        } else {
            slave.apply_rescan_stats(batch.into_iter().map(RescanStat::inspect).collect()).unwrap();
            let _ = slave.drain_hashes().unwrap();
        }
    }
    if hit_err {
        assert!(!slave.crawl_pending());
    } else {
        slave.abort_rescan("src");
    }

    slave.request_rescan("src").unwrap();
    let _ = slave.finish_crawl().unwrap();
    assert_eq!(slave.meta("src", &p("/src/good.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"ok"));
    assert_eq!(slave.meta("src", &p("/src/locked/secret.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"hidden"));
}

#[test]
fn commit_rescan_staleness_guard_preserves_concurrent_remote_update_and_delete() {
    let sandbox = SyncSandbox::new();
    let (v2, slow_v2) = (b"version-2-newer-remote", b"slow-file-remote-v2");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[v2, slow_v2]));
    let local = slave.local("src");

    let keep_v1 = slave.seed_remote_file("src", "/src/keep.txt", b"version-1-bytes");
    let del_meta = slave.seed_remote_file("src", "/src/del.txt", b"deleted-concurrently");
    let slow_meta = slave.seed_remote_file("src", "/src/slow.txt", b"slow-file-v1");

    std::fs::write(local.join("slow.txt"), b"slow-local-edit-longer").unwrap();
    slave.request_rescan("src").unwrap();
    while slave.rescan_wants_stat() {
        let stated = slave.take_rescan_stats().unwrap().into_iter().map(RescanStat::inspect).collect();
        let _ = slave.apply_rescan_stats(stated).unwrap();
    }
    let hash_jobs = slave.take_hash_jobs();
    assert_eq!(hash_jobs.len(), 1);
    let stale_done = hash_jobs.into_iter().next().unwrap().run();

    let keep_v2 = file_meta_at(v2, MTIME + 2, 0o100644);
    let slow_remote = file_meta_at(slow_v2, MTIME + 3, 0o100644);
    slave.send(announce("src", "/src/keep.txt", keep_v2.clone(), Some(file_node(&keep_v1))));
    slave.send(delete_msg("src", "/src/del.txt", file_node(&del_meta)));
    slave.send(announce("src", "/src/slow.txt", slow_remote.clone(), Some(file_node(&slow_meta))));

    let _ = slave.commit_hashed(stale_done).unwrap();
    let _ = slave.finish_crawl().unwrap();
    assert_eq!(slave.meta("src", &p("/src/keep.txt")).unwrap(), Some(keep_v2));
    assert_eq!(slave.meta("src", &p("/src/del.txt")).unwrap(), None);
    assert_eq!(slave.meta("src", &p("/src/slow.txt")).unwrap(), Some(slow_remote));
}

#[test]
fn slave_on_dir_list_cursor_pagination_reconciles_each_page_window_and_local_tail() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let tree = sandbox.tree(&slave.local("src"));
    for (f, b) in [
        ("a_local_only.txt", b"a-local".as_slice()),
        ("b_shared.txt", b"b-same"),
        ("d_mid_local.txt", b"d-local"),
        ("z_tail_local.txt", b"z-local"),
    ] {
        tree.file(f, b);
    }
    let _ = slave.send_and_drain(sub_ack());

    let b_meta = slave.meta("src", &p("/src/b_shared.txt")).unwrap().unwrap();
    let c_master = dir_file("c_master_only.txt", &file_meta(b"ccc"));
    let e_master = dir_file("e_master_only.txt", &file_meta(b"eee"));

    let page1 = slave.send_and_drain(dir_list_resp(
        "src", "/src", None, vec![dir_file("b_shared.txt", &b_meta), c_master], true,
    ));
    assert!(page1.iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/a_local_only.txt"))));
    assert!(page1.iter().any(|m| matches!(m, ProtocolMessage::DirListRequest { path, after: None, .. } if path == &p("/src/c_master_only.txt"))));
    assert!(page1.iter().any(|m| matches!(m, ProtocolMessage::DirListRequest { path, after: Some(c), .. } if path == &p("/src") && c == &name("c_master_only.txt"))));
    assert!(!page1.iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/d_mid_local.txt") || path == &p("/src/z_tail_local.txt"))));

    let page2 = slave.send_and_drain(dir_list_resp("src", "/src", Some("c_master_only.txt"), vec![e_master], false));
    assert!(page2.iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/d_mid_local.txt"))));
    assert!(page2.iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/z_tail_local.txt"))));
    assert!(page2.iter().any(|m| matches!(m, ProtocolMessage::DirListRequest { path, after: None, .. } if path == &p("/src/e_master_only.txt"))));
    assert!(!page2.iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/a_local_only.txt"))));
}

#[test]
fn restore_authority_blocks_announces_and_defers_epoch_seal_until_rescan_finishes() {
    let sandbox = SyncSandbox::new();
    let store = mem_store();
    let src_dir = sandbox.add_checkout("dev-alice", "src");
    let mut slave = sandbox.open_slave_with_store("dev-alice", &[("src", "/src", &src_dir)], store.clone(), MemoryContent::new());
    let local = slave.local("src");
    let ck = CheckoutId::new("src");

    slave.seed_remote_file("src", "/src/a.txt", b"restored-v1");
    std::fs::write(local.join("a.txt"), b"offline-edit-v2").unwrap();
    std::fs::write(local.join("offline.txt"), b"offline-only").unwrap();

    let epoch_id = EpochId::random();
    let _ = slave.subscribe();
    slave.send(sealed_epoch("/src", epoch_id, 1));
    let ack_msgs = slave.send(sub_ack());
    assert!(!ack_msgs.iter().any(|m| matches!(
        m, ProtocolMessage::FileAnnounce { .. } | ProtocolMessage::Delete { .. } | ProtocolMessage::Rename { .. }
    )));

    let jobs = slave.take_hash_jobs();
    assert!(!jobs.is_empty());
    slave.send(root_ack("src", "/src", true, empty_dir_node().into()));
    assert_eq!(store.applied_recovery(&ck, &p("/src")).unwrap(), None);

    std::fs::write(local.join("watch_edit.txt"), b"watch").unwrap();
    assert!(slave.note_local("src", LocalEvent::Changed(p("/src/watch_edit.txt"))).unwrap().is_empty());
    std::fs::rename(local.join("watch_edit.txt"), local.join("watch_moved.txt")).unwrap();
    assert!(slave.note_local("src", LocalEvent::Renamed { from: p("/src/watch_edit.txt"), to: p("/src/watch_moved.txt") }).unwrap().is_empty());
    std::fs::remove_file(local.join("watch_moved.txt")).unwrap();
    assert!(slave.note_local("src", LocalEvent::Removed(p("/src/watch_moved.txt"))).unwrap().is_empty());

    assert!(slave.commit_hashed_batch(jobs.into_iter().map(|n| n.run())).unwrap().is_empty());
    let crawl_out = slave.finish_crawl().unwrap();
    assert!(!crawl_out.iter().any(|m| matches!(m, ProtocolMessage::FileAnnounce { .. })));
    assert!(crawl_out.iter().any(|m| matches!(
        m, ProtocolMessage::RecoveryRootReport { checkout_id, .. } | ProtocolMessage::RootReport { checkout_id, .. } if checkout_id == "src"
    )));

    slave.send(cleared("src", "/src", epoch_id, 1));
    assert_eq!(store.applied_recovery(&ck, &p("/src")).unwrap(), Some(AppliedEpochRecord { epoch_id, seq: 1 }));
}

#[test]
fn multi_checkout_subscribe_ack_emits_no_duplicate_root_reports() {
    let sandbox = SyncSandbox::new();
    let dir_a = sandbox.add_checkout("dev-alice", "a");
    let dir_b = sandbox.add_checkout("dev-alice", "b");
    sandbox.tree(&dir_b).file("pending.txt", b"needs-hash");

    let mut slave = sandbox.open_slave_with_store(
        "dev-alice",
        &[("a", "/a", &dir_a), ("b", "/b", &dir_b)],
        mem_store(),
        MemoryContent::new(),
    );
    let _ = slave.subscribe();
    let msgs = slave.send(subscribe_ack(&[
        ("a", "/a", empty_dir_node().into()),
        ("b", "/b", empty_dir_node().into()),
    ]));
    for ck in ["a", "b"] {
        let count = msgs
            .iter()
            .filter(|m| matches!(m, ProtocolMessage::RootReport { checkout_id, .. } if checkout_id == ck))
            .count();
        assert_eq!(count, 1, "checkout {ck} must emit 1 RootReport: {msgs:?}");
    }
}

#[test]
fn apply_dir_child_skips_reserved_names_on_non_root_checkout() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let out = slave.send_and_drain(dir_list_resp(
        "src",
        "/src",
        None,
        vec![
            dir_child_dir(".arborsync-conflicts", empty_dir_node()),
            dir_child_dir(".arborsync-tmp", empty_dir_node()),
            dir_file("real.txt", &file_meta(b"real")),
        ],
        false,
    ));
    let requested: Vec<_> = out
        .iter()
        .filter_map(|m| match m {
            ProtocolMessage::DirListRequest { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(requested, vec![p("/src/real.txt")]);
    assert_eq!(slave.meta("src", &p("/src/.arborsync-tmp")).unwrap(), None);
    assert_eq!(slave.meta("src", &p("/src/.arborsync-conflicts")).unwrap(), None);
}
