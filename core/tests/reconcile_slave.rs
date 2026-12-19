use std::os::unix::fs::PermissionsExt;

use arborsync_core::LocalEvent;
use arborsync_core::merkle::{empty_dir_node, file_node};
use arborsync_core::meta::hash_bytes;
use arborsync_core::path::{RESERVED_TMP, conflict_sidecar_path};
use arborsync_core::protocol::{ChangeEntry, ChangeKind, ProtocolMessage};
use arborsync_core::slave::RescanStat;
use arborsync_core::test_support::{
    MTIME, MemoryContent, SyncSandbox, alice_slave, changes_deleted, changes_present, dir_meta,
    file_meta, file_meta_at, mem_store, p, root_ack, subscribe_ack, subscribe_ack_empty,
};

fn sub_ack() -> ProtocolMessage {
    subscribe_ack_empty("src", "/src")
}

fn snap_resp(entries: Vec<ChangeEntry>, next_seq: u64, master_seq: u64) -> ProtocolMessage {
    ProtocolMessage::ChangesResponse {
        checkout_id: "src".into(),
        entries,
        next_seq,
        next_after_path: None,
        master_seq,
        truncated: false,
    }
}

#[test]
fn subscribe_ack_on_empty_checkout_reports_empty_dir() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    assert!(matches!(
        &slave.send(sub_ack())[..],
        [ProtocolMessage::RootReport { checkout_id, path, root, seq: 0, conflicts: 0 }]
            if checkout_id == "src" && path == &p("/src") && *root == empty_dir_node().into()
    ));
}

#[test]
fn subscribe_ack_rescans_leftover_disk_file_into_meta() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file("leftover.txt", b"mine");

    let first = slave.send_and_drain(sub_ack());
    let first = slave.settle_offers(first);
    assert!(first.iter().any(|m| matches!(m, ProtocolMessage::RootReport { path, .. } if path == &p("/src"))));
    assert!(first.iter().any(|m| matches!(m, ProtocolMessage::Commit { ops, .. } if ops.len() == 1 && ops[0].path == p("/src/leftover.txt"))));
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
    let hashed = slave.settle_offers(hashed);
    assert!(hashed.iter().any(|m| matches!(m, ProtocolMessage::Commit { ops, .. } if ops.len() == 1 && ops[0].path == p("/src/leftover.txt"))));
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
    let out = slave.settle_offers(out);
    let announced = out
        .iter()
        .filter(|m| matches!(m, ProtocolMessage::Commit { ops, .. } if ops.len() == 1 && ops[0].path.as_str().contains("/f")))
        .count();
    assert_eq!(announced, 200);
    for i in 0..200 {
        assert!(slave.meta("src", &p(&format!("/src/f{i:03}"))).unwrap().is_some());
    }
}

#[test]
fn snapshot_delete_wins_over_offline_edit_and_moves_to_conflicts() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_remote_file("src", "/src/hello.txt", b"hello");
    // Modify locally while offline before snapshot runs (master deleted hello.txt).
    let local = slave.local("src");
    std::fs::write(local.join("hello.txt"), b"edited-offline").unwrap();

    let seq = slave.synced_seq("src").unwrap();
    let reqs = slave.send(root_ack("src", "/src", false, seq));
    assert!(matches!(
        &reqs[..],
        [ProtocolMessage::GetChanges { checkout_id, since_seq: 0, after_path: None, .. }] if checkout_id == "src"
    ));
    let out = slave.send_and_drain(snap_resp(vec![], seq, seq));
    let out = slave.settle_offers(out);
    assert!(out.iter().all(|m| !matches!(m, ProtocolMessage::Commit { .. })));
    assert!(!local.join("hello.txt").exists());
    assert!(slave.meta("src", &p("/src/hello.txt")).unwrap().is_none());
    let sc = conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash_bytes(b"edited-offline"));
    assert_eq!(std::fs::read(&sc).unwrap(), b"edited-offline");
}

#[test]
fn snapshot_sweep_drops_synced_unchanged_file_and_dir_absent_on_master() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_remote_file("src", "/src/hello.txt", b"hello");
    slave.seed_remote_dir("src", "/src/nested");

    let seq = slave.synced_seq("src").unwrap();
    let reqs = slave.send(root_ack("src", "/src", false, seq));
    assert!(matches!(&reqs[..], [ProtocolMessage::GetChanges { since_seq: 0, .. }]));
    let out = slave.send_and_drain(snap_resp(vec![], seq, seq));
    assert!(out.iter().all(|m| !matches!(m, ProtocolMessage::Commit { .. })));
    assert!(slave.meta("src", &p("/src/hello.txt")).unwrap().is_none());
    assert!(!slave.local("src").join("hello.txt").exists());
    assert!(slave.meta("src", &p("/src/nested")).unwrap().is_none());
    assert!(!slave.local("src").join("nested").exists());
}

#[test]
fn root_ack_matched_true_emits_no_get_changes() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.send(sub_ack());
    assert!(slave.send(root_ack("src", "/src", true, 0)).is_empty());
}

#[test]
fn root_ack_matched_false_at_same_seq_triggers_snapshot_from_zero() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.send(sub_ack());
    assert!(matches!(
        &slave.send(root_ack("src", "/src", false, 0))[..],
        [ProtocolMessage::GetChanges { checkout_id, since_seq: 0, .. }] if checkout_id == "src"
    ));
}

#[test]
fn snapshot_master_only_file_pulls_without_conflict_sidecar() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[hello]));
    slave.send(sub_ack());

    let new = file_meta(hello);
    let _ = slave.send(root_ack("src", "/src", false, 0));
    let _ = slave.send(snap_resp(
        vec![ChangeEntry {
            path: p("/src/hello.txt"),
            seq: 1,
            kind: ChangeKind::Present(new),
        }],
        1,
        1,
    ));

    let local = slave.local("src");
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), hello);
    assert!(!conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash_bytes(hello)).exists());
}

#[test]
fn snapshot_kind_change_file_to_dir_replaces_the_local_file() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    slave.seed_remote_file("src", "/src/hello.txt", b"hello");

    let seq = slave.synced_seq("src").unwrap();
    let _ = slave.send(root_ack("src", "/src", false, seq));
    let _ = slave.send(snap_resp(
        vec![ChangeEntry {
            path: p("/src/hello.txt"),
            seq: seq + 1,
            kind: ChangeKind::Present(dir_meta()),
        }],
        seq + 1,
        seq + 1,
    ));
    let host = slave.local("src").join("hello.txt");
    assert!(host.is_dir() && std::fs::read(&host).is_err());
}

#[test]
fn snapshot_slave_only_nested_dir_announces_parent_before_child_without_duplicates() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file("a/b/c/leaf.txt", b"leaf");
    let rescan_msgs = slave.rescan("src").unwrap();
    let _ = slave.settle_offers(rescan_msgs);
    slave.reset_session_state();

    let _ = slave.send(root_ack("src", "/src", false, 0));
    let out = slave.send_and_drain(snap_resp(vec![], 0, 0));
    let announced: Vec<_> = slave
        .settle_offers(out)
        .into_iter()
        .filter_map(|m| match m {
            ProtocolMessage::Commit { mut ops, .. } if ops.len() == 1 => Some(ops.remove(0).path),
            _ => None,
        })
        .collect();
    assert_eq!(announced, vec![p("/src/a"), p("/src/a/b"), p("/src/a/b/c"), p("/src/a/b/c/leaf.txt")]);
}

#[test]
fn snapshot_skips_reserved_names_on_non_root_checkout() {
    let sandbox = SyncSandbox::new();
    let real = b"real";
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[real]));
    let _ = slave.send(root_ack("src", "/src", false, 0));
    let _ = slave.send(snap_resp(
        vec![
            ChangeEntry {
                path: p("/src/.arborsync-conflicts"),
                seq: 1,
                kind: ChangeKind::Present(dir_meta()),
            },
            ChangeEntry {
                path: p("/src/.arborsync-tmp"),
                seq: 2,
                kind: ChangeKind::Present(dir_meta()),
            },
            ChangeEntry {
                path: p("/src/real.txt"),
                seq: 3,
                kind: ChangeKind::Present(file_meta(real)),
            },
        ],
        3,
        3,
    ));
    assert_eq!(std::fs::read(slave.local("src").join("real.txt")).unwrap(), real);
    assert_eq!(slave.meta("src", &p("/src/.arborsync-tmp")).unwrap(), None);
    assert_eq!(slave.meta("src", &p("/src/.arborsync-conflicts")).unwrap(), None);
}

#[test]
fn snapshot_does_not_overwrite_offline_edit_or_unwalked_local_file_without_sidecar() {
    let sandbox = SyncSandbox::new();
    let (v2, v3, master_bytes, local_bytes) =
        (b"v2-master", b"v3-offline-edit", b"master-copy", b"local-unwalked-copy");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[v2, master_bytes]));
    let local = slave.local("src");

    slave.seed_remote_file("src", "/src/doc.txt", b"v1-synced");
    std::fs::write(local.join("doc.txt"), v3).unwrap();
    std::fs::write(local.join("unwalked.txt"), local_bytes).unwrap();

    let s1 = slave.alloc_seq();
    let s2 = slave.alloc_seq();
    let _ = slave.send(snap_resp(
        vec![
            ChangeEntry {
                path: p("/src/doc.txt"),
                seq: s1,
                kind: ChangeKind::Present(file_meta_at(v2, MTIME + 1, 0o100644)),
            },
            ChangeEntry {
                path: p("/src/unwalked.txt"),
                seq: s2,
                kind: ChangeKind::Present(file_meta(master_bytes)),
            },
        ],
        s2,
        s2,
    ));

    let doc_sidecar = conflict_sidecar_path(&local, &p("/src/doc.txt"), &hash_bytes(v3));
    assert_eq!(std::fs::read(local.join("doc.txt")).unwrap(), v2);
    assert_eq!(std::fs::read(&doc_sidecar).unwrap(), v3);

    let unwalked_sidecar =
        conflict_sidecar_path(&local, &p("/src/unwalked.txt"), &hash_bytes(local_bytes));
    assert_eq!(std::fs::read(local.join("unwalked.txt")).unwrap(), master_bytes);
    assert_eq!(std::fs::read(&unwalked_sidecar).unwrap(), local_bytes);
}

#[test]
fn steady_kind_mismatch_without_last_synced_preserves_local_dir_children_as_sidecars() {
    let sandbox = SyncSandbox::new();
    let (local_bytes, master_bytes) = (b"important-local-child", b"master-file-at-same-name");
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[master_bytes]));
    let local = slave.local("src");

    sandbox.tree(&local).file("item/keep.txt", local_bytes);
    let rescan_msgs = slave.rescan("src").unwrap();
    let _ = slave.settle_offers(rescan_msgs);
    assert_eq!(slave.last_synced("src", &p("/src/item")).unwrap(), None);

    let _ = slave.send(snap_resp(
        vec![ChangeEntry {
            path: p("/src/item"),
            seq: 1,
            kind: ChangeKind::Present(file_meta(master_bytes)),
        }],
        1,
        1,
    ));
    let sidecar = conflict_sidecar_path(&local, &p("/src/item/keep.txt"), &hash_bytes(local_bytes));
    assert_eq!(std::fs::read(&sidecar).unwrap(), local_bytes);
    assert_eq!(std::fs::read(local.join("item")).unwrap(), master_bytes);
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
    let drained = slave.drain_hashes().unwrap();
    let drained = slave.settle_offers(drained);
    assert!(drained.iter().any(|m| matches!(m, ProtocolMessage::Commit { .. })));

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
    let rescan_msgs = slave.rescan("src").unwrap();
    let _ = slave.settle_offers(rescan_msgs);
    assert!(slave.meta("src", &p("/src/keep.txt")).unwrap().is_some());
    assert!(slave.meta("src", &p("/src/.arborsync-tmp/scratch")).unwrap().is_none());
}

#[test]
fn rescan_does_not_change_last_synced() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let new = slave.seed_remote_file("src", "/src/hello.txt", b"hello");
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&new)));
    let rescan_msgs = slave.rescan("src").unwrap();
    let _ = slave.settle_offers(rescan_msgs);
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
    let rescan_msgs = slave.rescan("src").unwrap();
    let _ = slave.settle_offers(rescan_msgs);
    assert!(slave.meta("src", &p("/src/gone.txt")).unwrap().is_none());

    std::fs::write(local.join("keep.txt"), b"keep-2").unwrap();
    slave.note_local("src", LocalEvent::Changed(p("/src/keep.txt"))).unwrap();
    let rescan_msgs = slave.rescan("src").unwrap();
    let _ = slave.settle_offers(rescan_msgs);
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
    let rescan_msgs = slave.rescan("src").unwrap();
    let _ = slave.settle_offers(rescan_msgs);
    std::fs::remove_file(local.join("gone.txt")).unwrap();
    let rescan_msgs = slave.rescan("src").unwrap();
    let _ = slave.settle_offers(rescan_msgs);
    assert!(slave.meta("src", &p("/src/gone.txt")).unwrap().is_none());
    assert!(slave.meta("src", &p("/src/keep.txt")).unwrap().is_some());

    std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o000)).unwrap();
    let rescanned = slave.rescan("src");
    std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o755)).unwrap();
    rescanned.unwrap();
    assert!(slave.meta("src", &p("/src/keep.txt")).unwrap().is_some());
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
    assert!(!slave.should_step_crawl());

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

    let _keep_v1 = slave.seed_remote_file("src", "/src/keep.txt", b"version-1-bytes");
    let _del_meta = slave.seed_remote_file("src", "/src/del.txt", b"deleted-concurrently");
    let _slow_meta = slave.seed_remote_file("src", "/src/slow.txt", b"slow-file-v1");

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
    let s1 = slave.alloc_seq();
    let s2 = slave.alloc_seq();
    let s3 = slave.alloc_seq();
    slave.send(changes_present("src", "/src/keep.txt", s1, keep_v2.clone()));
    slave.send(changes_deleted("src", "/src/del.txt", s2));
    slave.send(changes_present("src", "/src/slow.txt", s3, slow_remote.clone()));

    let _ = slave.commit_hashed(stale_done).unwrap();
    let _ = slave.finish_crawl().unwrap();
    assert_eq!(slave.meta("src", &p("/src/keep.txt")).unwrap(), Some(keep_v2));
    assert_eq!(slave.meta("src", &p("/src/del.txt")).unwrap(), None);
    assert_eq!(slave.meta("src", &p("/src/slow.txt")).unwrap(), Some(slow_remote));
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
