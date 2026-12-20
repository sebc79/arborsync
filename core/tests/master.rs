use arborsync_core::config::{ReloadError, SlaveAcl};
use arborsync_core::hash::ContentHash;
use arborsync_core::hashing::HashOutcome;
use arborsync_core::keys::format_hex_key;
use arborsync_core::master::{
    Master, MasterStep, Reply, RescanStat, reclaim_trash, recompute_index,
};
use arborsync_core::merkle::{self, file_node};
use arborsync_core::meta::{EntryKind, hash_bytes};
use arborsync_core::path::RESERVED_CONFLICTS;
use arborsync_core::protocol::{
    ChangeEntry, ChangeKind, CommitOp, ProtocolMessage, TransferFailure, TransferId,
    TransferOutcome, TransferResult,
};
use arborsync_core::test_support::{
    ALICE, BACKUP, MTIME, MemoryContent, SyncSandbox, commit_create, commit_delete, commit_put,
    commit_rename, dir_file, dir_meta, dir_meta_at, fake_file, file_meta, file_meta_at, mem_store,
    p, root_report as mk_root_report, slave_acl, subscribe, symlink_meta, two_slave_master,
};
use arborsync_core::{LoadedMaster, LocalEvent, RedbStorage};

use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn empty_report(id: &str, central: &str) -> ProtocolMessage {
    mk_root_report(id, central, merkle::empty_dir_node().into(), 0)
}

fn plan_rescan(master: &mut Master) -> Vec<arborsync_core::HashNeed> {
    master.start_rescan().unwrap();
    let mut hash = Vec::new();
    loop {
        let batch = master.take_rescan_stats().unwrap();
        if batch.is_empty() {
            break;
        }
        let stated = batch.into_iter().map(RescanStat::inspect).collect();
        hash.extend(master.apply_rescan_stats(stated).unwrap().hash);
    }
    master.finish_rescan().unwrap();
    hash
}

#[test]
fn successful_content_replace_writes_no_sidecar() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[b"new"]));
    master.sub_alice();

    let prev = master.seed_file(ALICE, "src", "/src/hello.txt", b"old");
    let seq = master.entry_seq("/src/hello.txt");
    let incoming = file_meta(b"new");
    assert_eq!(
        master.expect_cas_accept(ALICE, commit_put("src", "/src/hello.txt", seq, Some(prev), incoming.clone())),
        Some(file_node(&incoming))
    );
    assert_eq!(sandbox.read_central("src/hello.txt"), b"new");
    assert!(!sandbox.central_exists(RESERVED_CONFLICTS));
}

fn pull_changes(
    master: &mut arborsync_core::test_support::TestMaster,
    peer: [u8; 32],
    checkout_id: &str,
    since_seq: u64,
) -> (Vec<ChangeEntry>, u64) {
    match master
        .handle(
            peer,
            ProtocolMessage::GetChanges {
                checkout_id: checkout_id.into(),
                since_seq,
                after_path: None,
                max_bytes: arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
            },
        )
        .unwrap()
    {
        Reply::Send(ProtocolMessage::ChangesResponse {
            entries, next_seq, ..
        }) => (entries, next_seq),
        other => panic!("expected ChangesResponse, got {other:?}"),
    }
}

#[test]
fn handle_type_change_file_to_dir_accepts_and_fans_out() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_both();

    let prev = master.seed_file(ALICE, "src", "/src/hello.txt", b"hello");
    assert_eq!(master.poll(BACKUP).len(), 1);
    let seq0 = master.master_seq().unwrap();
    let prev_seq = master.entry_seq("/src/hello.txt");

    let new = dir_meta();
    assert_eq!(
        master.expect_cas_accept(ALICE, commit_put("src", "/src/hello.txt", prev_seq, Some(prev), new.clone())),
        Some(file_node(&new))
    );
    let host = sandbox.central_root().join("src/hello.txt");
    assert!(host.is_dir());
    assert_eq!(master.meta(&p("/src/hello.txt")).unwrap(), Some(new.clone()));
    assert!(matches!(
        &master.poll(BACKUP)[..],
        [ProtocolMessage::ChangesAvailable { master_seq }] if *master_seq > seq0
    ));
    let (changes, _) = pull_changes(&mut master, BACKUP, "bak", seq0);
    assert!(changes.iter().any(|e| e.path == p("/src/hello.txt") && e.kind == ChangeKind::Present(new.clone())));
    assert!(master.poll(ALICE).is_empty());

    master.note_local(LocalEvent::Removed(p("/src/hello.txt"))).unwrap();
    assert!(host.is_dir() && master.meta(&p("/src/hello.txt")).unwrap() == Some(new));
    assert!(master.poll(BACKUP).is_empty() && master.poll(ALICE).is_empty());
}

#[test]
fn handle_type_change_file_to_symlink_and_back() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[b"somewhere"]));
    master.sub_alice();

    let prev = master.seed_file(ALICE, "src", "/src/hello.txt", b"hello");
    let prev_seq = master.entry_seq("/src/hello.txt");
    let link = symlink_meta(b"somewhere");
    assert_eq!(
        master.expect_cas_accept(ALICE, commit_put("src", "/src/hello.txt", prev_seq, Some(prev), link.clone())),
        Some(file_node(&link))
    );
    let host = sandbox.central_root().join("src/hello.txt");
    assert!(std::fs::symlink_metadata(&host).unwrap().file_type().is_symlink());
    assert_eq!(std::fs::read_link(&host).unwrap(), std::path::Path::new("somewhere"));
    assert_eq!(master.meta(&p("/src/hello.txt")).unwrap(), Some(link.clone()));

    let link_seq = master.entry_seq("/src/hello.txt");
    let again = file_meta(b"hello");
    assert_eq!(
        master.expect_cas_accept(ALICE, commit_put("src", "/src/hello.txt", link_seq, Some(link), again.clone())),
        Some(file_node(&again))
    );
    assert_eq!(std::fs::read(&host).unwrap(), b"hello");
    assert_eq!(master.meta(&p("/src/hello.txt")).unwrap(), Some(again));
}

#[test]
fn handle_type_change_dir_to_file_drops_children() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[b"now-a-file"]));
    master.sub_alice();

    let nested = master.seed_dir(ALICE, "src", "/src/nested");
    let _kid = master.seed_file(ALICE, "src", "/src/nested/kid.txt", b"kid");
    assert!(sandbox.central_root().join("src/nested/kid.txt").is_file());
    let kid_seq = master.entry_seq("/src/nested/kid.txt");
    master.expect_cas_accept(ALICE, commit_delete("src", "/src/nested/kid.txt", kid_seq));

    let nested_seq = master.entry_seq("/src/nested");
    let replacement = file_meta(b"now-a-file");
    assert_eq!(
        master.expect_cas_accept(ALICE, commit_put("src", "/src/nested", nested_seq, Some(nested), replacement.clone())),
        Some(file_node(&replacement))
    );
    assert!(!sandbox.central_exists("src/nested/kid.txt"));
    assert_eq!(sandbox.read_central("src/nested"), b"now-a-file");
    assert_eq!(master.meta(&p("/src/nested/kid.txt")).unwrap(), None);
    assert_eq!(master.meta(&p("/src/nested")).unwrap(), Some(replacement));
    assert!(!sandbox.central_exists(RESERVED_CONFLICTS));
}

#[test]
fn handle_type_change_stale_basis_is_cas_reject() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    let prev = master.seed_file(ALICE, "src", "/src/hello.txt", b"hello");

    let (path, current) = master.expect_cas_reject(ALICE, commit_put("src", "/src/hello.txt", Some(999), Some(fake_file(9)), dir_meta()));
    assert_eq!((path, current), (p("/src/hello.txt"), Some(prev.clone())));
    assert_eq!(sandbox.read_central("src/hello.txt"), b"hello");
    assert_eq!(master.meta(&p("/src/hello.txt")).unwrap(), Some(prev));
}

#[test]
fn note_local_type_change_file_to_dir_fans_out_with_previous_basis() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("bak", "/")]);

    sandbox.tree(&sandbox.central_root()).file("src/hello.txt", b"typed");
    master.note_local(LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    let _prev = master.meta(&p("/src/hello.txt")).unwrap().unwrap();
    assert_eq!(master.poll(BACKUP).len(), 1);
    let seq0 = master.master_seq().unwrap();

    std::fs::remove_file(sandbox.central_root().join("src/hello.txt")).unwrap();
    std::fs::create_dir(sandbox.central_root().join("src/hello.txt")).unwrap();
    master.note_local(LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    let new = master.meta(&p("/src/hello.txt")).unwrap().unwrap();
    assert_eq!(new.kind(), EntryKind::Dir);
    assert!(matches!(
        &master.poll(BACKUP)[..],
        [ProtocolMessage::ChangesAvailable { master_seq }] if *master_seq > seq0
    ));
    let (changes, _) = pull_changes(&mut master, BACKUP, "bak", seq0);
    assert!(changes.iter().any(|e| e.path == p("/src/hello.txt") && e.kind == ChangeKind::Present(new.clone())));
}

#[test]
fn subscribe_cas_fanout() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[hello]));

    match master.handle(ALICE, subscribe("dev-alice", &[("src", "/src")])).unwrap() {
        Reply::Send(ProtocolMessage::SubscribeAck { checkouts, .. }) => {
            assert_eq!(checkouts.len(), 1);
            assert_eq!(
                (checkouts[0].id.as_str(), &checkouts[0].central, checkouts[0].master_root),
                ("src", &p("/src"), merkle::empty_dir_node().into())
            );
        }
        other => panic!("expected SubscribeAck, got {other:?}"),
    }
    assert!(matches!(
        master.handle(ALICE, subscribe("dev-alice", &[("root", "/")])).unwrap(),
        Reply::Send(ProtocolMessage::SubscribeReject { denied_centrals, .. }) if denied_centrals == vec![p("/")]
    ));
    master.sub_backup(&[("src", "/src"), ("bak", "/")]);

    let new = file_meta_at(hello, MTIME, 0o644);
    assert_eq!(master.expect_cas_accept(ALICE, commit_create("src", "/src/hello.txt", new.clone())), Some(file_node(&new)));
    assert_eq!(sandbox.read_central("src/hello.txt"), hello);
    assert_eq!(master.meta(&p("/src/hello.txt")).unwrap(), Some(new.clone()));

    assert!(matches!(
        &master.poll(BACKUP)[..],
        [ProtocolMessage::ChangesAvailable { master_seq }] if *master_seq >= 1
    ));
    for ck in ["bak", "src"] {
        let (changes, _) = pull_changes(&mut master, BACKUP, ck, 0);
        assert!(changes.iter().any(|e| e.path == p("/src/hello.txt") && e.kind == ChangeKind::Present(new.clone())));
    }
    assert!(master.poll(ALICE).is_empty());

    // Idempotent replay with identical content + metadata is accepted without bumping seq.
    let seq_before = master.master_seq().unwrap();
    assert_eq!(master.expect_cas_accept(ALICE, commit_create("src", "/src/hello.txt", new)), Some(file_node(&file_meta_at(hello, MTIME, 0o644))));
    assert_eq!(master.master_seq().unwrap(), seq_before);
    assert_eq!(sandbox.read_central("src/hello.txt"), hello);
    assert!(master.poll(BACKUP).is_empty());
}

#[test]
fn directory_cas_create_chmod_and_delete() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    master.sub_backup(&[("src", "/src"), ("bak", "/")]);

    let created = master.seed_dir(ALICE, "src", "/src/nested");
    assert!(sandbox.central_root().join("src/nested").is_dir());
    assert_eq!(master.meta(&p("/src/nested")).unwrap(), Some(created.clone()));
    assert!(matches!(
        &master.poll(BACKUP)[..],
        [ProtocolMessage::ChangesAvailable { master_seq }] if *master_seq >= 1
    ));
    for ck in ["bak", "src"] {
        let (changes, _) = pull_changes(&mut master, BACKUP, ck, 0);
        assert!(changes.iter().any(|e| e.path == p("/src/nested") && e.kind == ChangeKind::Present(created.clone())));
    }
    assert!(master.poll(ALICE).is_empty());

    let created_seq = master.entry_seq("/src/nested");
    let chmodded = dir_meta_at(MTIME, 0o040700);
    assert_eq!(
        master.expect_cas_accept(ALICE, commit_put("src", "/src/nested", created_seq, Some(created.clone()), chmodded.clone())),
        Some(file_node(&chmodded))
    );
    assert_eq!(master.meta(&p("/src/nested")).unwrap().unwrap().mode(), 0o040700);
    let _ = master.poll(BACKUP);

    let (_, cur) = master.expect_cas_reject(ALICE, commit_put("src", "/src/nested", created_seq, Some(created), dir_meta_at(MTIME, 0o040711)));
    assert_eq!(cur, Some(chmodded.clone()));
    assert!(master.poll(BACKUP).is_empty());

    let (_, cur) = master.expect_cas_reject(ALICE, commit_delete("src", "/src/nested", created_seq));
    assert_eq!(cur, Some(chmodded));
    assert!(sandbox.central_root().join("src/nested").is_dir());

    let chmodded_seq = master.entry_seq("/src/nested");
    let seq_before_del = master.master_seq().unwrap();
    assert_eq!(master.expect_cas_accept(ALICE, commit_delete("src", "/src/nested", chmodded_seq)), None);
    assert!(!sandbox.central_exists("src/nested") && master.meta(&p("/src/nested")).unwrap().is_none());

    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    for ck in ["bak", "src"] {
        let (changes, _) = pull_changes(&mut master, BACKUP, ck, seq_before_del);
        assert!(changes.iter().any(|e| e.path == p("/src/nested") && e.kind == ChangeKind::Deleted));
    }
    assert!(master.poll(ALICE).is_empty());
}

#[test]
fn a_local_event_for_the_masters_own_write_does_not_fan_out_again() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_both();
    master.seed_file(ALICE, "src", "/src/hello.txt", b"hello");
    assert_eq!(master.poll(BACKUP).len(), 1);
    master.note_local(LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    assert!(master.poll(BACKUP).is_empty());
}

#[test]
fn a_local_edit_the_master_did_not_write_fans_out() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("bak", "/")]);

    sandbox.tree(&sandbox.central_root()).file("src/edit.txt", b"typed by hand");
    master.note_local(LocalEvent::Changed(p("/src/edit.txt"))).unwrap();
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes, seq1) = pull_changes(&mut master, BACKUP, "bak", 0);
    assert!(changes.iter().any(|e| e.path == p("/src/edit.txt")
        && matches!(&e.kind, ChangeKind::Present(new) if new.content_hash() == hash_bytes(b"typed by hand"))));

    std::fs::remove_file(sandbox.central_root().join("src/edit.txt")).unwrap();
    master.note_local(LocalEvent::Removed(p("/src/edit.txt"))).unwrap();
    assert_eq!(master.meta(&p("/src/edit.txt")).unwrap(), None);
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes2, _) = pull_changes(&mut master, BACKUP, "bak", seq1);
    assert!(changes2.iter().any(|e| e.path == p("/src/edit.txt") && e.kind == ChangeKind::Deleted));
}

#[test]
fn a_remove_event_for_a_recreated_central_file_fans_out_the_new_bytes() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("bak", "/")]);

    sandbox.tree(&sandbox.central_root()).file("src/edit.txt", b"old");
    master.note_local(LocalEvent::Changed(p("/src/edit.txt"))).unwrap();
    let _ = master.poll(BACKUP);
    let seq0 = master.master_seq().unwrap();

    let host = sandbox.central_root().join("src/edit.txt");
    std::fs::remove_file(&host).unwrap();
    std::fs::write(&host, b"new").unwrap();
    master.note_local(LocalEvent::Removed(p("/src/edit.txt"))).unwrap();
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes, _) = pull_changes(&mut master, BACKUP, "bak", seq0);
    assert!(changes.iter().any(|e| e.path == p("/src/edit.txt")
        && matches!(&e.kind, ChangeKind::Present(new) if new.content_hash() == hash_bytes(b"new"))));
    assert_eq!(std::fs::read(&host).unwrap(), b"new");
    assert_eq!(master.meta(&p("/src/edit.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"new"));
}

#[test]
fn handle_rename_moves_the_file_accepts_both_paths_and_fans_out() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_both();
    sandbox.tree(&sandbox.central_root()).file("src/old.txt", b"moved");
    master.note_local(LocalEvent::Changed(p("/src/old.txt"))).unwrap();
    let (_, _) = (master.poll(BACKUP), master.poll(ALICE));
    let seq0 = master.master_seq().unwrap();
    let from_m = master.meta(&p("/src/old.txt")).unwrap().unwrap();
    let from_seq = master.entry_seq("/src/old.txt");

    assert_eq!(
        master.expect_rename_accept(ALICE, commit_rename("src", "/src/old.txt", from_seq, "/src/new.txt", from_m.clone()), "/src/old.txt", "/src/new.txt"),
        Some(file_node(&from_m))
    );
    assert!(sandbox.central_exists("src/new.txt") && !sandbox.central_exists("src/old.txt"));
    assert!(master.poll(ALICE).is_empty());
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes, _) = pull_changes(&mut master, BACKUP, "bak", seq0);
    assert!(changes.iter().any(|e| e.path == p("/src/old.txt") && e.kind == ChangeKind::Deleted));
    assert!(changes.iter().any(|e| e.path == p("/src/new.txt") && matches!(&e.kind, ChangeKind::Present(_))));
}

#[test]
fn handle_rename_rejects_a_stale_from_basis_and_leaves_disk() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    sandbox.tree(&sandbox.central_root()).file("src/old.txt", b"moved");
    master.note_local(LocalEvent::Changed(p("/src/old.txt"))).unwrap();
    let from_m = master.meta(&p("/src/old.txt")).unwrap().unwrap();

    let (path, _) = master.expect_cas_reject(ALICE, commit_rename("src", "/src/old.txt", Some(999), "/src/new.txt", from_m));
    assert_eq!(path, p("/src/old.txt"));
    assert!(sandbox.central_exists("src/old.txt") && !sandbox.central_exists("src/new.txt"));
}

#[test]
fn handle_rename_overwrites_existing_target_when_to_seq_matches_and_rejects_mismatch() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_both();
    sandbox.tree(&sandbox.central_root()).file("src/old.txt", b"moved");
    sandbox.tree(&sandbox.central_root()).file("src/new.txt", b"taken");
    master.note_local(LocalEvent::Changed(p("/src/old.txt"))).unwrap();
    master.note_local(LocalEvent::Changed(p("/src/new.txt"))).unwrap();
    let (_, _) = (master.poll(BACKUP), master.poll(ALICE));
    let from_m = master.meta(&p("/src/old.txt")).unwrap().unwrap();
    let to_m = master.meta(&p("/src/new.txt")).unwrap().unwrap();
    let from_seq = master.entry_seq("/src/old.txt");
    let to_seq = master.entry_seq("/src/new.txt");

    // Missing to_seq (target unexpectedly exists) rejects.
    let (path, _) = master.expect_cas_reject(ALICE, commit_rename("src", "/src/old.txt", from_seq, "/src/new.txt", from_m.clone()));
    assert_eq!(path, p("/src/new.txt"));
    assert!(sandbox.central_exists("src/old.txt") && sandbox.central_exists("src/new.txt"));

    // Stale to_seq with diverged base rejects without mutating disk.
    let stale_to = ProtocolMessage::Commit {
        transfer_id: TransferId(101),
        checkout_id: "src".into(),
        ops: vec![
            CommitOp { path: p("/src/new.txt"), base_seq: Some(999), base: Some(file_meta(b"older-taken")), new: Some(from_m.clone()) },
            CommitOp { path: p("/src/old.txt"), base_seq: from_seq, base: Some(from_m.clone()), new: None },
        ],
    };
    let (path, cur) = master.expect_cas_reject(ALICE, stale_to);
    assert_eq!((path, cur), (p("/src/new.txt"), Some(to_m.clone())));
    assert_eq!(sandbox.read_central("src/new.txt"), b"taken");

    // Matching (from_seq, to_seq) atomically replaces target in one commit and fans out.
    let seq0 = master.master_seq().unwrap();
    let overwrite = ProtocolMessage::Commit {
        transfer_id: TransferId(102),
        checkout_id: "src".into(),
        ops: vec![
            CommitOp { path: p("/src/new.txt"), base_seq: to_seq, base: Some(to_m), new: Some(from_m.clone()) },
            CommitOp { path: p("/src/old.txt"), base_seq: from_seq, base: Some(from_m.clone()), new: None },
        ],
    };
    assert_eq!(
        master.expect_rename_accept(ALICE, overwrite, "/src/old.txt", "/src/new.txt"),
        Some(file_node(&from_m))
    );
    assert!(!sandbox.central_exists("src/old.txt"));
    assert_eq!(sandbox.read_central("src/new.txt"), b"moved");
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes, _) = pull_changes(&mut master, BACKUP, "bak", seq0);
    assert!(changes.iter().any(|e| e.path == p("/src/old.txt") && e.kind == ChangeKind::Deleted));
    assert!(changes.iter().any(|e| matches!(&e.kind, ChangeKind::Present(m) if e.path == p("/src/new.txt") && m.content_hash() == from_m.content_hash())));
}

#[test]
fn subscribe_ack_reports_the_directory_hash_the_commit_rebuilt() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    let new = master.seed_file(ALICE, "src", "/src/hello.txt", b"hello");

    let expected = merkle::dir_node(&[dir_file("hello.txt", &new)]);
    assert!(matches!(
        master.handle(BACKUP, subscribe("backup-1", &[("src", "/src")])).unwrap(),
        Reply::Send(ProtocolMessage::SubscribeAck { checkouts, .. }) if checkouts[0].master_root == expected.into()
    ));
}

#[test]
fn multiple_commits_coalesce_into_single_changes_available_notification() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_both();
    master.offer(b"hello");

    master.expect_cas_accept(ALICE, commit_create("src", "/src/first.txt", file_meta(b"hello")));
    master.expect_cas_accept(ALICE, commit_create("src", "/src/second.txt", file_meta(b"hello")));
    let flushed = master.poll(BACKUP);
    assert!(matches!(
        &flushed[..],
        [ProtocolMessage::ChangesAvailable { master_seq }] if *master_seq >= 2
    ));
}

#[test]
fn an_unknown_static_key_is_hung_up_before_any_index_read() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    assert!(matches!(master.handle([0xEE; 32], subscribe("dev-alice", &[("src", "/src")])).unwrap(), Reply::Hangup { .. }));
}

#[test]
fn an_announce_outside_the_subscribed_central_is_an_error_not_a_cas_reject() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[b"hello"]));
    master.sub_alice();
    master.expect_error(ALICE, commit_create("src", "/docs/hello.txt", file_meta(b"hello")), "outside_central");
    assert!(!sandbox.central_exists("docs/hello.txt"));
}

#[test]
fn a_later_commit_loses_cas_against_the_live_node() {
    let sandbox = SyncSandbox::new();
    let (alice_b, bak_b) = (b"alice-bytes", b"backup-bytes");
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[alice_b, bak_b]));
    master.sub_both();

    let (alice_m, bak_m) = (file_meta(alice_b), file_meta(bak_b));
    assert!(matches!(
        master.handle(BACKUP, commit_create("bak", "/src/hello.txt", bak_m.clone())).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(n),
            ..
        })) if n == Some(file_node(&bak_m))
    ));
    assert!(matches!(
        master.handle(ALICE, commit_create("src", "/src/hello.txt", alice_m)).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Rejected(current),
            ..
        })) if current.as_ref() == Some(&bak_m)
    ));
    assert_eq!(sandbox.read_central("src/hello.txt"), bak_b);
    assert_eq!(master.meta(&p("/src/hello.txt")).unwrap(), Some(bak_m));
}

#[test]
fn a_reserved_name_on_the_wire_is_rejected_and_not_indexed() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_both();

    for (peer, ck, canon, host) in [
        (BACKUP, "bak", "/.arborsync-tmp/scratch", ".arborsync-tmp/scratch"),
        (ALICE, "src", "/src/.arborsync-conflicts/noise", "src/.arborsync-conflicts/noise"),
    ] {
        master.expect_error(peer, commit_create(ck, canon, dir_meta()), "reserved_name");
        assert_eq!(master.meta(&p(canon)).unwrap(), None);
        assert!(!sandbox.central_exists(host));
    }
    for msg in [
        commit_delete("bak", "/.arborsync-tmp", Some(1)),
        commit_rename("bak", "/keep.txt", Some(1), "/.arborsync-conflicts/keep.txt", fake_file(1)),
    ] {
        master.expect_error(BACKUP, msg, "reserved_name");
    }
}

#[test]
fn resubscribing_from_a_rotated_key_makes_the_old_key_inert() {
    const ALICE_NEW: [u8; 32] = [0xA2; 32];
    let sandbox = SyncSandbox::new();
    let cfg = sandbox.write_master_config(vec![SlaveAcl {
        id: "dev-alice".into(),
        public_keys: vec![format_hex_key(&ALICE), format_hex_key(&ALICE_NEW)],
        allowed_prefixes: vec!["/src".into()],
    }]);
    let mut master = Master::open(LoadedMaster::load(&cfg).unwrap(), mem_store()).unwrap();

    master.handle(ALICE, subscribe("dev-alice", &[("src", "/src")])).unwrap();
    master.handle(ALICE_NEW, subscribe("dev-alice", &[("src", "/src")])).unwrap();
    assert!(matches!(
        master.handle(ALICE, commit_create("src", "/src/hello.txt", fake_file(1))).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(f),
            ..
        })) if f.code() == "not_subscribed"
    ));

    master.disconnect(ALICE);
    assert!(matches!(
        master.handle(ALICE_NEW, commit_delete("src", "/src/absent.txt", Some(1))).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            path,
            outcome: TransferOutcome::Accepted(None),
            ..
        })) if path == p("/src/absent.txt")
    ));
}

#[test]
fn open_drops_an_indexed_file_that_is_gone_from_disk() {
    let sandbox = SyncSandbox::new();
    let cfg = sandbox.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let mut master = Master::open(LoadedMaster::load(&cfg).unwrap(), RedbStorage::open(&sandbox.master_db()).unwrap()).unwrap();
    sandbox.tree(&sandbox.central_root()).file("src/hello.txt", b"hello");
    master.rescan().unwrap();
    assert!(master.meta(&p("/src/hello.txt")).unwrap().is_some());
    drop(master);
    std::fs::remove_file(sandbox.central_root().join("src/hello.txt")).unwrap();

    let master = Master::open(LoadedMaster::load(&cfg).unwrap(), RedbStorage::open(&sandbox.master_db()).unwrap()).unwrap();
    assert!(master.meta(&p("/src/hello.txt")).unwrap().is_none());
}

#[test]
fn open_indexes_a_central_tree_that_predates_the_index() {
    let sandbox = SyncSandbox::new();
    let tree = sandbox.tree(&sandbox.central_root());
    tree.file("src/hello.txt", b"hello");
    tree.mkdir("docs");

    let master = two_slave_master(&sandbox, MemoryContent::new());
    let indexed = master.meta(&p("/src/hello.txt")).unwrap().unwrap();
    assert_eq!((indexed.kind(), indexed.size(), indexed.content_hash()), (EntryKind::File, 5, hash_bytes(b"hello")));
    assert_eq!(master.meta(&p("/docs")).unwrap().unwrap().kind(), EntryKind::Dir);
    assert_eq!(master.meta(&p("/src")).unwrap().unwrap().kind(), EntryKind::Dir);
}

#[test]
fn reload_removes_acl_and_forgets_the_live_session() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();

    let next = LoadedMaster::load(sandbox.write_master_config(vec![slave_acl("backup-1", BACKUP, &["/"])])).unwrap();
    let plan = master.reload(next).unwrap();
    assert!(plan.drop_peers.contains(&ALICE));
    assert_eq!(plan.drop_slave_ids, vec!["dev-alice".to_string()]);
    assert_eq!(master.authorize_peer(&ALICE), None);
    assert!(matches!(
        master.handle(ALICE, subscribe("dev-alice", &[("src", "/src")])).unwrap(),
        Reply::Hangup { reason, rate_limit: true } if reason == "unknown static key"
    ));
}

#[test]
fn reload_tightens_prefix_and_drops_that_checkout() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("src", "/src"), ("bak", "/")]);

    let next = LoadedMaster::load(sandbox.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src"]),
        slave_acl("backup-1", BACKUP, &["/src"]),
    ])).unwrap();
    master.reload(next).unwrap();

    master.expect_error(BACKUP, empty_report("bak", "/"), "not_subscribed");
    match master.handle(BACKUP, empty_report("src", "/src")).unwrap() {
        Reply::Send(ProtocolMessage::RootAck { checkout_id, .. }) => assert_eq!(checkout_id, "src"),
        Reply::Send(ProtocolMessage::Error { code, .. }) => assert_ne!(code, "not_subscribed"),
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[test]
fn reload_keeps_old_cfg_when_listen_addr_changes() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();

    let path = sandbox.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src"]),
        slave_acl("backup-1", BACKUP, &["/"]),
    ]);
    let text = std::fs::read_to_string(&path).unwrap().replace("127.0.0.1:0", "127.0.0.1:9443");
    assert!(matches!(
        master.reload(LoadedMaster::parse(&text).unwrap()),
        Err(ReloadError::RestartRequired { fields }) if fields.contains(&"listen_addr".to_string())
    ));
    assert_eq!(master.authorize_peer(&ALICE), Some("dev-alice"));
}

#[test]
fn reload_accepts_an_extra_rotation_key() {
    const ALICE_NEW: [u8; 32] = [0xA2; 32];
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();

    let next = LoadedMaster::load(sandbox.write_master_config(vec![
        SlaveAcl {
            id: "dev-alice".into(),
            public_keys: vec![format_hex_key(&ALICE), format_hex_key(&ALICE_NEW)],
            allowed_prefixes: vec!["/src".into()],
        },
        slave_acl("backup-1", BACKUP, &["/"]),
    ])).unwrap();
    master.reload(next).unwrap();
    assert_eq!(master.authorize_peer(&ALICE), Some("dev-alice"));
    assert_eq!(master.authorize_peer(&ALICE_NEW), Some("dev-alice"));
}

#[test]
fn slave_id_mismatch_is_hangup() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    assert!(matches!(
        master.handle(ALICE, subscribe("backup-1", &[("src", "/src")])).unwrap(),
        Reply::Hangup { reason, rate_limit: true } if reason == "slave_id backup-1 is not bound to this key"
    ));
}

#[test]
fn disconnect_rejects_that_peer_and_keeps_the_other() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[hello]));
    master.sub_both();

    let new = file_meta_at(hello, MTIME, 0o644);
    master.disconnect(ALICE);
    assert!(matches!(
        master.handle(ALICE, commit_create("src", "/src/alice.txt", new.clone())).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(f),
            ..
        })) if f.code() == "not_subscribed"
    ));
    assert!(matches!(
        master.handle(BACKUP, commit_create("bak", "/backup.txt", new)).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            path,
            outcome: TransferOutcome::Accepted(_),
            ..
        })) if path == p("/backup.txt")
    ));
}

#[test]
fn write_event_reuses_content_hash_when_only_mode_changes() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("bak", "/")]);
    let tree = sandbox.tree(&sandbox.central_root());
    tree.file("edit.txt", b"typed by hand");
    master.note_local(LocalEvent::Changed(p("/edit.txt"))).unwrap();
    let first = master.meta(&p("/edit.txt")).unwrap().unwrap();
    let _ = master.poll(BACKUP);
    let seq0 = master.master_seq().unwrap();

    tree.set_mode("edit.txt", first.mode() | 0o111);
    tree.set_mtime_ns("edit.txt", first.mtime_ns());
    master.note_local(LocalEvent::Changed(p("/edit.txt"))).unwrap();
    let second = master.meta(&p("/edit.txt")).unwrap().unwrap();
    assert_eq!(second.content_hash(), first.content_hash());
    assert_ne!(second.mode(), first.mode());
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes, _) = pull_changes(&mut master, BACKUP, "bak", seq0);
    assert!(changes.iter().any(|e| e.path == p("/edit.txt")
        && matches!(&e.kind, ChangeKind::Present(new) if new.content_hash() == first.content_hash() && new.mode() != first.mode())));
}

#[test]
fn rescan_reuses_content_hash_when_only_mode_changes() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let bytes = vec![b'x'; 8192];
    let tree = sandbox.tree(&sandbox.central_root());
    tree.file("big.bin", &bytes);
    master.rescan().unwrap();
    let first = master.meta(&p("/big.bin")).unwrap().unwrap();
    assert_eq!(first.content_hash(), hash_bytes(&bytes));

    tree.set_mode("big.bin", first.mode() | 0o111);
    tree.set_mtime_ns("big.bin", first.mtime_ns());
    master.rescan().unwrap();
    let second = master.meta(&p("/big.bin")).unwrap().unwrap();
    assert_eq!(second.content_hash(), first.content_hash());
    assert_ne!(second.mode(), first.mode());
}

#[test]
fn git_object_fanout_dir_is_indexed_as_dir_and_changes_feed_returns_it() {
    let sandbox = SyncSandbox::new();
    sandbox.tree(&sandbox.central_root()).file("src/arborsync/.git/objects/39/deadbeef", b"blob");
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.rescan().unwrap();
    master.sub_alice();

    let path = "/src/arborsync/.git/objects/39";
    assert_eq!(master.meta(&p(path)).unwrap().unwrap().kind(), EntryKind::Dir);
    let (entries, _) = pull_changes(&mut master, ALICE, "src", 0);
    assert!(entries.iter().any(|e| e.path == p("/src/arborsync/.git/objects/39/deadbeef")));
}

#[test]
fn signature_request_for_a_git_object_fanout_dir_is_missing_hash() {
    let sandbox = SyncSandbox::new();
    sandbox.tree(&sandbox.central_root()).file("src/arborsync/.git/objects/39/deadbeef", b"blob");
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.rescan().unwrap();
    master.sub_alice();

    assert!(matches!(
        master.handle(ALICE, ProtocolMessage::NeedBlob { content_hash: ContentHash::ZERO }).unwrap(),
        Reply::Send(ProtocolMessage::BlobMissing { content_hash }) if content_hash == ContentHash::ZERO
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn directory_cas_survives_when_dir_metadata_is_eperm() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();

    let objects = sandbox.central_root().join("src/arborsync/.git/objects/39");
    std::fs::create_dir_all(&objects).unwrap();
    master.rescan().unwrap();
    let existing = master
        .meta(&p("/src/arborsync/.git/objects/39"))
        .unwrap()
        .unwrap();
    let status = std::process::Command::new("chflags").args(["uchg", objects.to_str().unwrap()]).status().expect("chflags");
    assert!(status.success(), "chflags uchg failed");

    let announced = dir_meta();
    let path = "/src/arborsync/.git/objects/39";
    let existing_seq = master.entry_seq(path);
    let res = master.handle(
        ALICE,
        commit_put("src", path, existing_seq, Some(existing), announced.clone()),
    );
    let _ = std::process::Command::new("chflags").args(["nouchg", objects.to_str().unwrap()]).status();
    assert!(matches!(
        res.unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(n),
            ..
        })) if n == Some(file_node(&announced))
    ));
    assert!(objects.is_dir() && master.meta(&p(path)).unwrap().unwrap().kind() == EntryKind::Dir);
}

#[test]
fn adopt_survey_keeps_a_file_the_survey_missed() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let tree = sandbox.tree(&sandbox.central_root());
    tree.file("seen.txt", b"seen");
    master.rescan().unwrap();

    master.start_rescan().unwrap();
    let batch = master.take_rescan_stats().unwrap();
    let stated = batch.into_iter().map(RescanStat::inspect).collect();
    // Create and index keep.txt after the directory listing was taken.
    tree.file("keep.txt", b"keep");
    master.note_local(LocalEvent::Changed(p("/keep.txt"))).unwrap();

    master.apply_rescan_stats(stated).unwrap();
    master.finish_rescan().unwrap();
    assert!(master.meta(&p("/keep.txt")).unwrap().is_some());
}

#[test]
fn adopt_survey_does_not_overwrite_a_newer_row() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let tree = sandbox.tree(&sandbox.central_root());
    tree.file("edit.txt", b"old bytes");
    master.rescan().unwrap();

    master.start_rescan().unwrap();
    let batch = master.take_rescan_stats().unwrap();
    let stated = batch.into_iter().map(RescanStat::inspect).collect();
    tree.file("edit.txt", b"newer bytes here");
    master.note_local(LocalEvent::Changed(p("/edit.txt"))).unwrap();
    let fresh = master.meta(&p("/edit.txt")).unwrap().unwrap();

    master.apply_rescan_stats(stated).unwrap();
    master.finish_rescan().unwrap();
    assert_eq!(master.meta(&p("/edit.txt")).unwrap().unwrap().content_hash(), fresh.content_hash());
}

#[test]
fn adopt_survey_drops_a_file_that_is_gone() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    sandbox.tree(&sandbox.central_root()).file("gone.txt", b"gone");
    master.rescan().unwrap();
    std::fs::remove_file(sandbox.central_root().join("gone.txt")).unwrap();
    assert!(plan_rescan(&mut master).is_empty());
    assert!(master.meta(&p("/gone.txt")).unwrap().is_none());
}

#[test]
fn directory_delete_reclaims_off_the_index_commit() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[b"doomed"]));
    master.sub_alice();

    let directory = master.seed_dir(ALICE, "src", "/src/big");
    let big_seq = master.entry_seq("/src/big");
    std::fs::create_dir(sandbox.central_root().join("src/big/leaf")).unwrap();

    // Delete must refuse to remove a directory with an unindexed child.
    let (rejected_path, _) =
        master.expect_cas_reject(ALICE, commit_delete("src", "/src/big", big_seq));
    assert_eq!(rejected_path, p("/src/big"));
    assert!(sandbox.central_root().join("src/big/leaf").is_dir());

    // Regular delete isolates the removed path into trash off the index commit.
    master.seed_file(ALICE, "src", "/src/doomed.txt", b"doomed");
    let doomed_seq = master.entry_seq("/src/doomed.txt");
    let MasterStep::ReclaimTrash { reply, trash } = master
        .step_session(None, ALICE, commit_delete("src", "/src/doomed.txt", doomed_seq))
        .unwrap()
    else {
        panic!("expected ReclaimTrash");
    };
    assert!(matches!(
        reply,
        ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(None),
            ..
        })
    ));
    assert!(master.meta(&p("/src/doomed.txt")).unwrap().is_none() && !sandbox.central_exists("src/doomed.txt") && trash.exists());

    master.expect_cas_accept(ALICE, commit_create("src", "/src/other", directory.clone()));
    assert!(sandbox.central_root().join("src/other").is_dir());

    master.rescan().unwrap();
    assert!(master.meta(&p("/src/doomed.txt")).unwrap().is_none());
    assert!(master.meta(&p("/src/other")).unwrap().is_some());

    master.expect_cas_accept(ALICE, commit_create("src", "/src/doomed.txt", directory));
    assert!(sandbox.central_root().join("src/doomed.txt").is_dir());

    reclaim_trash(&trash).unwrap();
    assert!(!trash.exists() && sandbox.central_root().join("src/doomed.txt").is_dir() && master.meta(&p("/src/other")).unwrap().is_some());
}

#[test]
fn directory_rename_reindexes_only_that_subtree() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    let tree = sandbox.tree(&sandbox.central_root());
    tree.file("src/dir/child.txt", b"inside");
    tree.file("src/blocked/secret.txt", b"nope");
    master.note_local(LocalEvent::Changed(p("/src/dir/child.txt"))).unwrap();
    master.note_local(LocalEvent::Changed(p("/src/blocked/secret.txt"))).unwrap();
    let dir_m = master.meta(&p("/src/dir")).unwrap().unwrap();
    let dir_seq = master.entry_seq("/src/dir");
    let child_m = master.meta(&p("/src/dir/child.txt")).unwrap().unwrap();
    let child_seq = master.entry_seq("/src/dir/child.txt");

    let blocked = sandbox.central_root().join("src/blocked");
    std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let move_dir = ProtocolMessage::Commit {
        transfer_id: TransferId::NONE,
        checkout_id: "src".into(),
        ops: vec![
            CommitOp { path: p("/src/moved"), base_seq: None, base: None, new: Some(dir_m.clone()) },
            CommitOp { path: p("/src/moved/child.txt"), base_seq: None, base: None, new: Some(child_m) },
            CommitOp { path: p("/src/dir/child.txt"), base_seq: child_seq, base: None, new: None },
            CommitOp { path: p("/src/dir"), base_seq: dir_seq, base: None, new: None },
        ],
    };
    assert_eq!(
        master.expect_rename_accept(ALICE, move_dir, "/src/dir", "/src/moved"),
        Some(file_node(&dir_m))
    );
    assert!(master.meta(&p("/src/moved/child.txt")).unwrap().is_some());
    let _ = std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o755));
}

#[test]
fn inbound_error_is_recorded_and_quiet() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    assert!(matches!(master.handle(ALICE, ProtocolMessage::error("keep_live", "/src/hello.txt")).unwrap(), Reply::Quiet));
}

#[test]
fn failed_publish_does_not_suppress_subsequent_local_change() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[b"hello"]));
    master.sub_alice();
    let _ = master.poll(ALICE);
    let blocker = sandbox.central_root().join("src/hello.txt");
    std::fs::create_dir_all(&blocker).unwrap();

    // Conditional create rejects an unindexed blocker directory with CasReject
    // and leaves the path unindexed so subsequent local changes still announce.
    let (rejected, current) = master.expect_cas_reject(
        ALICE,
        commit_create("src", "/src/hello.txt", file_meta(b"hello")),
    );
    assert_eq!(rejected, p("/src/hello.txt"));
    assert!(current.is_some_and(|m| m.is_dir()));
    std::fs::remove_dir(&blocker).unwrap();
    sandbox.tree(&sandbox.central_root()).file("src/hello.txt", b"hello");
    let out = master.plan_local(LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    assert_eq!(out.hash.len(), 1);
    let dones: Vec<_> = out.hash.into_iter().map(|n| n.run()).collect();
    let seq0 = master.master_seq().unwrap();
    assert!(master.commit_hashed_batch(dones).unwrap().hash.is_empty());
    assert!(matches!(&master.poll(ALICE)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes, _) = pull_changes(&mut master, ALICE, "src", seq0);
    assert!(changes.iter().any(|e| e.path == p("/src/hello.txt")
        && matches!(&e.kind, ChangeKind::Present(new) if new.content_hash() == hash_bytes(b"hello"))));
}

#[test]
fn dir_create_indexes_a_file_already_under_it() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    sandbox.tree(&sandbox.central_root()).file("src/dir/x", b"abcd");
    master.note_local(LocalEvent::Changed(p("/src/dir"))).unwrap();
    assert_eq!(master.meta(&p("/src/dir")).unwrap().map(|m| m.kind()), Some(EntryKind::Dir));
    let child = master.meta(&p("/src/dir/x")).unwrap().expect("child indexed");
    assert_eq!((child.kind(), child.size(), child.content_hash()), (EntryKind::File, 4, hash_bytes(b"abcd")));
}

#[test]
fn directory_delete_rejects_when_children_exist() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[b"v2-from-backup"]));
    master.sub_both();

    let project = master.seed_dir(ALICE, "src", "/src/project");
    let project_seq = master.entry_seq("/src/project");
    let doc_v1 = master.seed_file(ALICE, "src", "/src/project/doc.txt", b"v1");
    let doc_seq = master.entry_seq("/src/project/doc.txt");
    let doc_v2 = file_meta_at(b"v2-from-backup", MTIME + 1, 0o100644);
    master.expect_cas_accept(BACKUP, commit_put("bak", "/src/project/doc.txt", doc_seq, Some(doc_v1), doc_v2.clone()));

    let (path, cur) = master.expect_cas_reject(ALICE, commit_delete("src", "/src/project", project_seq));
    assert_eq!((path, cur), (p("/src/project"), Some(project)));
    assert_eq!(sandbox.read_central("src/project/doc.txt"), b"v2-from-backup");
    assert_eq!(master.meta(&p("/src/project/doc.txt")).unwrap(), Some(doc_v2));
}

#[test]
fn directory_type_change_to_file_rejects_when_children_exist() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[b"now-a-file"]));
    master.sub_alice();
    let nested = master.seed_dir(ALICE, "src", "/src/nested");
    let nested_seq = master.entry_seq("/src/nested");
    let kid = master.seed_file(ALICE, "src", "/src/nested/kid.txt", b"important-child");

    let (path, cur) = master.expect_cas_reject(ALICE, commit_put("src", "/src/nested", nested_seq, Some(nested.clone()), file_meta(b"now-a-file")));
    assert_eq!((path, cur), (p("/src/nested"), Some(nested)));
    assert_eq!(sandbox.read_central("src/nested/kid.txt"), b"important-child");
    assert_eq!(master.meta(&p("/src/nested/kid.txt")).unwrap(), Some(kid));
}

#[test]
fn handle_rename_rejects_content_mismatch_instead_of_indexing_stale_bytes() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    let _from_m = master.seed_file(ALICE, "src", "/src/a.txt", b"v1-bytes");
    let from_seq = master.entry_seq("/src/a.txt");

    let edited_to = file_meta_at(b"v2-edited-bytes", MTIME + 1, 0o100644);
    master.expect_error(
        ALICE,
        commit_rename("src", "/src/a.txt", from_seq, "/src/b.txt", edited_to),
        "missing_blob",
    );
    assert_eq!(sandbox.read_central("src/a.txt"), b"v1-bytes");
    assert!(!sandbox.central_exists("src/b.txt") && master.meta(&p("/src/b.txt")).unwrap().is_none());
}

#[test]
fn unreadable_central_file_on_watch_event_does_not_delete_or_fanout() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping unreadable-central-file check under root (geteuid() == 0)");
        return;
    }
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_both();
    let tree = sandbox.tree(&sandbox.central_root());
    tree.file("src/secret.txt", b"central-secret");
    tree.file("src/gated/inner.txt", b"inner-secret");
    master.rescan().unwrap();
    let _ = master.poll(BACKUP);

    let secret = sandbox.central_root().join("src/secret.txt");
    std::fs::write(&secret, b"central-secret-updated").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
    let res = master.note_local(LocalEvent::Changed(p("/src/secret.txt")));
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
    res.unwrap();
    assert!(master.meta(&p("/src/secret.txt")).unwrap().is_some());
    assert!(master.poll(BACKUP).is_empty());

    let gated = sandbox.central_root().join("src/gated");
    std::fs::set_permissions(&gated, std::fs::Permissions::from_mode(0o000)).unwrap();
    let res = master.note_local(LocalEvent::Changed(p("/src/gated/inner.txt")));
    std::fs::set_permissions(&gated, std::fs::Permissions::from_mode(0o755)).unwrap();
    res.unwrap();
    assert!(master.meta(&p("/src/gated/inner.txt")).unwrap().is_some());
    assert!(master.poll(BACKUP).is_empty());
}

#[test]
fn master_refuses_delete_and_type_change_of_root() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[b"not-a-dir"]));
    master.sub_backup(&[("bak", "/")]);

    let saved = sandbox.central_root().join(RESERVED_CONFLICTS).join("kept--0123456789abcdef");
    std::fs::create_dir_all(saved.parent().unwrap()).unwrap();
    std::fs::write(&saved, b"precious-conflict").unwrap();

    let root_m = master.meta(&p("/")).unwrap().expect("root indexed");
    let root_seq = master.entry_seq("/");
    assert!(matches!(
        master.handle(BACKUP, commit_delete("bak", "/", root_seq)).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::InvalidRoot),
            ..
        }))
    ));
    assert!(sandbox.central_root().is_dir() && std::fs::read(&saved).unwrap() == b"precious-conflict");

    assert!(matches!(
        master.handle(BACKUP, commit_put("bak", "/", root_seq, Some(root_m), file_meta(b"not-a-dir"))).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::InvalidRoot),
            ..
        }))
    ));
    assert!(sandbox.central_root().is_dir() && std::fs::read(&saved).unwrap() == b"precious-conflict");
}

#[test]
fn two_slaves_sharing_checkout_id_settle_cas_cleanly() {
    let sandbox = SyncSandbox::new();
    let (body_a, body_b) = (b"from-alice", b"from-backup");
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[body_a, body_b]));
    master.sub_alice();
    master.sub_backup(&[("src", "/src")]);

    let (meta_a, meta_b) = (file_meta(body_a), file_meta_at(body_b, MTIME + 1, 0o100644));
    assert!(matches!(
        master.handle(ALICE, commit_create("src", "/src/shared.txt", meta_a.clone())).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            path,
            outcome: TransferOutcome::Accepted(_),
            ..
        })) if path == p("/src/shared.txt")
    ));
    assert_eq!(sandbox.read_central("src/shared.txt"), body_a);
    assert!(matches!(
        master.handle(BACKUP, commit_create("src", "/src/shared.txt", meta_b)).unwrap(),
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Rejected(current),
            ..
        })) if current == Some(meta_a)
    ));
}

#[test]
fn commit_hashed_batch_commits_multiple_files_and_fans_out_all() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    let _ = master.poll(ALICE);
    let root = sandbox.central_root();

    for i in 0..5 {
        sandbox.tree(&root).file(&format!("src/f{i}.txt"), format!("body-{i}").as_bytes());
    }
    let needs = plan_rescan(&mut master);
    let _ = master.poll(ALICE);
    assert_eq!(needs.len(), 5);
    let dones: Vec<_> = needs.into_iter().map(arborsync_core::HashNeed::run).collect();
    let seq0 = master.master_seq().unwrap();
    assert!(master.commit_hashed_batch(dones).unwrap().hash.is_empty());
    assert!(matches!(&master.poll(ALICE)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes, seq1) = pull_changes(&mut master, ALICE, "src", seq0);
    let mut announced: Vec<_> = changes
        .into_iter()
        .filter_map(|e| matches!(e.kind, ChangeKind::Present(_)).then(|| e.path.as_str().to_string()))
        .collect();
    announced.sort();
    assert_eq!(announced, vec!["/src/f0.txt", "/src/f1.txt", "/src/f2.txt", "/src/f3.txt", "/src/f4.txt"]);
    for i in 0..5 {
        assert_eq!(master.meta(&p(&format!("/src/f{i}.txt"))).unwrap().unwrap().content_hash(), hash_bytes(format!("body-{i}").as_bytes()));
    }

    // Mixed batch: schedule f0.txt and f5.txt, then remove f0.txt before hashing so it yields Absent.
    sandbox.tree(&root).file("src/f0.txt", b"body-0-edited");
    sandbox.tree(&root).file("src/f5.txt", b"body-5");
    let mixed_plan = master
        .plan_local_batch([
            LocalEvent::Changed(p("/src/f0.txt")),
            LocalEvent::Changed(p("/src/f5.txt")),
        ])
        .unwrap();
    assert_eq!(mixed_plan.hash.len(), 2);
    std::fs::remove_file(root.join("src/f0.txt")).unwrap();
    let mixed: Vec<_> = mixed_plan.hash.into_iter().map(arborsync_core::HashNeed::run).collect();
    assert!(mixed.iter().any(|d| matches!(d.outcome, HashOutcome::Absent)));
    assert!(master.commit_hashed_batch(mixed).unwrap().hash.is_empty());
    assert!(master.meta(&p("/src/f0.txt")).unwrap().is_none());
    assert_eq!(master.meta(&p("/src/f5.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"body-5"));
    assert!(matches!(&master.poll(ALICE)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes2, _) = pull_changes(&mut master, ALICE, "src", seq1);
    assert!(changes2.iter().any(|e| e.path == p("/src/f0.txt") && e.kind == ChangeKind::Deleted));
    assert!(changes2.iter().any(|e| e.path == p("/src/f5.txt") && matches!(e.kind, ChangeKind::Present(_))));
}

#[test]
fn commit_hashed_batch_returns_all_followup_hashes_when_file_becomes_dir() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    let root = sandbox.central_root();
    sandbox.tree(&root).file("src/swap", b"old-file");
    master.note_local(LocalEvent::Changed(p("/src/swap"))).unwrap();
    let _ = master.poll(ALICE);

    sandbox.tree(&root).file("src/swap", b"edited-before-dir");
    let plan = master.plan_local(LocalEvent::Changed(p("/src/swap"))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    let stale_done = plan.hash.into_iter().next().unwrap().run();

    std::fs::remove_file(root.join("src/swap")).unwrap();
    for (f, b) in [("src/swap/a.txt", b"aaa".as_slice()), ("src/swap/b.txt", b"bbb"), ("src/swap/c.txt", b"ccc")] {
        sandbox.tree(&root).file(f, b);
    }
    let follow = master.commit_hashed_batch([stale_done]).unwrap();
    assert_eq!(follow.hash.len(), 3);
    let dones: Vec<_> = follow.hash.into_iter().map(arborsync_core::HashNeed::run).collect();
    assert!(master.commit_hashed_batch(dones).unwrap().hash.is_empty());
    for (name, body) in [("/src/swap/a.txt", b"aaa".as_slice()), ("/src/swap/b.txt", b"bbb"), ("/src/swap/c.txt", b"ccc")] {
        assert_eq!(master.meta(&p(name)).unwrap().unwrap().content_hash(), hash_bytes(body));
    }
}

#[test]
fn apply_survey_batches_unchanged_modified_added_and_deleted_entries() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let root = sandbox.central_root();
    let tree = sandbox.tree(&root);
    tree.file("src/unchanged.txt", b"same");
    tree.file("src/modified.txt", b"mod");
    tree.file("src/deleted.txt", b"gone");
    tree.file("src/gone_dir/nested.txt", b"bye");
    master.rescan().unwrap();
    master.sub_alice();
    let _ = master.poll(ALICE);

    let unchanged_before = master.meta(&p("/src/unchanged.txt")).unwrap().unwrap();
    let seq0 = master.master_seq().unwrap();

    std::fs::set_permissions(root.join("src/modified.txt"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::remove_file(root.join("src/deleted.txt")).unwrap();
    std::fs::remove_dir_all(root.join("src/gone_dir")).unwrap();
    std::fs::create_dir(root.join("src/added_dir")).unwrap();
    tree.file("src/added.txt", b"brand-new");

    let needs = plan_rescan(&mut master);
    let dones: Vec<_> = needs.into_iter().map(arborsync_core::HashNeed::run).collect();
    assert!(master.commit_hashed_batch(dones).unwrap().hash.is_empty());

    assert_eq!(master.meta(&p("/src/unchanged.txt")).unwrap(), Some(unchanged_before));
    assert_eq!(master.meta(&p("/src/modified.txt")).unwrap().unwrap().mode() & 0o7777, 0o755);
    assert_eq!(master.meta(&p("/src/deleted.txt")).unwrap(), None);
    assert_eq!(master.meta(&p("/src/gone_dir")).unwrap(), None);
    assert_eq!(master.meta(&p("/src/gone_dir/nested.txt")).unwrap(), None);
    assert!(master.meta(&p("/src/added_dir")).unwrap().is_some());
    assert_eq!(master.meta(&p("/src/added.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"brand-new"));
    assert!(!recompute_index(&master.storage_handle()).unwrap());

    assert!(matches!(&master.poll(ALICE)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes, _) = pull_changes(&mut master, ALICE, "src", seq0);
    assert!(!changes.iter().any(|e| e.path == p("/src/unchanged.txt")));
    assert!(changes.iter().any(|e| e.path == p("/src/modified.txt") && matches!(e.kind, ChangeKind::Present(_))));
    assert!(changes.iter().any(|e| e.path == p("/src/deleted.txt") && e.kind == ChangeKind::Deleted));
    assert!(changes.iter().any(|e| e.path == p("/src/gone_dir") && e.kind == ChangeKind::Deleted));
    assert!(changes.iter().any(|e| e.path == p("/src/added_dir") && matches!(e.kind, ChangeKind::Present(_))));
    assert!(changes.iter().any(|e| e.path == p("/src/added.txt") && matches!(e.kind, ChangeKind::Present(_))));
}

#[test]
fn directory_rename_remaps_descendants_without_rehashing_disk() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    master.sub_backup(&[("src", "/src")]);
    let root = sandbox.central_root();
    sandbox.tree(&root).file("src/dir/nested/child.txt", b"secret-bytes");
    master.note_local(LocalEvent::Changed(p("/src/dir/nested/child.txt"))).unwrap();
    let (_, _) = (master.poll(ALICE), master.poll(BACKUP));

    let dir_m = master.meta(&p("/src/dir")).unwrap().unwrap();
    let nested_m = master.meta(&p("/src/dir/nested")).unwrap().unwrap();
    let child_m = master.meta(&p("/src/dir/nested/child.txt")).unwrap().unwrap();
    let child_ino = std::fs::symlink_metadata(root.join("src/dir/nested/child.txt")).unwrap().ino();

    let seq0 = master.master_seq().unwrap();
    let dir_seq = master.entry_seq("/src/dir");
    let nested_seq = master.entry_seq("/src/dir/nested");
    let child_seq = master.entry_seq("/src/dir/nested/child.txt");
    // 1. Remote multi-op move from Alice renames child in place (same inode, zero blob transfer).
    let move_remote = ProtocolMessage::Commit {
        transfer_id: TransferId::NONE,
        checkout_id: "src".into(),
        ops: vec![
            CommitOp { path: p("/src/moved"), base_seq: None, base: None, new: Some(dir_m.clone()) },
            CommitOp { path: p("/src/moved/nested"), base_seq: None, base: None, new: Some(nested_m.clone()) },
            CommitOp { path: p("/src/moved/nested/child.txt"), base_seq: None, base: None, new: Some(child_m.clone()) },
            CommitOp { path: p("/src/dir/nested/child.txt"), base_seq: child_seq, base: None, new: None },
            CommitOp { path: p("/src/dir/nested"), base_seq: nested_seq, base: None, new: None },
            CommitOp { path: p("/src/dir"), base_seq: dir_seq, base: None, new: None },
        ],
    };
    master.expect_rename_accept(ALICE, move_remote, "/src/dir", "/src/moved");
    for gone in ["/src/dir", "/src/dir/nested", "/src/dir/nested/child.txt"] {
        assert_eq!(master.meta(&p(gone)).unwrap(), None);
    }
    assert_eq!(master.meta(&p("/src/moved")).unwrap(), Some(dir_m));
    assert_eq!(master.meta(&p("/src/moved/nested")).unwrap(), Some(nested_m.clone()));
    assert_eq!(master.meta(&p("/src/moved/nested/child.txt")).unwrap(), Some(child_m.clone()));
    assert_eq!(std::fs::symlink_metadata(root.join("src/moved/nested/child.txt")).unwrap().ino(), child_ino);
    assert!(!recompute_index(&master.storage_handle()).unwrap());
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes1, seq1) = pull_changes(&mut master, BACKUP, "src", seq0);
    assert!(changes1.iter().any(|e| e.path == p("/src/dir") && e.kind == ChangeKind::Deleted));
    assert!(changes1.iter().any(|e| e.path == p("/src/moved") && matches!(e.kind, ChangeKind::Present(_))));

    // 2. Local rename on Master skips reading disk even when the moved file is 0o000.
    std::fs::set_permissions(root.join("src/moved/nested/child.txt"), std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::rename(root.join("src/moved"), root.join("src/local_moved")).unwrap();
    master.note_local_batch([LocalEvent::Removed(p("/src/moved")), LocalEvent::Changed(p("/src/local_moved"))]).unwrap();
    assert_eq!(master.meta(&p("/src/moved/nested/child.txt")).unwrap(), None);
    assert_eq!(master.meta(&p("/src/local_moved/nested")).unwrap(), Some(nested_m));
    let moved_child = master.meta(&p("/src/local_moved/nested/child.txt")).unwrap().expect("child indexed");
    assert_eq!(moved_child.content_hash(), child_m.content_hash());
    assert!(!recompute_index(&master.storage_handle()).unwrap());
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes2, _) = pull_changes(&mut master, BACKUP, "src", seq1);
    assert!(changes2.iter().any(|e| e.path == p("/src/moved") && e.kind == ChangeKind::Deleted));
    assert!(changes2.iter().any(|e| e.path == p("/src/local_moved") && matches!(e.kind, ChangeKind::Present(_))));
    let _ = std::fs::set_permissions(root.join("src/local_moved/nested/child.txt"), std::fs::Permissions::from_mode(0o644));
}

#[test]
fn handle_rename_rejects_self_descendant_and_returns_send_many_even_when_unwritable() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_alice();
    sandbox.tree(&sandbox.central_root()).file("src/dir/a.txt", b"hello");
    master.rescan().unwrap();
    let _ = master.poll(ALICE);
    let dir_m = master.meta(&p("/src/dir")).unwrap().unwrap();
    let dir_seq = master.entry_seq("/src/dir");
    let file_m = master.meta(&p("/src/dir/a.txt")).unwrap().unwrap();
    let file_seq = master.entry_seq("/src/dir/a.txt");

    master.expect_error(ALICE, commit_rename("src", "/src/dir", dir_seq, "/src/dir", dir_m.clone()), "invalid_commit");
    master.expect_cas_reject(ALICE, commit_rename("src", "/src/dir", dir_seq, "/src/dir/sub", dir_m.clone()));

    assert_eq!(
        master.expect_rename_accept(ALICE, commit_rename("src", "/src/dir/a.txt", file_seq, "/src/dir/b.txt", file_m.clone()), "/src/dir/a.txt", "/src/dir/b.txt"),
        Some(file_node(&file_m))
    );
    assert!(master.poll(ALICE).is_empty());
}

#[test]
fn master_note_renamed_verifies_content_handles_reserved_and_unindexed_dirs() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("bak", "/")]);
    let root = sandbox.central_root();

    // 1. Content mismatch falls back to Delete + Present in change feed.
    sandbox.tree(&root).file("src/a.txt", b"v1");
    master.note_local(LocalEvent::Changed(p("/src/a.txt"))).unwrap();
    let _ = master.poll(BACKUP);
    let seq0 = master.master_seq().unwrap();
    std::fs::rename(root.join("src/a.txt"), root.join("src/b.txt")).unwrap();
    std::fs::write(root.join("src/b.txt"), b"v2-modified").unwrap();
    master.note_local_batch([LocalEvent::Removed(p("/src/a.txt")), LocalEvent::Changed(p("/src/b.txt"))]).unwrap();
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes1, seq1) = pull_changes(&mut master, BACKUP, "bak", seq0);
    assert!(changes1.iter().any(|e| e.path == p("/src/a.txt") && e.kind == ChangeKind::Deleted));
    assert!(changes1.iter().any(|e| e.path == p("/src/b.txt") && matches!(&e.kind, ChangeKind::Present(new) if new.content_hash() == hash_bytes(b"v2-modified"))));

    // 2. Moves crossing reserved root paths.
    sandbox.tree(&root).file(".arborsync-tmp/staged.txt", b"staged");
    std::fs::rename(root.join(".arborsync-tmp/staged.txt"), root.join("src/live.txt")).unwrap();
    master.note_local_batch([LocalEvent::Removed(p("/.arborsync-tmp/staged.txt")), LocalEvent::Changed(p("/src/live.txt"))]).unwrap();
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes2, seq2) = pull_changes(&mut master, BACKUP, "bak", seq1);
    assert!(changes2.iter().any(|e| e.path == p("/src/live.txt") && matches!(&e.kind, ChangeKind::Present(new) if new.content_hash() == hash_bytes(b"staged"))));

    std::fs::create_dir_all(root.join(".arborsync-conflicts")).unwrap();
    std::fs::rename(root.join("src/live.txt"), root.join(".arborsync-conflicts/live.txt")).unwrap();
    master.note_local_batch([LocalEvent::Removed(p("/src/live.txt")), LocalEvent::Changed(p("/.arborsync-conflicts/live.txt"))]).unwrap();
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes3, seq3) = pull_changes(&mut master, BACKUP, "bak", seq2);
    assert!(changes3.iter().any(|e| e.path == p("/src/live.txt") && e.kind == ChangeKind::Deleted));
    assert_eq!(master.meta(&p("/src/live.txt")).unwrap(), None);

    // 3. Unindexed directory rename walks and indexes descendants.
    sandbox.tree(&root).file("src/imported/sub/leaf.txt", b"leaf-data");
    master.note_local_batch([LocalEvent::Removed(p("/src/never_indexed")), LocalEvent::Changed(p("/src/imported"))]).unwrap();
    assert!(master.meta(&p("/src/imported")).unwrap().is_some() && master.meta(&p("/src/imported/sub")).unwrap().is_some());
    assert_eq!(master.meta(&p("/src/imported/sub/leaf.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"leaf-data"));
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes4, _) = pull_changes(&mut master, BACKUP, "bak", seq3);
    assert!(changes4.iter().any(|e| e.path == p("/src/imported/sub/leaf.txt") && matches!(e.kind, ChangeKind::Present(_))));
}

#[test]
fn cross_checkout_dir_rename_fans_out_descendants_on_enter_and_deletes_on_leave() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_both();
    let root = sandbox.central_root();

    sandbox.tree(&root).file("outside/tree/sub/a.txt", b"alpha");
    master.rescan().unwrap();
    let (_, _) = (master.poll(ALICE), master.poll(BACKUP));
    let seq0 = master.master_seq().unwrap();

    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::rename(root.join("outside/tree"), root.join("src/tree")).unwrap();
    master.note_local_batch([LocalEvent::Removed(p("/outside/tree")), LocalEvent::Changed(p("/src/tree"))]).unwrap();
    assert!(matches!(&master.poll(ALICE)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (alice_in, seq1) = pull_changes(&mut master, ALICE, "src", seq0);
    let mut announced: Vec<_> = alice_in.into_iter().filter_map(|e| matches!(e.kind, ChangeKind::Present(_)).then_some(e.path)).collect();
    announced.sort();
    assert_eq!(announced, vec![p("/src"), p("/src/tree"), p("/src/tree/sub"), p("/src/tree/sub/a.txt")]);
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));

    std::fs::create_dir_all(root.join("archive")).unwrap();
    std::fs::rename(root.join("src/tree"), root.join("archive/tree")).unwrap();
    master.note_local_batch([LocalEvent::Removed(p("/src/tree")), LocalEvent::Changed(p("/archive/tree"))]).unwrap();
    assert!(matches!(&master.poll(ALICE)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (alice_out, _) = pull_changes(&mut master, ALICE, "src", seq1);
    let mut deleted: Vec<_> = alice_out.into_iter().filter_map(|e| (e.kind == ChangeKind::Deleted).then_some(e.path)).collect();
    deleted.sort();
    assert_eq!(deleted, vec![p("/src/tree"), p("/src/tree/sub"), p("/src/tree/sub/a.txt")]);
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
}

#[test]
fn master_hash_outcome_absent_verifies_disk_presence_and_previous_match() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("bak", "/")]);
    let root = sandbox.central_root();

    sandbox.tree(&root).file("src/f.txt", b"v1");
    master.note_local(LocalEvent::Changed(p("/src/f.txt"))).unwrap();
    let _ = master.poll(BACKUP);
    let v1_m = master.meta(&p("/src/f.txt")).unwrap().unwrap();

    // 1. Concurrent recreate on disk with stale HashOutcome::Absent.
    std::fs::write(root.join("src/f.txt"), b"v1-edit").unwrap();
    let need = master.plan_local(LocalEvent::Changed(p("/src/f.txt"))).unwrap().hash.into_iter().next().unwrap();
    std::fs::remove_file(root.join("src/f.txt")).unwrap();
    let absent_done = need.clone().run();
    let extra_absent = need.run();
    assert!(matches!(absent_done.outcome, HashOutcome::Absent));

    std::fs::write(root.join("src/f.txt"), b"recreated").unwrap();
    let plan = master.commit_hashed(absent_done).unwrap();
    assert!(master.meta(&p("/src/f.txt")).unwrap().is_some() && master.poll(BACKUP).is_empty());
    assert_eq!(plan.hash.len(), 1);
    master.commit_hashed_batch(plan.hash.into_iter().map(arborsync_core::HashNeed::run)).unwrap();
    assert_eq!(master.meta(&p("/src/f.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"recreated"));
    let _ = master.poll(BACKUP);

    // 2. Stale HashOutcome::Absent after v2 committed must not delete newer v2 row.
    let v2_m = master.meta(&p("/src/f.txt")).unwrap().unwrap();
    assert_ne!(v1_m, v2_m);
    let _ = master.commit_hashed(extra_absent).unwrap();
    assert_eq!(master.meta(&p("/src/f.txt")).unwrap(), Some(v2_m));
    assert!(master.poll(BACKUP).is_empty());
}

#[test]
fn master_note_renamed_with_recreated_from_indexes_and_fans_out_both() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("bak", "/")]);
    let root = sandbox.central_root();
    let tree = sandbox.tree(&root);

    tree.file("src/dir/COMMIT", b"old-commit");
    tree.file("src/dir/release/store", b"old-store");
    tree.set_mtime_ns("src/dir", MTIME - 86_400_000_000_000);
    master.note_local(LocalEvent::Changed(p("/src/dir"))).unwrap();
    let _ = master.poll(BACKUP);
    let seq0 = master.master_seq().unwrap();

    std::fs::rename(root.join("src/dir"), root.join("src/dir.old")).unwrap();
    std::fs::create_dir_all(root.join("src/dir/release")).unwrap();
    std::fs::write(root.join("src/dir/COMMIT"), b"new-commit").unwrap();
    std::fs::write(root.join("src/dir/release/store"), b"new-store").unwrap();
    master.note_local_batch([LocalEvent::Removed(p("/src/dir")), LocalEvent::Changed(p("/src/dir.old"))]).unwrap();

    assert_eq!(master.meta(&p("/src/dir.old/COMMIT")).unwrap().unwrap().content_hash(), hash_bytes(b"old-commit"));
    assert_eq!(master.meta(&p("/src/dir/COMMIT")).unwrap().unwrap().content_hash(), hash_bytes(b"new-commit"));
    assert_eq!(master.meta(&p("/src/dir/release/store")).unwrap().unwrap().content_hash(), hash_bytes(b"new-store"));
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes, _) = pull_changes(&mut master, BACKUP, "bak", seq0);
    assert!(changes.iter().any(|e| e.path == p("/src/dir.old/COMMIT") && matches!(&e.kind, ChangeKind::Present(new) if new.content_hash() == hash_bytes(b"old-commit"))));
    assert!(changes.iter().any(|e| e.path == p("/src/dir/COMMIT") && matches!(&e.kind, ChangeKind::Present(new) if new.content_hash() == hash_bytes(b"new-commit"))));

    // Out-of-order Changed(from) before Renamed(from -> to).
    tree.file("src/dir2/COMMIT", b"old-2");
    tree.set_mtime_ns("src/dir2", MTIME - 86_400_000_000_000);
    master.note_local(LocalEvent::Changed(p("/src/dir2"))).unwrap();
    let _ = master.poll(BACKUP);
    std::fs::rename(root.join("src/dir2"), root.join("src/dir2.old")).unwrap();
    std::fs::create_dir_all(root.join("src/dir2")).unwrap();
    std::fs::write(root.join("src/dir2/COMMIT"), b"new-2").unwrap();
    master.note_local(LocalEvent::Changed(p("/src/dir2"))).unwrap();
    master.note_local_batch([LocalEvent::Removed(p("/src/dir2")), LocalEvent::Changed(p("/src/dir2.old"))]).unwrap();
    assert_eq!(master.meta(&p("/src/dir2/COMMIT")).unwrap().unwrap().content_hash(), hash_bytes(b"new-2"));
    assert_eq!(master.meta(&p("/src/dir2.old/COMMIT")).unwrap().unwrap().content_hash(), hash_bytes(b"old-2"));
}

#[test]
fn announce_under_regular_file_ancestor_returns_cas_reject_not_io_error() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[b"cannot live under a file"]));
    master.sub_alice();
    master.sub_backup(&[("src", "/src")]);

    master.seed_file(ALICE, "src", "/src/node", b"i am a file, not a dir");
    let (_, current) = master.expect_cas_reject(BACKUP, commit_create("src", "/src/node/child.txt", file_meta_at(b"cannot live under a file", MTIME + 1, 0o100644)));
    assert_eq!(current, None);
    assert!(master.meta(&p("/src/node/child.txt")).unwrap().is_none());
}

#[test]
fn master_refuses_case_colliding_commits_when_case_insensitive_checkout_covers_prefix() {
    use arborsync_core::master::MasterError;
    use arborsync_core::test_support::{TestMaster, subscribe, subscribe_case_insensitive};

    let sandbox = SyncSandbox::new();
    let cfg = sandbox.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src", "/other"]),
        slave_acl("dev-mac", BACKUP, &["/src"]),
    ]);
    let mut master = TestMaster::new(
        Master::open(LoadedMaster::load(&cfg).unwrap(), mem_store()).unwrap(),
        MemoryContent::new(),
    );

    // Alice is case-sensitive on /src and /other; Backup (macOS) is case-insensitive on /src only.
    assert!(matches!(
        master.handle(ALICE, subscribe("dev-alice", &[("src", "/src"), ("other", "/other")])).unwrap(),
        Reply::Send(ProtocolMessage::SubscribeAck { .. })
    ));
    assert!(matches!(
        master.handle(BACKUP, subscribe_case_insensitive("dev-mac", &[("src", "/src")])).unwrap(),
        Reply::Send(ProtocolMessage::SubscribeAck { .. })
    ));

    // Seed /src/README and /src/caf\u{00e9}.txt.
    master.seed_file(ALICE, "src", "/src/README", b"upper");
    master.seed_file(ALICE, "src", "/src/caf\u{00e9}.txt", b"coffee");
    let other_meta = master.seed_file(ALICE, "src", "/src/other.txt", b"other");
    let other_seq = master.entry_seq("/src/other.txt");

    // 1. Remote Commit creating /src/readme is refused with CaseCollision.
    let reply = master
        .handle(ALICE, commit_create("src", "/src/readme", file_meta(b"lower")))
        .unwrap();
    assert!(matches!(
        reply,
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::CaseCollision { ref existing }),
            ..
        })) if existing == "/src/README"
    ));

    // 2. Remote Commit creating /src/CAF\u{00c9}.txt (case+NFC collision) is refused.
    let reply = master
        .handle(ALICE, commit_create("src", "/src/CAF\u{00c9}.txt", file_meta(b"COFFEE")))
        .unwrap();
    assert!(matches!(
        reply,
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::CaseCollision { ref existing }),
            ..
        })) if existing == "/src/caf\u{00e9}.txt"
    ));

    // 3. Remote Rename /src/other.txt -> /src/readme is refused with CaseCollision.
    let reply = master
        .handle(
            ALICE,
            commit_rename("src", "/src/other.txt", other_seq, "/src/readme", other_meta.clone()),
        )
        .unwrap();
    assert!(matches!(
        reply,
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::CaseCollision { ref existing }),
            ..
        })) if existing == "/src/README"
    ));

    // 3b. Overwriting /src/README at its exact spelling is NOT a case collision.
    let readme_meta = master.meta(&p("/src/README")).unwrap().unwrap();
    let readme_seq = master.entry_seq("/src/README");
    let overwrite_readme = ProtocolMessage::Commit {
        transfer_id: TransferId(201),
        checkout_id: "src".into(),
        ops: vec![
            CommitOp { path: p("/src/README"), base_seq: readme_seq, base: Some(readme_meta), new: Some(other_meta.clone()) },
            CommitOp { path: p("/src/other.txt"), base_seq: other_seq, base: Some(other_meta.clone()), new: None },
        ],
    };
    assert_eq!(
        master.expect_rename_accept(ALICE, overwrite_readme, "/src/other.txt", "/src/README"),
        Some(file_node(&other_meta))
    );
    assert_eq!(sandbox.read_central("src/README"), b"other");

    // 4. Local commit on master for a colliding directory /src/README_DIR vs /src/readme_dir is refused.
    master.seed_file(ALICE, "src", "/src/Docs/a.txt", b"a");
    std::fs::create_dir_all(sandbox.central_root().join("src/Docs")).unwrap();
    // Committing a colliding subdir /src/docs/b.txt is refused because /src/Docs collides with /src/docs.
    let reply = master
        .handle(ALICE, commit_create("src", "/src/docs/b.txt", file_meta(b"b")))
        .unwrap();
    assert!(matches!(
        reply,
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::CaseCollision { ref existing }),
            ..
        })) if existing == "/src/Docs"
    ));

    // 5. Local note_local creating a colliding entry on master returns MasterError::CaseCollision.
    // On a case-sensitive master, creating /src/README2 and /src/readme2 locally refuses the second.
    master.seed_file(ALICE, "src", "/src/OnlyOne", b"1");
    let err = master
        .note_local(LocalEvent::Changed(p("/src/onlyone")))
        .err();
    // On case-insensitive host FS (macOS), stat("onlyone") finds OnlyOne and triggers CaseCollision;
    // on case-sensitive host FS (Linux), create it explicitly to test local commit refusal.
    if err.is_none() {
        std::fs::write(sandbox.central_root().join("src/onlyone"), b"2").unwrap();
        let err = master
            .note_local(LocalEvent::Changed(p("/src/onlyone")))
            .expect_err("local colliding commit must be refused");
        assert!(matches!(err, MasterError::CaseCollision { .. }));
    } else {
        assert!(matches!(err, Some(MasterError::CaseCollision { .. })));
    }

    // 6. Under /other (NOT covered by any case-insensitive checkout), /other/README + /other/readme
    // is NOT refused with CaseCollision (proceeds past collision check to MissingBlob).
    master.seed_file(ALICE, "other", "/other/README", b"upper-other");
    let reply = master
        .handle(ALICE, commit_create("other", "/other/readme", file_meta(b"lower-other")))
        .unwrap();
    assert!(
        matches!(
            reply,
            Reply::Send(ProtocolMessage::TransferResult(TransferResult {
                outcome: TransferOutcome::Failed(TransferFailure::MissingBlob),
                ..
            }))
        ),
        "expected MissingBlob (not CaseCollision) when no case-insensitive checkout covers /other, got {reply:?}"
    );
}
