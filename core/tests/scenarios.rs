use arborsync_core::LocalEvent;
use arborsync_core::master::Reply as MasterReply;
use arborsync_core::merkle::{empty_dir_node, file_node};
use arborsync_core::meta::{EntryKind, collect_from_path, hash_bytes};
use arborsync_core::path::{RESERVED_CONFLICTS, RESERVED_TMP, conflict_sidecar_path};
use arborsync_core::protocol::{ChangeEntry, ChangeKind, ProtocolMessage};
use arborsync_core::test_support::{
    ALICE, BACKUP, MTIME, MemoryContent, SyncSandbox, TestMaster, TestPair, TestSlave, alice_slave,
    backup_slave, cas_accept_seq, cas_reject, changes_present, commit_create, file_meta,
    master_send as master_msg, msg_transfer_id, p, root_ack, slave_send as slave_msgs, subscribe,
    two_slave_master,
};
use arborsync_core::watch::{WatchEvent, WatchKind, to_local_events};

fn tmp_contains_body(tmp: &std::path::Path, body: &[u8]) -> bool {
    std::fs::read_dir(tmp).ok().is_some_and(|entries| {
        entries
            .filter_map(|e| e.ok())
            .any(|e| std::fs::read(e.path()).ok().is_some_and(|b| b == body))
    })
}

fn fetch_changes(
    master: &mut TestMaster,
    peer: [u8; 32],
    checkout_id: &str,
    since_seq: u64,
) -> (Vec<ChangeEntry>, u64) {
    match master_msg(
        master
            .handle(
                peer,
                ProtocolMessage::GetChanges {
                    checkout_id: checkout_id.into(),
                    since_seq,
                    after_path: None,
                    max_bytes: arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
                },
            )
            .unwrap(),
    ) {
        ProtocolMessage::ChangesResponse {
            entries, next_seq, ..
        } => (entries, next_seq),
        other => panic!("expected ChangesResponse, got {other:?}"),
    }
}

fn deliver_changes(
    master: &mut TestMaster,
    peer: [u8; 32],
    slave: &mut TestSlave,
    notifications: Vec<ProtocolMessage>,
) -> Vec<String> {
    let mut fetched_checkouts = Vec::new();
    let mut queue = std::collections::VecDeque::from(notifications);
    while let Some(msg) = queue.pop_front() {
        for req in slave.send(msg) {
            if let ProtocolMessage::GetChanges {
                ref checkout_id, ..
            } = req
            {
                fetched_checkouts.push(checkout_id.clone());
            }
            if let MasterReply::Send(reply) = master.handle(peer, req).unwrap() {
                queue.push_back(reply);
            }
        }
    }
    fetched_checkouts
}

#[test]
fn reserved_sidecar_dirs_stay_off_the_index() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[hello]));
    master.sub_backup(&[("bak", "/")]);

    let (central, local) = (master.central_root().to_path_buf(), slave.local("src"));
    for root in [&central, &local] {
        let tree = sandbox.tree(root);
        tree.file(&format!("{RESERVED_TMP}/scratch"), b"tmp");
        tree.file(&format!("{RESERVED_CONFLICTS}/noise"), b"noise");
        tree.file("keep.txt", b"keep");
    }
    master.rescan().unwrap();
    slave.rescan("src").unwrap();

    assert_eq!(master.meta(&p("/keep.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"keep"));
    assert_eq!(master.meta(&p("/.arborsync-tmp/scratch")).unwrap(), None);
    assert_eq!(master.meta(&p("/.arborsync-conflicts/noise")).unwrap(), None);
    assert_eq!(slave.meta("src", &p("/src/keep.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"keep"));
    assert_eq!(slave.meta("src", &p("/src/.arborsync-tmp/scratch")).unwrap(), None);
    assert_eq!(slave.meta("src", &p("/src/.arborsync-conflicts/noise")).unwrap(), None);

    let _ = master.poll(BACKUP);
    master.note_local(LocalEvent::Changed(p("/.arborsync-tmp/scratch"))).unwrap();
    assert!(master.poll(BACKUP).is_empty());
    assert!(slave.note_local("src", LocalEvent::Changed(p("/src/.arborsync-tmp/scratch"))).unwrap().is_empty());

    assert!(slave.send(changes_present("src", "/src/hello.txt", 1, file_meta(hello))).is_empty());
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), hello);
    assert!(!tmp_contains_body(&local.join(RESERVED_TMP), hello));
}

#[test]
fn same_slave_src_and_root_apply_independently() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[hello]));
    let mut slave = backup_slave(&sandbox, MemoryContent::with_bodies(&[hello]));
    master.sub_alice();
    master.sub_backup(&[("src", "/src"), ("bak", "/")]);

    let (src, bak) = (slave.local("src"), slave.local("bak"));
    sandbox.tree(&src).file("hello.txt", b"src-only");
    let local_msgs = slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    match &slave.settle_offers(local_msgs)[..] {
        [ProtocolMessage::Commit { ops, .. }] if ops.len() == 1 => {
            assert_eq!(ops[0].path, p("/src/hello.txt"));
            assert_eq!(ops[0].new.as_ref().unwrap().content_hash(), hash_bytes(b"src-only"));
        }
        other => panic!("expected Commit, got {other:?}"),
    }
    assert_eq!(std::fs::read(src.join("hello.txt")).unwrap(), b"src-only");
    assert!(!bak.join("src/hello.txt").exists());
    assert_eq!(slave.meta("bak", &p("/src/hello.txt")).unwrap(), None);

    let new = file_meta(hello);
    assert_eq!(
        master.expect_cas_accept(ALICE, commit_create("src", "/src/other.txt", new.clone())),
        Some(file_node(&new))
    );
    assert!(master.poll(ALICE).is_empty());

    let pushed = master.poll(BACKUP);
    assert!(matches!(&pushed[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let mut ids = deliver_changes(&mut master, BACKUP, &mut slave, pushed);
    ids.sort();
    assert_eq!(ids, ["bak", "src"]);
    assert_eq!(std::fs::read(src.join("other.txt")).unwrap(), hello);
    assert_eq!(std::fs::read(bak.join("src/other.txt")).unwrap(), hello);
    assert_eq!(slave.last_synced("src", &p("/src/other.txt")).unwrap(), Some(file_node(&new)));
    assert_eq!(slave.last_synced("bak", &p("/src/other.txt")).unwrap(), Some(file_node(&new)));
}

#[test]
fn cas_reject_sidecars_loser_then_live_path_is_the_winner() {
    let sandbox = SyncSandbox::new();
    let winner = b"master";
    sandbox.tree(&sandbox.central_root()).file("src/hello.txt", winner);
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[winner]));
    master.sub_alice();

    let local = slave.local("src");
    sandbox.tree(&local).file("hello.txt", b"local");
    let local_msgs = slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    let msg = slave.settle_offers(local_msgs).pop().unwrap();
    let id = msg_transfer_id(&msg);
    let (_, current) = master.expect_cas_reject(ALICE, msg);
    assert_eq!(current.as_ref().unwrap().content_hash(), hash_bytes(winner));

    assert!(slave.send(cas_reject(id, "src", "/src/hello.txt", current)).is_empty());
    let sidecar = conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash_bytes(b"local"));
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"local");
    assert!(sidecar.starts_with(local.join(RESERVED_CONFLICTS)));
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), winner);
    assert_eq!(sandbox.read_central("src/hello.txt"), winner);
}

#[test]
fn incoming_announce_sidecars_when_content_differs_and_meta_only_does_not() {
    let sandbox = SyncSandbox::new();
    let remote = b"remote";
    let mut slave = alice_slave(&sandbox, MemoryContent::with_bodies(&[remote]));
    let local = slave.local("src");
    sandbox.tree(&local).file("hello.txt", b"local");
    slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();

    assert!(slave.send(changes_present("src", "/src/hello.txt", 1, file_meta(remote))).is_empty());
    let sidecar = conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash_bytes(b"local"));
    assert_eq!(std::fs::read(&sidecar).unwrap(), b"local");
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), remote);

    let live = slave.meta("src", &p("/src/hello.txt")).unwrap().unwrap();
    assert!(slave.send(changes_present("src", "/src/hello.txt", 2, live.with_mode(0o100755))).is_empty());
    assert!(!conflict_sidecar_path(&local, &p("/src/hello.txt"), &hash_bytes(remote)).exists());
    assert_eq!(std::fs::read(local.join("hello.txt")).unwrap(), remote);
    assert_eq!(slave.meta("src", &p("/src/hello.txt")).unwrap().unwrap().mode(), 0o100755);
}

#[test]
fn unmodified_echo_is_silent_then_immediate_mtime_and_mode_edits_announce() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    let applied = slave.seed_remote_file("src", "/src/hello.txt", hello);
    let applied_node = file_node(&applied);

    // Unmodified watcher echoes right after remote apply produce no announce.
    assert!(slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap().is_empty());
    assert!(slave.note_local("src", LocalEvent::Metadata(p("/src/hello.txt"))).unwrap().is_empty());

    // An immediate mtime-only edit announces right away without any suppression window.
    let local = slave.local("src");
    sandbox.tree(&local).set_mtime_ns("hello.txt", MTIME + 1_000_000_000);
    let hello_hp = arborsync_core::HostPath::resolve(&local, &p("/hello.txt")).unwrap();
    let disk = collect_from_path(&hello_hp).unwrap().unwrap();
    assert_eq!(disk.content_hash(), hash_bytes(hello));
    assert_ne!(file_node(&disk), applied_node);
    let mtime_msgs = slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    let (mtime_id, mtime_node) = match &slave.settle_offers(mtime_msgs)[..] {
        [ProtocolMessage::Commit { transfer_id, ops, .. }] if ops.len() == 1 => {
            let op = &ops[0];
            let new = op.new.as_ref().unwrap();
            assert_eq!(op.path, p("/src/hello.txt"));
            assert_eq!(new.content_hash(), hash_bytes(hello));
            assert_eq!(new.mtime_ns(), MTIME + 1_000_000_000);
            assert_eq!(op.base.as_ref(), Some(&applied));
            (*transfer_id, file_node(new))
        }
        other => panic!("expected mtime Commit, got {other:?}"),
    };
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(applied_node));
    let s1 = slave.alloc_seq();
    slave.send(cas_accept_seq(mtime_id, "src", "/src/hello.txt", Some(mtime_node), s1));

    // An immediate chmod announces right away too.
    std::fs::set_permissions(local.join("hello.txt"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mode_msgs = slave.note_local("src", LocalEvent::Metadata(p("/src/hello.txt"))).unwrap();
    let (mode_id, mode_node) = match &slave.settle_offers(mode_msgs)[..] {
        [ProtocolMessage::Commit { transfer_id, ops, .. }] if ops.len() == 1 => {
            let op = &ops[0];
            let new = op.new.as_ref().unwrap();
            assert_eq!(op.path, p("/src/hello.txt"));
            assert_eq!(new.mode() & 0o7777, 0o700);
            assert_eq!(op.base_seq, Some(s1));
            (*transfer_id, file_node(new))
        }
        other => panic!("expected mode Commit, got {other:?}"),
    };
    let s2 = slave.alloc_seq();
    slave.send(cas_accept_seq(mode_id, "src", "/src/hello.txt", Some(mode_node), s2));

    // And a content edit announces with the updated base_seq.
    sandbox.tree(&local).file("hello.txt", b"edited");
    let edit_msgs = slave.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    match &slave.settle_offers(edit_msgs)[..] {
        [ProtocolMessage::Commit { ops, .. }] if ops.len() == 1 => {
            let op = &ops[0];
            let new = op.new.as_ref().unwrap();
            assert_eq!(op.path, p("/src/hello.txt"));
            assert_eq!(new.content_hash(), hash_bytes(b"edited"));
            assert_eq!(op.base_seq, Some(s2));
        }
        other => panic!("expected Commit, got {other:?}"),
    }
    assert_eq!(slave.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(mode_node));
}

#[test]
fn restricted_slave_cannot_subscribe_root_or_announce_outside_src() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let mut slave = alice_slave(&sandbox, MemoryContent::new());

    for checkouts in [&[("root", "/")][..], &[("src", "/src"), ("root", "/")][..]] {
        match master_msg(master.handle(ALICE, subscribe("dev-alice", checkouts)).unwrap()) {
            ProtocolMessage::SubscribeReject { denied_centrals, .. } => {
                assert_eq!(denied_centrals, vec![p("/")]);
            }
            other => panic!("expected SubscribeReject, got {other:?}"),
        }
    }

    match &slave.send(ProtocolMessage::SubscribeReject {
        reason: "central is outside allowed_prefixes".into(),
        denied_centrals: vec![p("/")],
    })[..] {
        [ProtocolMessage::Subscribe { checkouts, .. }] => {
            assert_eq!(checkouts.len(), 1);
            assert_eq!(checkouts[0].central, p("/src"));
        }
        other => panic!("expected filtered Subscribe, got {other:?}"),
    }

    master.expect_error(ALICE, commit_create("src", "/src/hello.txt", file_meta(b"hello")), "not_subscribed");
    assert!(matches!(
        master.handle([0xEE; 32], subscribe("dev-alice", &[("src", "/src")])).unwrap(),
        MasterReply::Hangup { ref reason, rate_limit: true } if reason == "unknown static key"
    ));

    master.sub_alice();
    master.expect_error(ALICE, commit_create("src", "/docs/secret.txt", file_meta(b"secret")), "outside_central");
    assert!(!sandbox.central_exists("docs/secret.txt"));
}

#[test]
fn master_rescan_fans_out_a_file_the_watcher_never_saw() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    master.sub_backup(&[("bak", "/")]);

    sandbox.tree(&sandbox.central_root()).file("src/missed.txt", b"missed");
    master.rescan().unwrap();

    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes, seq) = fetch_changes(&mut master, BACKUP, "bak", 0);
    assert!(changes.iter().any(|entry| matches!(
        entry,
        ChangeEntry { path, kind: ChangeKind::Present(new), .. }
            if path == &p("/src/missed.txt") && new.content_hash() == hash_bytes(b"missed")
    )));
    let missed_hp =
        arborsync_core::HostPath::resolve(&sandbox.central_root(), &p("/src/missed.txt")).unwrap();
    let disk = collect_from_path(&missed_hp).unwrap().unwrap();
    assert_eq!(master.meta(&p("/src/missed.txt")).unwrap(), Some(disk));

    std::fs::remove_file(sandbox.central_root().join("src/missed.txt")).unwrap();
    master.rescan().unwrap();
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (deletes, _) = fetch_changes(&mut master, BACKUP, "bak", seq);
    assert!(deletes.iter().any(|entry| matches!(
        entry,
        ChangeEntry { path, kind: ChangeKind::Deleted, .. } if path == &p("/src/missed.txt")
    )));
    assert_eq!(master.meta(&p("/src/missed.txt")).unwrap(), None);
}

#[test]
fn slave_rescan_then_reconcile_announces_a_file_the_watcher_never_saw() {
    let sandbox = SyncSandbox::new();
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    sandbox.tree(&slave.local("src")).file("leftover.txt", b"mine");

    let raw_scanned = slave.rescan("src").unwrap();
    let scanned = slave.settle_offers(raw_scanned);
    assert!(scanned.iter().any(|m| matches!(
        m, ProtocolMessage::RootReport { path, root, .. } if path == &p("/src") && *root != empty_dir_node().into()
    )));
    assert!(scanned.iter().any(|m| matches!(
        m, ProtocolMessage::Commit { ops, .. } if ops.len() == 1 && ops[0].path == p("/src/leftover.txt")
    )));
    assert_eq!(slave.meta("src", &p("/src/leftover.txt")).unwrap().unwrap().content_hash(), hash_bytes(b"mine"));
    assert_eq!(slave.last_synced("src", &p("/src/leftover.txt")).unwrap(), None);

    // Clear session in-flight state (as on reconnect) and verify a RootAck mismatch at seq=0
    // triggers a Feed Snapshot from seq=0 whose sweep re-announces the unsynced local file.
    slave.reset_session_state();
    assert!(matches!(
        &slave.send(root_ack("src", "/src", false, 0))[..],
        [ProtocolMessage::GetChanges { checkout_id, since_seq: 0, .. }] if checkout_id == "src"
    ));
    let snap_reply = slave.send_and_drain(ProtocolMessage::ChangesResponse {
        checkout_id: "src".into(),
        entries: vec![],
        next_seq: 0,
        next_after_path: None,
        master_seq: 0,
        truncated: false,
    });
    assert!(
        slave.settle_offers(snap_reply).iter().any(|m| matches!(
            m,
            ProtocolMessage::Commit { checkout_id, ops, .. }
                if checkout_id == "src"
                    && ops.len() == 1
                    && ops[0].path == p("/src/leftover.txt")
                    && ops[0].base_seq.is_none()
                    && ops[0].new.as_ref().is_some_and(|n| n.content_hash() == hash_bytes(b"mine"))
        ))
    );
}

#[test]
fn slave_can_cas_a_new_directory_and_later_delete_it() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::new());
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    master.sub_alice();

    let local = slave.local("src");
    sandbox.tree(&local).mkdir("nested");
    let msg = slave.note_local("src", LocalEvent::Changed(p("/src/nested"))).unwrap().pop().unwrap();
    let ProtocolMessage::Commit { transfer_id, ref ops, .. } = msg else { panic!("expected Commit") };
    assert_eq!(ops.len(), 1);
    let new = ops[0].new.as_ref().unwrap();
    assert_eq!((new.kind(), ops[0].base_seq), (EntryKind::Dir, None));
    let node = file_node(new);

    assert_eq!(master.expect_cas_accept(ALICE, msg), Some(node));
    let dir_seq = master.entry_seq("/src/nested").unwrap();
    slave.send(cas_accept_seq(transfer_id, "src", "/src/nested", Some(node), dir_seq));
    assert_eq!(slave.last_synced("src", &p("/src/nested")).unwrap(), Some(node));

    std::fs::remove_dir(local.join("nested")).unwrap();
    let del = slave.note_local("src", LocalEvent::Removed(p("/src/nested"))).unwrap().pop().unwrap();
    assert!(matches!(&del, ProtocolMessage::Commit { ops, .. } if ops.len() == 1 && ops[0].new.is_none() && ops[0].base_seq == Some(dir_seq)));
    assert_eq!(master.expect_cas_accept(ALICE, del), None);
    assert!(!sandbox.central_exists("src/nested"));
}

#[test]
fn same_window_rename_is_one_message_and_moves_central() {
    let sandbox = SyncSandbox::new();
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[b"moved"]));
    let mut slave = alice_slave(&sandbox, MemoryContent::new());
    master.sub_both();

    let local = slave.local("src");
    sandbox.tree(&local).file("old.txt", b"moved");
    let created_msgs = slave.note_local("src", LocalEvent::Changed(p("/src/old.txt"))).unwrap();
    let created = slave.settle_offers(created_msgs).pop().unwrap();
    let ProtocolMessage::Commit { transfer_id, ref ops, .. } = created else { panic!("expected Commit") };
    let node = file_node(ops[0].new.as_ref().unwrap());
    assert_eq!(master.expect_cas_accept(ALICE, created), Some(node));
    let old_seq = master.entry_seq("/src/old.txt").unwrap();
    slave.send(cas_accept_seq(transfer_id, "src", "/src/old.txt", Some(node), old_seq));
    let _ = master.poll(BACKUP);
    let (_, seq_before_rename) = fetch_changes(&mut master, BACKUP, "bak", 0);

    std::fs::rename(local.join("old.txt"), local.join("new.txt")).unwrap();
    let ren = slave
        .note_local_batch(
            "src",
            [
                LocalEvent::Removed(p("/src/old.txt")),
                LocalEvent::Changed(p("/src/new.txt")),
            ],
        )
        .unwrap()
        .pop()
        .unwrap();
    let ProtocolMessage::Commit { ref ops, .. } = ren else {
        panic!("expected 2-op Commit");
    };
    assert_eq!(ops.len(), 2);
    assert_eq!(
        (&ops[0].path, ops[0].new.as_ref().unwrap().content_hash(), &ops[1].path, ops[1].base_seq),
        (&p("/src/new.txt"), hash_bytes(b"moved"), &p("/src/old.txt"), Some(old_seq))
    );
    let to_node = file_node(ops[0].new.as_ref().unwrap());

    assert_eq!(master.expect_rename_accept(ALICE, ren, "/src/old.txt", "/src/new.txt"), Some(to_node));
    assert!(sandbox.central_exists("src/new.txt") && !sandbox.central_exists("src/old.txt"));
    assert!(matches!(&master.poll(BACKUP)[..], [ProtocolMessage::ChangesAvailable { .. }]));
    let (changes, _) = fetch_changes(&mut master, BACKUP, "bak", seq_before_rename);
    assert!(changes.iter().any(|e| e.path == p("/src/old.txt") && e.kind == ChangeKind::Deleted));
    assert!(changes.iter().any(|e| matches!(e, ChangeEntry { path, kind: ChangeKind::Present(_), .. } if path == &p("/src/new.txt"))));
}

#[test]
fn alice_replaces_a_synced_file_with_a_directory_and_backup_applies() {
    let sandbox = SyncSandbox::new();
    let hello = b"hello";
    let mut master = two_slave_master(&sandbox, MemoryContent::with_bodies(&[hello]));
    let mut alice = alice_slave(&sandbox, MemoryContent::new());
    let mut backup = backup_slave(&sandbox, MemoryContent::with_bodies(&[hello]));
    master.sub_alice();
    master.sub_backup(&[("src", "/src"), ("bak", "/")]);

    let local = alice.local("src");
    sandbox.tree(&local).file("hello.txt", hello);
    let created_msgs = alice.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap();
    let created = alice.settle_offers(created_msgs).pop().unwrap();
    let ProtocolMessage::Commit { transfer_id: create_id, ref ops, .. } = created else { panic!("expected Commit") };
    let old_meta = ops[0].new.clone().unwrap();
    assert_eq!(master.expect_cas_accept(ALICE, created), Some(file_node(&old_meta)));
    let create_seq = master.entry_seq("/src/hello.txt").unwrap();
    alice.send(cas_accept_seq(create_id, "src", "/src/hello.txt", Some(file_node(&old_meta)), create_seq));
    let initial_pushed = master.poll(BACKUP);
    assert!(matches!(&initial_pushed[..], [ProtocolMessage::ChangesAvailable { .. }]));
    deliver_changes(&mut master, BACKUP, &mut backup, initial_pushed);
    let backup_src = backup.local("src");
    assert_eq!(std::fs::read(backup_src.join("hello.txt")).unwrap(), hello);

    std::fs::remove_file(local.join("hello.txt")).unwrap();
    std::fs::create_dir(local.join("hello.txt")).unwrap();
    let changed = alice.note_local("src", LocalEvent::Changed(p("/src/hello.txt"))).unwrap().pop().unwrap();
    let ProtocolMessage::Commit { transfer_id: change_id, ref ops, .. } = changed else { panic!("expected Commit") };
    let as_dir = ops[0].new.clone().unwrap();
    assert_eq!((as_dir.kind(), ops[0].base_seq), (EntryKind::Dir, Some(create_seq)));

    assert_eq!(master.expect_cas_accept(ALICE, changed), Some(file_node(&as_dir)));
    let change_seq = master.entry_seq("/src/hello.txt").unwrap();
    assert!(sandbox.central_root().join("src/hello.txt").is_dir());
    assert!(!sandbox.central_exists(RESERVED_CONFLICTS));
    alice.send(cas_accept_seq(change_id, "src", "/src/hello.txt", Some(file_node(&as_dir)), change_seq));

    let pushed = master.poll(BACKUP);
    assert!(matches!(&pushed[..], [ProtocolMessage::ChangesAvailable { .. }]));
    assert_eq!(backup.meta("src", &p("/src/hello.txt")).unwrap().as_ref().map(file_node), Some(file_node(&old_meta)));
    deliver_changes(&mut master, BACKUP, &mut backup, pushed);
    assert!(backup_src.join("hello.txt").is_dir());
    assert_eq!(backup.last_synced("src", &p("/src/hello.txt")).unwrap(), Some(file_node(&as_dir)));
    assert!(!conflict_sidecar_path(&backup_src, &p("/src/hello.txt"), &old_meta.content_hash()).exists());
}

#[test]
fn dir_rename_and_recreate_survives_all_watcher_event_orderings() {
    let head = || p("/src/frt/store-bin-head");
    let head_old = || p("/src/frt/store-bin-head.20407070");
    let rel = || p("/src/frt/store-bin-head/release");
    let store = || p("/src/frt/store-bin-head/release/store");
    let commit = || p("/src/frt/store-bin-head/COMMIT");
    let rem = || LocalEvent::Removed(head());
    let dst = || LocalEvent::Changed(head_old());

    let orderings: &[(&str, Vec<LocalEvent>)] = &[
        ("rename_with_children_and_metadata", vec![
            rem(), dst(), LocalEvent::Changed(head()), LocalEvent::Changed(rel()),
            LocalEvent::Changed(store()), LocalEvent::Metadata(store()), LocalEvent::Changed(commit()),
        ]),
        ("rename_only_coalesced_create", vec![rem(), dst()]),
        ("rename_plus_parent_and_children", vec![
            rem(), dst(), LocalEvent::Changed(p("/src/frt")), LocalEvent::Changed(head()),
            LocalEvent::Changed(rel()), LocalEvent::Changed(store()), LocalEvent::Changed(commit()),
        ]),
        ("changed_dir_before_rename_out_of_order", vec![LocalEvent::Changed(head()), rem(), dst()]),
        ("changed_child_commit_before_rename_out_of_order", vec![
            LocalEvent::Changed(commit()), LocalEvent::Changed(store()), rem(), dst(),
        ]),
        ("watch_batch_scrambled_routed_through_to_local_events", to_local_events(
            [
                WatchEvent { path: "/src/frt/store-bin-head/COMMIT".into(), kind: WatchKind::Create },
                WatchEvent { path: "/src/frt/store-bin-head".into(), kind: WatchKind::Create },
                WatchEvent { path: "/src/frt/store-bin-head/release".into(), kind: WatchKind::Create },
                WatchEvent { path: "/src/frt/store-bin-head".into(), kind: WatchKind::Remove },
                WatchEvent { path: "/src/frt/store-bin-head.20407070".into(), kind: WatchKind::Create },
            ],
            |host| arborsync_core::CanonicalPath::parse(host.to_str()?).ok(),
        )),
    ];

    let (old_commit, old_store) = (b"204070704bac788cbdf56ca0a1272f786fecf12a\n", b"old-release-store-binary-bytes");
    let (new_commit, new_store) = (b"4e3df9042c7ba4aa2bd39be16a54b71c3bf0cfa3\n", b"new-release-store-binary-bytes-v2");

    for (label, batch) in orderings {
        let mut pair = TestPair::new();
        let tree = pair.sandbox.tree(&pair.local);
        tree.file("frt/store-bin-head/COMMIT", old_commit);
        tree.file("frt/store-bin-head/release/store", old_store);
        let old_mtime = MTIME - 86_400_000_000_000;
        tree.set_mtime_ns("frt/store-bin-head", old_mtime);
        tree.set_mtime_ns("frt/store-bin-head/release", old_mtime);
        let seed = pair.slave.note_local("src", LocalEvent::Changed(p("/src/frt"))).unwrap();
        pair.drive_ok(seed, label);

        std::fs::rename(pair.local.join("frt/store-bin-head"), pair.local.join("frt/store-bin-head.20407070")).unwrap();
        std::fs::create_dir_all(pair.local.join("frt/store-bin-head/release")).unwrap();
        std::fs::write(pair.local.join("frt/store-bin-head/release/store"), new_store).unwrap();
        pair.sandbox.tree(&pair.local).set_mtime_ns("frt/store-bin-head/release/store", MTIME - 2_880_000_000_000);
        std::fs::write(pair.local.join("frt/store-bin-head/COMMIT"), new_commit).unwrap();

        let outbound = pair.note_batch(batch.iter().cloned());
        pair.drive_ok(outbound, label);

        assert_eq!(pair.read_local("frt/store-bin-head/COMMIT"), new_commit, "{label}");
        assert_eq!(pair.read_local("frt/store-bin-head/release/store"), new_store, "{label}");
        assert_eq!(pair.read_central("src/frt/store-bin-head/COMMIT"), new_commit, "{label}");
        assert_eq!(pair.read_central("src/frt/store-bin-head/release/store"), new_store, "{label}");
        assert_eq!(pair.read_central("src/frt/store-bin-head.20407070/COMMIT"), old_commit, "{label}");
        assert_eq!(pair.read_central("src/frt/store-bin-head.20407070/release/store"), old_store, "{label}");
        assert!(!pair.sidecar_exists("/src/frt/store-bin-head/COMMIT", new_commit), "{label}");
        assert!(!pair.sidecar_exists("/src/frt/store-bin-head/release/store", new_store), "{label}");
        pair.assert_roots_converged(label);
    }
}

#[test]
fn file_rename_and_recreate_in_same_debounce_window_preserves_new_file() {
    let rem = || LocalEvent::Removed(p("/src/item.txt"));
    let dst = || LocalEvent::Changed(p("/src/item.txt.bak"));
    let chg = || LocalEvent::Changed(p("/src/item.txt"));
    for (label, batch) in [("rename_then_changed", vec![rem(), dst(), chg()]), ("changed_then_rename", vec![chg(), rem(), dst()])] {
        let mut pair = TestPair::new();
        pair.sandbox.tree(&pair.local).file("item.txt", b"old-file");
        let seed = pair.slave.note_local("src", chg()).unwrap();
        pair.drive_ok(seed, label);

        std::fs::rename(pair.local.join("item.txt"), pair.local.join("item.txt.bak")).unwrap();
        std::fs::write(pair.local.join("item.txt"), b"new-file").unwrap();
        let outbound = pair.note_batch(batch);
        pair.drive_ok(outbound, label);

        assert_eq!(pair.read_local("item.txt"), b"new-file");
        assert_eq!(pair.read_central("src/item.txt"), b"new-file");
        assert_eq!(pair.read_central("src/item.txt.bak"), b"old-file");
        assert!(!pair.sidecar_exists("/src/item.txt", b"new-file"));
        pair.assert_roots_converged(label);
    }
}

#[test]
fn delete_in_flight_followed_by_recreate_waits_for_cas_accept() {
    let mut pair = TestPair::new();
    pair.sandbox.tree(&pair.local).file("app/COMMIT", b"v1");
    pair.sandbox.tree(&pair.local).file("app/release/bin", b"old-bin");
    let seed = pair.slave.note_local("src", LocalEvent::Changed(p("/src/app"))).unwrap();
    pair.drive_ok(seed, "seed");

    std::fs::remove_dir_all(pair.local.join("app")).unwrap();
    let mut outbound = pair.slave.note_local("src", LocalEvent::Removed(p("/src/app"))).unwrap();
    assert!(outbound.iter().any(|m| matches!(m, ProtocolMessage::Commit { ops, .. } if ops.len() == 1 && ops[0].path == p("/src/app") && ops[0].new.is_none())));

    std::fs::create_dir_all(pair.local.join("app/release")).unwrap();
    std::fs::write(pair.local.join("app/COMMIT"), b"v2").unwrap();
    std::fs::write(pair.local.join("app/release/bin"), b"new-bin").unwrap();
    outbound.extend(pair.note_batch([
        LocalEvent::Changed(p("/src/app")),
        LocalEvent::Changed(p("/src/app/release")),
        LocalEvent::Changed(p("/src/app/COMMIT")),
        LocalEvent::Changed(p("/src/app/release/bin")),
    ]));
    pair.drive_ok(outbound, "delete+recreate");

    assert_eq!(pair.read_local("app/COMMIT"), b"v2");
    assert_eq!(pair.read_local("app/release/bin"), b"new-bin");
    assert_eq!(pair.read_central("src/app/COMMIT"), b"v2");
    assert_eq!(pair.read_central("src/app/release/bin"), b"new-bin");
    assert!(!pair.sidecar_exists("/src/app/COMMIT", b"v2"));
    pair.assert_roots_converged("delete_in_flight_recreate");
}

#[test]
fn chained_dir_swap_mv_old_and_mv_new_in_same_window() {
    let mut pair = TestPair::new();
    pair.sandbox.tree(&pair.local).file("head/COMMIT", b"old-head");
    pair.sandbox.tree(&pair.local).file("head.new/COMMIT", b"new-head");
    let seed = pair.slave.note_local("src", LocalEvent::Changed(p("/src"))).unwrap();
    pair.drive_ok(seed, "seed");

    std::fs::rename(pair.local.join("head"), pair.local.join("head.old")).unwrap();
    std::fs::rename(pair.local.join("head.new"), pair.local.join("head")).unwrap();
    let outbound = pair.note_batch([
        LocalEvent::Removed(p("/src/head")),
        LocalEvent::Changed(p("/src/head.old")),
        LocalEvent::Removed(p("/src/head.new")),
        LocalEvent::Changed(p("/src/head")),
    ]);
    pair.drive_ok(outbound, "chained swap");

    assert_eq!(pair.read_local("head/COMMIT"), b"new-head");
    assert_eq!(pair.read_local("head.old/COMMIT"), b"old-head");
    assert!(!pair.local.join("head.new").exists());
    assert_eq!(pair.read_central("src/head/COMMIT"), b"new-head");
    assert_eq!(pair.read_central("src/head.old/COMMIT"), b"old-head");
    assert!(!pair.sandbox.central_exists("src/head.new"));
    pair.assert_roots_converged("chained_dir_swap");
}

#[test]
fn concurrent_remote_delete_during_rename_and_recreate_preserves_new_dir() {
    let mut pair = TestPair::new();
    let tree = pair.sandbox.tree(&pair.local);
    tree.file("head/COMMIT", b"old-commit");
    tree.set_mtime_ns("head", MTIME - 86_400_000_000_000);
    let seed = pair.slave.note_local("src", LocalEvent::Changed(p("/src/head"))).unwrap();
    pair.drive_ok(seed, "seed");

    std::fs::remove_dir_all(pair.sandbox.central_root().join("src/head")).unwrap();
    pair.master.rescan().unwrap();
    assert_eq!(pair.master.meta(&p("/src/head")).unwrap(), None);
    let _ = pair.master.poll(ALICE);

    std::fs::rename(pair.local.join("head"), pair.local.join("head.old")).unwrap();
    std::fs::create_dir_all(pair.local.join("head")).unwrap();
    std::fs::write(pair.local.join("head/COMMIT"), b"new-commit").unwrap();
    let outbound = pair.note_batch([
        LocalEvent::Removed(p("/src/head")),
        LocalEvent::Changed(p("/src/head.old")),
        LocalEvent::Changed(p("/src/head")),
        LocalEvent::Changed(p("/src/head/COMMIT")),
    ]);

    let (rejects, errors) = pair.drive(outbound);
    assert!(!rejects.is_empty(), "expected CasReject for stale base_seq: {rejects:?}");
    let non_missing: Vec<_> = errors
        .into_iter()
        .filter(|m| !matches!(m, ProtocolMessage::TransferResult(arborsync_core::protocol::TransferResult { outcome: arborsync_core::protocol::TransferOutcome::Failed(arborsync_core::protocol::TransferFailure::MissingBlob), .. })))
        .collect();
    assert!(non_missing.is_empty(), "unexpected Error: {non_missing:?}");
    // Delete wins on /src/head (S8): Alice's new-commit is preserved in .arborsync-conflicts/,
    // while /src/head.old/COMMIT (the moved old dir) syncs to central with zero data loss.
    assert!(!pair.local.join("head").exists());
    assert!(!pair.sandbox.central_exists("src/head"));
    assert!(pair.sidecar_exists("/src/head/COMMIT", b"new-commit"));
    assert_eq!(pair.read_central("src/head.old/COMMIT"), b"old-commit");
    pair.assert_roots_converged("concurrent_remote_delete_during_rename_and_recreate");
}

#[test]
fn file_edit_while_announce_in_flight_commits_v1_then_v2_without_cas_reject() {
    let mut pair = TestPair::new();
    pair.sandbox.tree(&pair.local).file("note.txt", b"v0-initial");
    let seed = pair.slave.note_local("src", LocalEvent::Changed(p("/src/note.txt"))).unwrap();
    pair.drive_ok(seed, "seed");

    pair.sandbox.tree(&pair.local).file("note.txt", b"v1-in-flight-content");
    let v1 = pair.slave.note_local("src", LocalEvent::Changed(p("/src/note.txt"))).unwrap().pop().unwrap();
    let cas_accept_v1 = pair.commit_inflight_announce(v1);

    pair.sandbox.tree(&pair.local).file("note.txt", b"v2-rapid-followup-edit");
    assert!(pair.slave.note_local("src", LocalEvent::Changed(p("/src/note.txt"))).unwrap().is_empty());

    let mut follow = slave_msgs(pair.slave.handle(cas_accept_v1).unwrap());
    follow.extend(pair.slave.drain_hashes().unwrap());
    pair.drive_ok(follow, "v2 follow-up");
    assert_eq!(pair.read_central("src/note.txt"), b"v2-rapid-followup-edit");
    assert_eq!(pair.read_local("note.txt"), b"v2-rapid-followup-edit");
    pair.assert_roots_converged("file_edit_while_announce_in_flight");
}

#[test]
fn file_edit_before_fulfill_aborts_missing_hash_and_announces_v2_cleanly() {
    let mut pair = TestPair::new();
    let tree = pair.sandbox.tree(&pair.local);
    tree.file("same.txt", b"aaaa");
    let seed = pair.slave.note_local("src", LocalEvent::Changed(p("/src/same.txt"))).unwrap();
    pair.drive_ok(seed, "seed");

    let v1_mtime = MTIME + 50_000_000;
    tree.file("same.txt", b"bbbb");
    tree.set_mtime_ns("same.txt", v1_mtime);
    let v1_msgs = pair.slave.note_local("src", LocalEvent::Changed(p("/src/same.txt"))).unwrap();
    assert_eq!(v1_msgs.len(), 1);

    tree.file("same.txt", b"cccc");
    tree.set_mtime_ns("same.txt", v1_mtime);

    let (rejects, errors) = pair.drive(v1_msgs);
    assert!(rejects.is_empty(), "{rejects:?}");
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(pair.read_central("src/same.txt"), b"cccc");
    assert_eq!(pair.read_local("same.txt"), b"cccc");
    pair.assert_roots_converged("file_edit_before_fulfill");
}

#[test]
fn file_delete_while_announce_in_flight_waits_for_cas_accept_and_deletes_cleanly() {
    let mut pair = TestPair::new();
    pair.sandbox.tree(&pair.local).file("ephemeral.txt", b"v1-short-lived");
    let v1 = pair.slave.note_local("src", LocalEvent::Changed(p("/src/ephemeral.txt"))).unwrap().pop().unwrap();
    let cas_accept_v1 = pair.commit_inflight_announce(v1);

    std::fs::remove_file(pair.local.join("ephemeral.txt")).unwrap();
    assert!(pair.slave.note_local("src", LocalEvent::Removed(p("/src/ephemeral.txt"))).unwrap().is_empty());

    let follow = slave_msgs(pair.slave.handle(cas_accept_v1).unwrap());
    assert!(follow.iter().any(|m| matches!(m, ProtocolMessage::Commit { ops, .. } if ops.len() == 1 && ops[0].path == p("/src/ephemeral.txt") && ops[0].new.is_none())));
    pair.drive_ok(follow, "delete follow-up");
    assert!(!pair.sandbox.central_exists("src/ephemeral.txt") && !pair.local.join("ephemeral.txt").exists());
    pair.assert_roots_converged("file_delete_while_announce_in_flight");
}

#[test]
fn file_rename_while_announce_in_flight_waits_for_cas_accept_and_renames_cleanly() {
    let mut pair = TestPair::new();
    pair.sandbox.tree(&pair.local).file("draft.txt", b"draft-body");
    let v1 = pair.slave.note_local("src", LocalEvent::Changed(p("/src/draft.txt"))).unwrap().pop().unwrap();
    let cas_accept_v1 = pair.commit_inflight_announce(v1);

    std::fs::rename(pair.local.join("draft.txt"), pair.local.join("final.txt")).unwrap();
    assert!(pair
        .slave
        .note_local_batch(
            "src",
            [
                LocalEvent::Removed(p("/src/draft.txt")),
                LocalEvent::Changed(p("/src/final.txt")),
            ],
        )
        .unwrap()
        .is_empty());

    let follow = slave_msgs(pair.slave.handle(cas_accept_v1).unwrap());
    assert!(follow.iter().any(|m| matches!(
        m,
        ProtocolMessage::Commit { ops, .. }
            if ops.len() == 2 && ops[0].path == p("/src/final.txt") && ops[1].path == p("/src/draft.txt")
    )));
    pair.drive_ok(follow, "rename follow-up");
    assert!(!pair.sandbox.central_exists("src/draft.txt"));
    assert_eq!(pair.read_central("src/final.txt"), b"draft-body");
    pair.assert_roots_converged("file_rename_while_announce_in_flight");
}

#[test]
fn plan_local_batch_handles_scrambled_dir_rename_and_recreate_atomically() {
    let mut pair = TestPair::new();
    let tree = pair.sandbox.tree(&pair.local);
    tree.file("frt/store-bin-head/COMMIT", b"old-commit\n");
    tree.file("frt/store-bin-head/release/store", b"old-bin");
    tree.set_mtime_ns("frt/store-bin-head", MTIME - 86_400_000_000_000);
    tree.set_mtime_ns("frt/store-bin-head/release", MTIME - 86_400_000_000_000);
    let seed = pair.slave.note_local("src", LocalEvent::Changed(p("/src/frt"))).unwrap();
    pair.drive_ok(seed, "seed");

    std::fs::rename(pair.local.join("frt/store-bin-head"), pair.local.join("frt/store-bin-head.old")).unwrap();
    std::fs::create_dir_all(pair.local.join("frt/store-bin-head/release")).unwrap();
    std::fs::write(pair.local.join("frt/store-bin-head/release/store"), b"new-bin").unwrap();
    std::fs::write(pair.local.join("frt/store-bin-head/COMMIT"), b"new-commit\n").unwrap();

    let first_wave = pair
        .slave
        .note_local_batch("src", [
            LocalEvent::Changed(p("/src/frt/store-bin-head/COMMIT")),
            LocalEvent::Changed(p("/src/frt/store-bin-head/release/store")),
            LocalEvent::Changed(p("/src/frt/store-bin-head/release")),
            LocalEvent::Changed(p("/src/frt/store-bin-head")),
            LocalEvent::Removed(p("/src/frt/store-bin-head")),
            LocalEvent::Changed(p("/src/frt/store-bin-head.old")),
        ])
        .unwrap();
    assert!(!first_wave.is_empty());
    pair.drive_ok(first_wave, "scrambled batch");

    assert_eq!(pair.read_central("src/frt/store-bin-head/COMMIT"), b"new-commit\n");
    assert_eq!(pair.read_central("src/frt/store-bin-head/release/store"), b"new-bin");
    assert_eq!(pair.read_central("src/frt/store-bin-head.old/COMMIT"), b"old-commit\n");
    pair.assert_roots_converged("plan_local_batch_scrambled_dir_rename_and_recreate");
}
