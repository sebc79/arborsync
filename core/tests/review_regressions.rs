use std::fs;

use arborsync_core::{
    LocalEvent,
    cdc::FastCdc,
    merkle::file_node,
    meta::hash_bytes,
    path::conflict_sidecar_path,
    protocol::{
        ChangeEntry, ChangeKind, CommitOp, ProtocolMessage, TransferFailure, TransferId,
        TransferOutcome, TransferResult,
    },
    test_support::*,
};

const P: &str = "/src/x";

#[test]
fn remote_create_preserves_a_racing_central_create() {
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::with_bodies(&[b"incoming"]));
    m.sub_alice();
    let f = s.central_root().join("src/x");
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(&f, b"local").unwrap();
    let r = m
        .handle(ALICE, commit_create("src", P, file_meta(b"incoming")))
        .unwrap();
    assert!(matches!(
        r,
        arborsync_core::master::Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            path,
            outcome: TransferOutcome::Rejected(Some(cur)),
            ..
        })) if path == p(P) && cur.content_hash() == hash_bytes(b"local")
    ));
    assert_eq!(fs::read(f).unwrap(), b"local");
}

#[test]
fn delete_preserves_local_edit_with_same_size_and_mtime() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let _old = a.seed_remote_file("src", P, b"abc");
    let root = a.local("src");
    let f = root.join("x");
    let t = filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
    fs::write(&f, b"xyz").unwrap();
    filetime::set_file_mtime(&f, t).unwrap();
    let seq = a.alloc_seq();
    a.send(changes_deleted("src", P, seq));
    assert!(!f.exists());
    let sidecar = conflict_sidecar_path(&root, &p(P), &hash_bytes(b"xyz"));
    assert!(sidecar.exists());
    assert_eq!(fs::read(sidecar).unwrap(), b"xyz");
}

#[test]
fn directory_delete_preserves_unindexed_child() {
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let _d = m.seed_dir(ALICE, "src", P);
    let d_seq = m.entry_seq(P);
    let f = s.central_root().join("src/x/child");
    fs::write(&f, b"local").unwrap();
    let r = m.handle(ALICE, commit_delete("src", P, d_seq)).unwrap();
    assert!(matches!(
        r,
        arborsync_core::master::Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            path,
            outcome: TransferOutcome::Rejected(_),
            ..
        })) if path == p(P)
    ));
    assert_eq!(fs::read(&f).unwrap(), b"local");
}

#[test]
fn missing_blob_does_not_cancel_another_checkout() {
    let s = SyncSandbox::new();
    let mut a = backup_slave(&s, MemoryContent::new());
    let req_src = a.send(changes_present("src", P, 1, file_meta(b"old")));
    let hash_src = match &req_src[..] {
        [ProtocolMessage::NeedBlob { content_hash }] => *content_hash,
        other => panic!("expected NeedBlob for src, got {other:?}"),
    };
    let req_bak = a.send(changes_present("bak", P, 1, file_meta(b"new")));
    let hash_bak = match &req_bak[..] {
        [ProtocolMessage::NeedBlob { content_hash }] => *content_hash,
        other => panic!("expected NeedBlob for bak, got {other:?}"),
    };
    assert_ne!(hash_src, hash_bak);

    let m_bak = FastCdc::default().chunk_bytes(b"new");
    let _ = a.send(ProtocolMessage::BlobManifest {
        content_hash: m_bak.content_hash,
        size: m_bak.size,
        chunks: m_bak.chunks,
    });
    a.send(ProtocolMessage::BlobMissing {
        content_hash: hash_src,
    });
    // Confirm stray Error strings cannot cross-cancel unrelated checkouts.
    a.send(ProtocolMessage::error("missing_hash", P));

    let (hdr, wire) = bulk_chunks_for_bytes(b"new");
    a.apply_bulk(hdr, &wire).unwrap();
    let bak_file = a.local("bak").join("src/x");
    assert!(bak_file.exists());
    assert_eq!(fs::read(bak_file).unwrap(), b"new");
}

#[test]
fn keep_live_unblocks_next_local_edit() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let f = a.local("src").join("x");
    fs::write(&f, b"hello").unwrap();
    let first = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let first = a.settle_offers(first);
    let id = match &first[..] {
        [ProtocolMessage::Commit { transfer_id, .. }] => *transfer_id,
        other => panic!("expected Commit, got {other:?}"),
    };

    a.send(ProtocolMessage::TransferResult(TransferResult {
        id,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Failed(TransferFailure::KeepLive),
        master_seq: 0,
        op_seqs: Vec::new(),
    }));

    fs::write(&f, b"new").unwrap();
    let next = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let next = a.settle_offers(next);
    assert_eq!(next.len(), 1, "expected 1 Commit, got {next:?}");
    assert!(matches!(
        &next[0],
        ProtocolMessage::Commit { ops, .. }
            if ops.len() == 1
                && ops[0].path == p(P)
                && ops[0].new.as_ref().is_some_and(|n| n.content_hash() == hash_bytes(b"new"))
    ));
}

#[test]
fn first_event_after_apply_can_be_a_real_chmod() {
    use std::os::unix::fs::PermissionsExt;
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    a.seed_remote_file("src", P, b"abc");
    fs::set_permissions(a.local("src").join("x"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        a.note_local("src", LocalEvent::Changed(p(P)))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn slave_delayed_stale_hash_is_dropped_after_remote_update_aba_and_delete() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let local = a.local("src");

    // 1. Remote update `v2` arrives before delayed local `v1` hash completes.
    let _v0 = a.seed_remote_file("src", P, b"v0-initial");
    fs::write(local.join("x"), b"v1-local-edit-longer").unwrap();
    let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    let need = plan.hash.into_iter().next().unwrap();
    assert_ne!(need.generation, 0);
    a.start_hashed(&need.key);
    let stale_done = need.run();

    let v2 = file_meta_at(b"v2-remote-winner", MTIME + 10_000_000_000, 0o100644);
    a.offer(b"v2-remote-winner");
    let seq = a.alloc_seq();
    a.send(changes_present("src", P, seq, v2.clone()));
    assert_eq!(a.meta("src", &p(P)).unwrap(), Some(v2.clone()));

    // Delivering the stale completion must be a no-op and must not leak the hashing lock.
    let out = a.commit_hashed_batch([stale_done]).unwrap();
    assert!(out.is_empty(), "stale hash must not emit messages: {out:?}");
    assert_eq!(a.meta("src", &p(P)).unwrap(), Some(v2));
    assert_eq!(fs::read(local.join("x")).unwrap(), b"v2-remote-winner");

    // Subsequent local edit must not be wedged behind a leaked hashing lock.
    fs::write(local.join("x"), b"v3-followup").unwrap();
    let next = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let next = a.settle_offers(next);
    assert!(matches!(
        &next[..],
        [ProtocolMessage::Commit { ops, .. }]
            if ops.len() == 1
                && ops[0].path == p(P)
                && ops[0].new.as_ref().is_some_and(|n| n.content_hash() == hash_bytes(b"v3-followup"))
    ));

    // 2. ABA case: v0 -> local v1 hashed -> remote v2 -> remote v0 back -> stale HashDone(v1).
    let aba = "/src/aba";
    let aba_v0 = a.seed_remote_file("src", aba, b"aba-v0");
    fs::write(local.join("aba"), b"aba-local-v1-different").unwrap();
    let aba_need = a
        .plan_local("src", LocalEvent::Changed(p(aba)))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    let aba_stale = aba_need.run();

    let aba_v2 = file_meta_at(b"aba-remote-v2", MTIME + 20_000_000_000, 0o100644);
    a.offer(b"aba-remote-v2");
    let s2 = a.alloc_seq();
    a.send(changes_present("src", aba, s2, aba_v2));
    a.offer(b"aba-v0");
    let s3 = a.alloc_seq();
    a.send(changes_present("src", aba, s3, aba_v0.clone()));
    assert_eq!(a.meta("src", &p(aba)).unwrap(), Some(aba_v0.clone()));

    let aba_out = a.commit_hashed_batch([aba_stale]).unwrap();
    assert!(aba_out.is_empty(), "ABA stale hash must be ignored: {aba_out:?}");
    assert_eq!(a.meta("src", &p(aba)).unwrap(), Some(aba_v0));
    assert_eq!(fs::read(local.join("aba")).unwrap(), b"aba-v0");

    // 3. Remote parent directory Delete invalidates in-flight descendant hash.
    let _dir = a.seed_remote_dir("src", "/src/dir");
    a.seed_remote_file("src", "/src/dir/child", b"child-v0");
    fs::write(local.join("dir/child"), b"child-v1-edited").unwrap();
    let child_need = a
        .plan_local("src", LocalEvent::Changed(p("/src/dir/child")))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    let child_stale = child_need.run();

    let s_del = a.alloc_seq();
    a.send(changes_deleted("src", "/src/dir", s_del));
    let del_out = a.commit_hashed_batch([child_stale]).unwrap();
    assert!(del_out.is_empty(), "descendant stale hash must be ignored: {del_out:?}");
    assert_eq!(a.meta("src", &p("/src/dir/child")).unwrap(), None);
}

#[test]
fn master_delayed_stale_hash_is_dropped_after_remote_update_and_aba() {
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_both();
    let _ = m.poll(ALICE);
    let _ = m.poll(BACKUP);
    let root = s.central_root();

    // 1. Local edit v1 hashed off-actor while remote update v2 commits on master.
    s.tree(&root).file("src/x", b"local-v1");
    let plan = m.plan_local(LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    let need = plan.hash.into_iter().next().unwrap();
    assert_ne!(need.generation, 0);
    m.start_hashed(&need.key);
    let stale_done = need.run();

    fs::remove_file(root.join("src/x")).unwrap();
    let v2 = file_meta_at(b"remote-v2", MTIME + 10_000_000_000, 0o100644);
    m.offer(b"remote-v2");
    m.expect_cas_accept(ALICE, commit_create("src", P, v2.clone()));
    let _ = m.poll(BACKUP);

    let follow = m.commit_hashed_batch([stale_done]).unwrap();
    assert!(follow.hash.is_empty());
    assert_eq!(m.meta(&p(P)).unwrap(), Some(v2));
    assert_eq!(fs::read(root.join("src/x")).unwrap(), b"remote-v2");
    assert!(m.poll(BACKUP).is_empty(), "stale hash must not fan out");

    // 2. ABA case on master: None -> local v1 hashed -> remote v2 -> remote Delete -> stale HashDone(v1).
    let aba = "/src/aba";
    s.tree(&root).file("src/aba", b"aba-local-v1");
    let aba_need = m
        .plan_local(LocalEvent::Changed(p(aba)))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    let aba_stale = aba_need.run();

    fs::remove_file(root.join("src/aba")).unwrap();
    let aba_v2 = file_meta_at(b"aba-remote-v2", MTIME + 20_000_000_000, 0o100644);
    m.offer(b"aba-remote-v2");
    m.expect_cas_accept(ALICE, commit_create("src", aba, aba_v2));
    let aba_seq = m.entry_seq(aba);
    m.expect_cas_accept(ALICE, commit_delete("src", aba, aba_seq));
    let _ = m.poll(BACKUP);
    assert_eq!(m.meta(&p(aba)).unwrap(), None);

    let aba_follow = m.commit_hashed_batch([aba_stale]).unwrap();
    assert!(aba_follow.hash.is_empty());
    assert_eq!(m.meta(&p(aba)).unwrap(), None);
    assert!(m.poll(BACKUP).is_empty(), "ABA stale hash must not fan out");

    // 3. Remote delete of /src/dir/child + /src/dir invalidates in-flight descendant hash on master.
    let _dir = m.seed_dir(ALICE, "src", "/src/dir");
    let dir_seq = m.entry_seq("/src/dir");
    m.seed_file(ALICE, "src", "/src/dir/child", b"child-v0");
    let child_seq = m.entry_seq("/src/dir/child");
    let _ = m.poll(BACKUP);
    s.tree(&root).file("src/dir/child", b"child-v1-edited");
    let child_need = m
        .plan_local(LocalEvent::Changed(p("/src/dir/child")))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    let child_stale = child_need.run();

    // Restore on-disk child so remote delete matches indexed base, then commit delete of subtree.
    s.tree(&root).file("src/dir/child", b"child-v0");
    let child_live = m.meta(&p("/src/dir/child")).unwrap().unwrap();
    let _ = filetime::set_file_mtime(
        root.join("src/dir/child"),
        filetime::FileTime::from_unix_time(
            child_live.mtime_ns().div_euclid(1_000_000_000),
            child_live.mtime_ns().rem_euclid(1_000_000_000) as u32,
        ),
    );
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::Commit {
            transfer_id: TransferId::NONE,
            checkout_id: "src".into(),
            ops: vec![
                CommitOp { path: p("/src/dir/child"), base_seq: child_seq, base: None, new: None },
                CommitOp { path: p("/src/dir"), base_seq: dir_seq, base: None, new: None },
            ],
        },
    );
    let _ = m.poll(BACKUP);

    let child_follow = m.commit_hashed_batch([child_stale]).unwrap();
    assert!(child_follow.hash.is_empty());
    assert_eq!(m.meta(&p("/src/dir/child")).unwrap(), None);
    assert!(m.poll(BACKUP).is_empty(), "descendant stale hash must not fan out");
}

#[test]
fn directory_metadata_echo_is_silent_and_immediate_chmod_announces() {
    use std::os::unix::fs::PermissionsExt;

    // Slave: unmodified dir echo is silent; immediate chmod announces via Metadata and Changed.
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let dir_path = "/src/d";
    let dir = a.seed_remote_dir("src", dir_path);
    assert!(a.note_local("src", LocalEvent::Changed(p(dir_path))).unwrap().is_empty());
    assert!(a.note_local("src", LocalEvent::Metadata(p(dir_path))).unwrap().is_empty());

    let host = a.local("src").join("d");
    fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();
    let (id1, node1) = match &a.note_local("src", LocalEvent::Metadata(p(dir_path))).unwrap()[..] {
        [ProtocolMessage::Commit { transfer_id, ops, .. }] if ops.len() == 1 => {
            let op = &ops[0];
            let new = op.new.as_ref().expect("put op");
            assert_eq!(op.path, p(dir_path));
            assert!(new.is_dir());
            assert_eq!(new.mode() & 0o7777, 0o700);
            assert_eq!(op.base.as_ref(), Some(&dir));
            (*transfer_id, file_node(new))
        }
        other => panic!("expected dir Commit on slave Metadata, got {other:?}"),
    };
    let s1 = a.alloc_seq();
    a.send(cas_accept_seq(id1, "src", dir_path, Some(node1), s1));
    assert!(a.note_local("src", LocalEvent::Metadata(p(dir_path))).unwrap().is_empty());
    assert!(a.note_local("src", LocalEvent::Changed(p(dir_path))).unwrap().is_empty());

    fs::set_permissions(&host, fs::Permissions::from_mode(0o750)).unwrap();
    match &a.note_local("src", LocalEvent::Changed(p(dir_path))).unwrap()[..] {
        [ProtocolMessage::Commit { ops, .. }] if ops.len() == 1 => {
            let op = &ops[0];
            let new = op.new.as_ref().expect("put op");
            assert_eq!(op.path, p(dir_path));
            assert!(new.is_dir());
            assert_eq!(new.mode() & 0o7777, 0o750);
            assert_eq!(op.base_seq, Some(s1));
        }
        other => panic!("expected dir Commit on slave Changed, got {other:?}"),
    }

    // Master: unmodified dir echo is silent; immediate chmod fans out via Metadata and Changed.
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_both();
    let _ = m.poll(ALICE);
    let _ = m.poll(BACKUP);
    m.seed_dir(ALICE, "src", dir_path);
    let _ = m.poll(BACKUP);

    m.note_local(LocalEvent::Changed(p(dir_path))).unwrap();
    m.note_local(LocalEvent::Metadata(p(dir_path))).unwrap();
    assert!(m.poll(BACKUP).is_empty(), "unmodified master dir echo must be silent");

    let seq0 = m.master_seq().unwrap();
    let master_host = s.central_root().join("src/d");
    fs::set_permissions(&master_host, fs::Permissions::from_mode(0o700)).unwrap();
    m.note_local(LocalEvent::Metadata(p(dir_path))).unwrap();
    assert!(matches!(
        &m.poll(BACKUP)[..],
        [ProtocolMessage::ChangesAvailable { master_seq }] if *master_seq > seq0
    ));
    let seq1 = match m
        .handle(
            BACKUP,
            ProtocolMessage::GetChanges {
                checkout_id: "bak".into(),
                since_seq: seq0,
                after_path: None,
                max_bytes: arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
            },
        )
        .unwrap()
    {
        arborsync_core::master::Reply::Send(ProtocolMessage::ChangesResponse {
            entries,
            next_seq,
            ..
        }) => {
            assert!(entries.iter().any(|e| {
                e.path == p(dir_path)
                    && matches!(
                        &e.kind,
                        arborsync_core::protocol::ChangeKind::Present(meta)
                            if meta.is_dir() && (meta.mode() & 0o7777) == 0o700
                    )
            }));
            next_seq
        }
        other => panic!("expected ChangesResponse on master Metadata, got {other:?}"),
    };
    m.note_local(LocalEvent::Metadata(p(dir_path))).unwrap();
    m.note_local(LocalEvent::Changed(p(dir_path))).unwrap();
    assert!(m.poll(BACKUP).is_empty());

    fs::set_permissions(&master_host, fs::Permissions::from_mode(0o750)).unwrap();
    m.note_local(LocalEvent::Changed(p(dir_path))).unwrap();
    assert!(matches!(
        &m.poll(BACKUP)[..],
        [ProtocolMessage::ChangesAvailable { master_seq }] if *master_seq > seq1
    ));
    match m
        .handle(
            BACKUP,
            ProtocolMessage::GetChanges {
                checkout_id: "bak".into(),
                since_seq: seq1,
                after_path: None,
                max_bytes: arborsync_core::protocol::CHANGES_PAGE_MAX_BYTES,
            },
        )
        .unwrap()
    {
        arborsync_core::master::Reply::Send(ProtocolMessage::ChangesResponse {
            entries, ..
        }) => {
            assert!(entries.iter().any(|e| {
                e.path == p(dir_path)
                    && matches!(
                        &e.kind,
                        arborsync_core::protocol::ChangeKind::Present(meta)
                            if meta.is_dir() && (meta.mode() & 0o7777) == 0o750
                    )
            }));
        }
        other => panic!("expected ChangesResponse on master Changed, got {other:?}"),
    }
}

#[test]
fn large_independent_batch_end_to_end_schedules_and_settles_linearly() {
    use std::time::{Duration, Instant};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let local = a.local("src");

    const DIRS: usize = 20;
    const FILES_PER_DIR: usize = 50;
    const TOTAL_FILES: usize = DIRS * FILES_PER_DIR;

    let mut events = Vec::with_capacity(DIRS + TOTAL_FILES);
    for d in 0..DIRS {
        let dir_rel = format!("pkg_{d:02}");
        fs::create_dir_all(local.join(&dir_rel)).unwrap();
        events.push(LocalEvent::Changed(p(&format!("/src/{dir_rel}"))));
        for f in 0..FILES_PER_DIR {
            let file_rel = format!("{dir_rel}/file_{f:03}.txt");
            fs::write(local.join(&file_rel), format!("payload-{d}-{f}")).unwrap();
            events.push(LocalEvent::Changed(p(&format!("/src/{file_rel}"))));
        }
    }

    let start = Instant::now();
    let plan = a.plan_local_batch("src", events).unwrap();
    let plan_elapsed = start.elapsed();

    // All 20 directories announce immediately with Point locks, pipelining all 1,000 child
    // files into plan.hash in the exact same batch.
    assert_eq!(plan.send.len(), DIRS);
    assert_eq!(plan.hash.len(), TOTAL_FILES);

    let dones: Vec<_> = plan
        .hash
        .into_iter()
        .map(|need| {
            a.start_hashed(&need.key);
            need.run()
        })
        .collect();

    let commit_start = Instant::now();
    let file_msgs = a.commit_hashed_batch(dones).unwrap();
    let commit_elapsed = commit_start.elapsed();
    let file_msgs = a.settle_offers(file_msgs);
    assert_eq!(file_msgs.len(), TOTAL_FILES);

    let settle_start = Instant::now();
    for msg in plan.send.into_iter().chain(file_msgs.into_iter()) {
        let ProtocolMessage::Commit {
            transfer_id,
            ops,
            ..
        } = msg
        else {
            panic!("expected Commit, got {msg:?}");
        };
        let op = &ops[0];
        let new = op.new.as_ref().expect("put op");
        let follow = a.send(cas_accept(
            transfer_id,
            "src",
            op.path.as_str(),
            Some(file_node(new)),
        ));
        assert!(follow.is_empty(), "unexpected follow-up on settle: {follow:?}");
    }
    let settle_elapsed = settle_start.elapsed();

    eprintln!(
        "e2e large batch ({DIRS} dirs + {TOTAL_FILES} files): plan={plan_elapsed:?}, commit={commit_elapsed:?}, settle={settle_elapsed:?}"
    );
    assert!(
        plan_elapsed + commit_elapsed < Duration::from_secs(10),
        "end-to-end batch scheduling unexpectedly slow: plan={plan_elapsed:?}, commit={commit_elapsed:?}"
    );

    // Follow-up local edit dispatches immediately, proving no lock leaked.
    let target = local.join("pkg_00/file_000.txt");
    fs::write(&target, b"updated-after-batch").unwrap();
    let next = a
        .note_local("src", LocalEvent::Changed(p("/src/pkg_00/file_000.txt")))
        .unwrap();
    let next = a.settle_offers(next);
    assert!(matches!(
        &next[..],
        [ProtocolMessage::Commit { ops, .. }]
            if ops.len() == 1
                && ops[0].path == p("/src/pkg_00/file_000.txt")
                && ops[0].new.as_ref().is_some_and(|n| n.content_hash() == hash_bytes(b"updated-after-batch"))
    ));
}

#[test]
fn inbound_pending_and_pending_pull_block_local_dirty_until_settled() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let local = a.local("src");

    // 1. Inbound pending bulk transfer blocks local dirty on the same path while
    //    allowing unrelated sibling files in the same batch to dispatch immediately.
    let incoming_meta = file_meta(b"master-v1");
    let need_req = a.send(changes_present("src", "/src/locked.txt", 1, incoming_meta));
    let pending_hash = match &need_req[..] {
        [ProtocolMessage::NeedBlob { content_hash }] => *content_hash,
        other => panic!("expected NeedBlob, got {other:?}"),
    };

    fs::write(local.join("locked.txt"), b"local-draft").unwrap();
    fs::write(local.join("free.txt"), b"free-payload").unwrap();
    let out = a
        .note_local_batch(
            "src",
            [
                LocalEvent::Changed(p("/src/locked.txt")),
                LocalEvent::Changed(p("/src/free.txt")),
            ],
        )
        .unwrap();
    assert!(
        matches!(
            &out[..],
            [ProtocolMessage::BlobOffer { hint_path: Some(path), .. }] if path == &p("/src/free.txt")
        ),
        "only unrelated sibling should dispatch while /src/locked.txt has pending inbound: {out:?}"
    );

    // Failing the inbound transfer releases its lock and unblocks the deferred local edit.
    let unblocked = a.send(ProtocolMessage::BlobMissing {
        content_hash: pending_hash,
    });
    assert!(
        unblocked.is_empty(),
        "local edit still requires hashing off-actor before announcing"
    );
    let after_hash = a.drain_hashes().unwrap();
    assert!(
        matches!(
            &after_hash[..],
            [ProtocolMessage::BlobOffer { content_hash, hint_path: Some(path), .. }]
                if path == &p("/src/locked.txt") && *content_hash == hash_bytes(b"local-draft")
        ),
        "deferred local edit must dispatch after pending inbound fails: {after_hash:?}"
    );

    // 2. Inbound pending download triggered by ChangesResponse also blocks local dirty on
    //    overlapping paths, and releases cleanly once bulk apply settles it.
    let pull_meta = file_meta(b"pulled-from-master");
    let pull_need = a.send(ProtocolMessage::ChangesResponse {
        checkout_id: "src".into(),
        entries: vec![ChangeEntry {
            path: p("/src/pulled.txt"),
            seq: 1,
            kind: ChangeKind::Present(pull_meta),
        }],
        next_seq: 1,
        next_after_path: None,
        master_seq: 1,
        truncated: false,
    });
    assert!(matches!(&pull_need[..], [ProtocolMessage::NeedBlob { .. }]));

    fs::write(local.join("pulled.txt"), b"local-while-pulling").unwrap();
    fs::write(local.join("sibling.txt"), b"sibling-bytes").unwrap();
    let batch = a
        .note_local_batch(
            "src",
            [
                LocalEvent::Changed(p("/src/pulled.txt")),
                LocalEvent::Changed(p("/src/sibling.txt")),
            ],
        )
        .unwrap();
    assert!(
        matches!(
            &batch[..],
            [ProtocolMessage::BlobOffer { hint_path: Some(path), .. }] if path == &p("/src/sibling.txt")
        ),
        "only sibling should dispatch while /src/pulled.txt has pending download: {batch:?}"
    );

    // Resolving the download via BlobManifest -> bulk apply releases the inbound transfer lock.
    let m_pull = FastCdc::default().chunk_bytes(b"pulled-from-master");
    let _ = a.send(ProtocolMessage::BlobManifest {
        content_hash: m_pull.content_hash,
        size: m_pull.size,
        chunks: m_pull.chunks,
    });
    let (hdr, wire) = bulk_chunks_for_bytes(b"pulled-from-master");
    a.apply_bulk(hdr, &wire).unwrap();
    assert_eq!(fs::read(local.join("pulled.txt")).unwrap(), b"pulled-from-master");

    // A subsequent local edit on /src/pulled.txt must dispatch immediately (no leaked lock).
    fs::write(local.join("pulled.txt"), b"post-pull-edit").unwrap();
    let followup = a
        .note_local("src", LocalEvent::Changed(p("/src/pulled.txt")))
        .unwrap();
    assert!(
        matches!(
            &followup[..],
            [ProtocolMessage::BlobOffer { hint_path: Some(path), .. }] if path == &p("/src/pulled.txt")
        ),
        "local edit after pull completion must not be blocked: {followup:?}"
    );
}

fn dir_change(path: &str, seq: u64) -> ProtocolMessage {
    ProtocolMessage::ChangesResponse {
        checkout_id: "src".into(),
        entries: vec![ChangeEntry {
            path: p(path),
            seq,
            kind: ChangeKind::Present(dir_meta()),
        }],
        next_seq: seq,
        next_after_path: None,
        master_seq: seq,
        truncated: false,
    }
}

#[test]
fn reconcile_local_link_to_dir() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let root = a.local("src");
    let host = root.join("x");
    fs::create_dir_all(root.join("folder")).unwrap();
    fs::write(root.join("folder/inside.txt"), b"keep-folder-intact").unwrap();
    std::os::unix::fs::symlink("folder", &host).unwrap();

    let reply = a.send(dir_change(P, 1));

    let idx = a.meta("src", &p(P)).unwrap();
    let conflicts: Vec<_> = fs::read_dir(root.join(".arborsync-conflicts"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert!(
        !conflicts.is_empty(),
        "expected conflict sidecar for displaced symlink (reply={reply:?})"
    );
    let sidecar = conflict_sidecar_path(&root, &p(P), &hash_bytes(b"folder"));
    assert!(
        sidecar.exists(),
        "expected symlink target sidecar at {}",
        sidecar.display()
    );
    assert_eq!(fs::read(&sidecar).unwrap(), b"folder");
    assert!(
        idx.as_ref().unwrap().is_dir(),
        "index must record a dir, got {idx:?}"
    );
    let disk_md = fs::symlink_metadata(&host).unwrap();
    assert!(disk_md.is_dir(), "disk must hold a real dir");
    assert!(
        !disk_md.file_type().is_symlink(),
        "disk must not remain a symlink"
    );
    assert!(root.join("folder").is_dir());
    assert_eq!(
        fs::read(root.join("folder/inside.txt")).unwrap(),
        b"keep-folder-intact"
    );
}

#[test]
fn reconcile_local_regular_file_at_master_dir_preserves_conflict() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let root = a.local("src");
    let host = root.join("x");
    let original = b"unindexed local file content";
    fs::write(&host, original).unwrap();

    let _reply = a.send(dir_change(P, 1));

    let sidecar = conflict_sidecar_path(&root, &p(P), &hash_bytes(original));
    assert!(
        sidecar.exists(),
        "expected regular file sidecar at {}",
        sidecar.display()
    );
    assert_eq!(fs::read(&sidecar).unwrap(), original);
    let idx = a.meta("src", &p(P)).unwrap();
    assert!(
        idx.as_ref().unwrap().is_dir(),
        "index must record a dir, got {idx:?}"
    );
    let disk_md = fs::symlink_metadata(&host).unwrap();
    assert!(disk_md.is_dir(), "disk must hold a real dir");
}

#[test]
fn reconcile_local_dangling_symlink_at_master_dir_preserves_conflict() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let root = a.local("src");
    let host = root.join("x");
    let target = "does-not-exist-anywhere";
    std::os::unix::fs::symlink(target, &host).unwrap();

    let _reply = a.send(dir_change(P, 1));

    let sidecar = conflict_sidecar_path(&root, &p(P), &hash_bytes(target.as_bytes()));
    assert!(
        sidecar.exists(),
        "expected dangling symlink sidecar at {}",
        sidecar.display()
    );
    assert_eq!(fs::read(&sidecar).unwrap(), target.as_bytes());
    let idx = a.meta("src", &p(P)).unwrap();
    assert!(
        idx.as_ref().unwrap().is_dir(),
        "index must record a dir, got {idx:?}"
    );
    let disk_md = fs::symlink_metadata(&host).unwrap();
    assert!(disk_md.is_dir(), "disk must hold a real dir");
    assert!(!disk_md.file_type().is_symlink());
}

#[test]
fn reconcile_existing_unindexed_local_dir_preserved_without_conflict() {
    use std::os::unix::fs::PermissionsExt;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let root = a.local("src");
    let host = root.join("x");
    fs::create_dir_all(&host).unwrap();
    fs::set_permissions(&host, fs::Permissions::from_mode(0o750)).unwrap();
    fs::write(host.join("keep.txt"), b"local-child-data").unwrap();

    let _reply = a.send(dir_change(P, 1));

    let conflicts: Vec<_> = fs::read_dir(root.join(".arborsync-conflicts"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert!(
        conflicts.is_empty(),
        "existing real dir must not produce conflict sidecars, got {conflicts:?}"
    );
    let disk_md = fs::symlink_metadata(&host).unwrap();
    assert!(disk_md.is_dir());
    assert_eq!(disk_md.permissions().mode() & 0o7777, 0o755);
    assert_eq!(
        fs::read(host.join("keep.txt")).unwrap(),
        b"local-child-data"
    );
    let idx = a.meta("src", &p(P)).unwrap().expect("dir must be indexed");
    assert!(idx.is_dir(), "index must record a dir, got {idx:?}");
    assert_eq!(idx.mode() & 0o7777, 0o755);
}

#[test]
fn mode_roundtrip() {
    check_mode(0o644);
}

#[test]
fn canonical_mode_roundtrip() {
    check_mode(0o100644);
}

fn check_mode(mode: u32) {
    use arborsync_core::protocol::{ProtocolMessage, TransferId, decode_control, encode_control};
    let s = SyncSandbox::new();
    let body = b"data";
    let mut m = two_slave_master(&s, MemoryContent::with_bodies(&[body]));
    m.sub_alice();
    let _reply = m
        .handle(
            ALICE,
            decode_control(
                &encode_control(&ProtocolMessage::commit_put(
                    TransferId(11),
                    "src",
                    p(P),
                    None,
                    None,
                    file_meta_at(body, MTIME, mode),
                ))
                .unwrap(),
            )
            .unwrap()
            .0,
        )
        .unwrap();
    let before = m.meta(&p(P)).unwrap().unwrap();
    m.rescan().unwrap();
    let after = m.meta(&p(P)).unwrap().unwrap();
    assert_eq!(file_node(&before), file_node(&after));
    assert_eq!(before.mode(), 0o100644);
}

#[test]
fn raw_non_canonical_wire_announcements_normalize_all_entry_kinds_across_rescan() {
    use arborsync_core::hash::ContentHash;
    use arborsync_core::meta::FileMetadata;
    use arborsync_core::protocol::{TransferId, decode_control, encode_control};
    use serde::Serialize;

    #[derive(Serialize)]
    enum RawWireFileMetadata {
        File {
            size: u64,
            mtime_ns: i64,
            mode: u32,
            content_hash: ContentHash,
        },
        Dir {
            mtime_ns: i64,
            mode: u32,
        },
        Symlink {
            size: u64,
            mtime_ns: i64,
            mode: u32,
            content_hash: ContentHash,
        },
    }

    fn craft_raw_announce_frame(
        transfer_id: u64,
        path: &str,
        canonical: &FileMetadata,
        raw: &RawWireFileMetadata,
    ) -> Vec<u8> {
        let cfg = bincode::config::standard();
        let mut frame = encode_control(&ProtocolMessage::commit_put(
            TransferId(transfer_id),
            "src",
            p(path),
            None,
            None,
            canonical.clone(),
        ))
        .unwrap();
        let canonical_bytes = bincode::serde::encode_to_vec(canonical, cfg).unwrap();
        let raw_bytes = bincode::serde::encode_to_vec(raw, cfg).unwrap();
        assert_ne!(
            canonical_bytes, raw_bytes,
            "raw wire payload must differ from canonical encoding"
        );
        let payload = &frame[4..];
        let matches: Vec<usize> = payload
            .windows(canonical_bytes.len())
            .enumerate()
            .filter_map(|(idx, window)| (window == canonical_bytes.as_slice()).then_some(idx))
            .collect();
        assert_eq!(
            matches.len(),
            1,
            "expected unique FileMetadata slice in frame"
        );
        let pos = 4 + matches[0];
        frame.splice(pos..pos + canonical_bytes.len(), raw_bytes);
        let new_len = (frame.len() - 4) as u32;
        frame[0..4].copy_from_slice(&new_len.to_be_bytes());
        frame
    }

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();

    // 1. Regular file with raw wire mode 0o644 (missing S_IFREG).
    let file_path = "/src/raw-file";
    let body = b"raw-file-body";
    let file_hash = hash_bytes(body);
    let file_frame = craft_raw_announce_frame(
        21,
        file_path,
        &FileMetadata::file(body.len() as u64, MTIME, 0o100644, file_hash),
        &RawWireFileMetadata::File {
            size: body.len() as u64,
            mtime_ns: MTIME,
            mode: 0o644,
            content_hash: file_hash,
        },
    );
    let (file_msg, used) = decode_control(&file_frame).unwrap();
    assert_eq!(used, file_frame.len());
    m.offer(body);
    let reply = m.handle(ALICE, file_msg).unwrap();
    assert!(matches!(
        reply,
        arborsync_core::master::Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        }))
    ));
    let file_before = m.meta(&p(file_path)).unwrap().unwrap();
    assert_eq!(file_before.mode(), 0o100644);

    // 2. Directory with raw wire mode 0o755 (missing S_IFDIR).
    let dir_path = "/src/raw-dir";
    let dir_frame = craft_raw_announce_frame(
        22,
        dir_path,
        &FileMetadata::directory(MTIME, 0o040755),
        &RawWireFileMetadata::Dir {
            mtime_ns: MTIME,
            mode: 0o755,
        },
    );
    let (dir_msg, used) = decode_control(&dir_frame).unwrap();
    assert_eq!(used, dir_frame.len());
    let reply = m.handle(ALICE, dir_msg).unwrap();
    assert!(matches!(
        reply,
        arborsync_core::master::Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        }))
    ));
    let dir_before = m.meta(&p(dir_path)).unwrap().unwrap();
    assert_eq!(dir_before.mode(), 0o040755);

    // 3. Symlink with raw wire mode 0o755 (missing S_IFLNK and non-canonical perms).
    let link_path = "/src/raw-link";
    let target = b"raw-file";
    let link_hash = hash_bytes(target);
    let link_frame = craft_raw_announce_frame(
        23,
        link_path,
        &FileMetadata::symlink(target.len() as u64, MTIME, 0o120777, link_hash),
        &RawWireFileMetadata::Symlink {
            size: target.len() as u64,
            mtime_ns: MTIME,
            mode: 0o755,
            content_hash: link_hash,
        },
    );
    let (link_msg, used) = decode_control(&link_frame).unwrap();
    assert_eq!(used, link_frame.len());
    m.offer(target);
    let reply = m.handle(ALICE, link_msg).unwrap();
    assert!(matches!(
        reply,
        arborsync_core::master::Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        }))
    ));
    let link_before = m.meta(&p(link_path)).unwrap().unwrap();
    assert_eq!(link_before.mode(), 0o120777);

    // Rescan must leave every FileNode and canonical mode completely invariant!
    m.rescan().unwrap();
    let file_after = m.meta(&p(file_path)).unwrap().unwrap();
    let dir_after = m.meta(&p(dir_path)).unwrap().unwrap();
    let link_after = m.meta(&p(link_path)).unwrap().unwrap();

    assert_eq!(file_node(&file_before), file_node(&file_after));
    assert_eq!(file_after.mode(), 0o100644);
    assert_eq!(file_node(&dir_before), file_node(&dir_after));
    assert_eq!(dir_after.mode(), 0o040755);
    assert_eq!(file_node(&link_before), file_node(&link_after));
    assert_eq!(link_after.mode(), 0o120777);
}
