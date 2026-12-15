use std::fs;

use arborsync_core::{
    LocalEvent,
    merkle::file_node,
    meta::hash_bytes,
    path::conflict_sidecar_path,
    protocol::{ProtocolMessage, TransferFailure, TransferOutcome, TransferResult},
    test_support::*,
};

const P: &str = "/src/x";

#[test]
fn remote_create_preserves_a_racing_central_create() {
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let (id, _, _) = m.expect_sig_req(ALICE, announce("src", P, file_meta(b"incoming"), None));
    let f = s.central_root().join("src/x");
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(&f, b"local").unwrap();
    let r = m
        .apply_bulk(ALICE, whole_header_id(id, "src", P, b"incoming"), b"incoming")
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
    let old = a.seed_remote_file("src", P, b"abc");
    let root = a.local("src");
    let f = root.join("x");
    let t = filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
    fs::write(&f, b"xyz").unwrap();
    filetime::set_file_mtime(&f, t).unwrap();
    a.send(delete_msg("src", P, file_node(&old)));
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
    let d = m.seed_dir(ALICE, "src", P);
    let f = s.central_root().join("src/x/child");
    fs::write(&f, b"local").unwrap();
    let r = m.handle(ALICE, delete_msg("src", P, file_node(&d))).unwrap();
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
fn missing_hash_does_not_cancel_another_checkout() {
    let s = SyncSandbox::new();
    let mut a = backup_slave(&s, MemoryContent::new());
    let req_src = a.send(announce("src", P, file_meta(b"old"), None));
    let id_src = match &req_src[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest for src, got {other:?}"),
    };
    let req_bak = a.send(announce("bak", P, file_meta(b"new"), None));
    let id_bak = match &req_bak[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest for bak, got {other:?}"),
    };
    assert_ne!(id_src, id_bak);

    a.send(ProtocolMessage::TransferResult(TransferResult {
        id: id_src,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
    }));
    // Confirm stray Error strings cannot cross-cancel unrelated checkouts.
    a.send(ProtocolMessage::error("missing_hash", P));

    a.apply_bulk(whole_header_id(id_bak, "bak", P, b"new"), b"new")
        .unwrap();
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
    let id = match &first[..] {
        [ProtocolMessage::FileAnnounce { transfer_id, .. }] => *transfer_id,
        other => panic!("expected FileAnnounce, got {other:?}"),
    };

    a.send(ProtocolMessage::TransferResult(TransferResult {
        id,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Failed(TransferFailure::KeepLive),
    }));

    fs::write(&f, b"new").unwrap();
    let next = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(next.len(), 1, "expected 1 FileAnnounce, got {next:?}");
    assert!(matches!(
        &next[0],
        ProtocolMessage::FileAnnounce { path, new, .. }
            if path == &p(P) && new.content_hash() == hash_bytes(b"new")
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
    let v0 = a.seed_remote_file("src", P, b"v0-initial");
    fs::write(local.join("x"), b"v1-local-edit-longer").unwrap();
    let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    let need = plan.hash.into_iter().next().unwrap();
    assert_ne!(need.generation, 0);
    a.start_hashed(&need.key);
    let stale_done = need.run();

    let v2 = file_meta_at(b"v2-remote-winner", MTIME + 10_000_000_000, 0o100644);
    a.offer(b"v2-remote-winner");
    a.send(announce("src", P, v2.clone(), Some(file_node(&v0))));
    assert_eq!(a.meta("src", &p(P)).unwrap(), Some(v2.clone()));

    // Delivering the stale completion must be a no-op and must not leak the hashing lock.
    let out = a.commit_hashed_batch([stale_done]).unwrap();
    assert!(out.is_empty(), "stale hash must not emit messages: {out:?}");
    assert_eq!(a.meta("src", &p(P)).unwrap(), Some(v2));
    assert_eq!(fs::read(local.join("x")).unwrap(), b"v2-remote-winner");

    // Subsequent local edit must not be wedged behind a leaked hashing lock.
    fs::write(local.join("x"), b"v3-followup").unwrap();
    let next = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert!(matches!(
        &next[..],
        [ProtocolMessage::FileAnnounce { path, new, .. }]
            if path == &p(P) && new.content_hash() == hash_bytes(b"v3-followup")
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
    a.send(announce("src", aba, aba_v2.clone(), Some(file_node(&aba_v0))));
    a.offer(b"aba-v0");
    a.send(announce("src", aba, aba_v0.clone(), Some(file_node(&aba_v2))));
    assert_eq!(a.meta("src", &p(aba)).unwrap(), Some(aba_v0.clone()));

    let aba_out = a.commit_hashed_batch([aba_stale]).unwrap();
    assert!(aba_out.is_empty(), "ABA stale hash must be ignored: {aba_out:?}");
    assert_eq!(a.meta("src", &p(aba)).unwrap(), Some(aba_v0));
    assert_eq!(fs::read(local.join("aba")).unwrap(), b"aba-v0");

    // 3. Remote parent directory Delete invalidates in-flight descendant hash.
    let dir = a.seed_remote_dir("src", "/src/dir");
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

    a.send(delete_msg("src", "/src/dir", file_node(&dir)));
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
    m.expect_cas_accept(ALICE, announce("src", P, v2.clone(), None));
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
    m.expect_cas_accept(ALICE, announce("src", aba, aba_v2.clone(), None));
    m.expect_cas_accept(ALICE, delete_msg("src", aba, file_node(&aba_v2)));
    let _ = m.poll(BACKUP);
    assert_eq!(m.meta(&p(aba)).unwrap(), None);

    let aba_follow = m.commit_hashed_batch([aba_stale]).unwrap();
    assert!(aba_follow.hash.is_empty());
    assert_eq!(m.meta(&p(aba)).unwrap(), None);
    assert!(m.poll(BACKUP).is_empty(), "ABA stale hash must not fan out");

    // 3. Remote parent directory Rename invalidates in-flight descendant hash on master via prefix.
    let dir = m.seed_dir(ALICE, "src", "/src/dir");
    m.seed_file(ALICE, "src", "/src/dir/child", b"child-v0");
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

    let dir_live = m.meta(&p("/src/dir")).unwrap().unwrap();
    let _ = filetime::set_file_mtime(
        root.join("src/dir"),
        filetime::FileTime::from_unix_time(
            dir.mtime_ns().div_euclid(1_000_000_000),
            dir.mtime_ns().rem_euclid(1_000_000_000) as u32,
        ),
    );
    m.expect_cas_accept(
        ALICE,
        rename_msg("src", "/src/dir", "/src/dir2", file_node(&dir_live), dir_live),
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
        [ProtocolMessage::FileAnnounce { transfer_id, path, new, basis, .. }] => {
            assert_eq!(path, &p(dir_path));
            assert!(new.is_dir());
            assert_eq!(new.mode() & 0o7777, 0o700);
            assert_eq!(*basis, Some(file_node(&dir)));
            (*transfer_id, file_node(new))
        }
        other => panic!("expected dir FileAnnounce on slave Metadata, got {other:?}"),
    };
    a.send(cas_accept(id1, "src", dir_path, Some(node1)));
    assert!(a.note_local("src", LocalEvent::Metadata(p(dir_path))).unwrap().is_empty());
    assert!(a.note_local("src", LocalEvent::Changed(p(dir_path))).unwrap().is_empty());

    fs::set_permissions(&host, fs::Permissions::from_mode(0o750)).unwrap();
    match &a.note_local("src", LocalEvent::Changed(p(dir_path))).unwrap()[..] {
        [ProtocolMessage::FileAnnounce { path, new, basis, .. }] => {
            assert_eq!(path, &p(dir_path));
            assert!(new.is_dir());
            assert_eq!(new.mode() & 0o7777, 0o750);
            assert_eq!(*basis, Some(node1));
        }
        other => panic!("expected dir FileAnnounce on slave Changed, got {other:?}"),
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

    let master_host = s.central_root().join("src/d");
    fs::set_permissions(&master_host, fs::Permissions::from_mode(0o700)).unwrap();
    m.note_local(LocalEvent::Metadata(p(dir_path))).unwrap();
    match &m.poll(BACKUP)[..] {
        [ProtocolMessage::FileAnnounce { path, new, .. }] => {
            assert_eq!(path, &p(dir_path));
            assert!(new.is_dir());
            assert_eq!(new.mode() & 0o7777, 0o700);
        }
        other => panic!("expected dir FileAnnounce on master Metadata, got {other:?}"),
    }
    m.note_local(LocalEvent::Metadata(p(dir_path))).unwrap();
    m.note_local(LocalEvent::Changed(p(dir_path))).unwrap();
    assert!(m.poll(BACKUP).is_empty());

    fs::set_permissions(&master_host, fs::Permissions::from_mode(0o750)).unwrap();
    m.note_local(LocalEvent::Changed(p(dir_path))).unwrap();
    match &m.poll(BACKUP)[..] {
        [ProtocolMessage::FileAnnounce { path, new, .. }] => {
            assert_eq!(path, &p(dir_path));
            assert!(new.is_dir());
            assert_eq!(new.mode() & 0o7777, 0o750);
        }
        other => panic!("expected dir FileAnnounce on master Changed, got {other:?}"),
    }
}
