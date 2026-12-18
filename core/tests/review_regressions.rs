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

fn open_persistent_master(
    s: &SyncSandbox,
    cfg_path: &std::path::Path,
) -> (arborsync_core::RedbStorage, TestMaster) {
    let store = arborsync_core::RedbStorage::open(&s.master_db()).unwrap();
    let master = arborsync_core::master::Master::open(
        arborsync_core::LoadedMaster::load(cfg_path).unwrap(),
        store.clone(),
    )
    .unwrap();
    (store, TestMaster::new(master, MemoryContent::new()))
}

fn two_slave_master_config(s: &SyncSandbox) -> std::path::PathBuf {
    s.write_master_config(vec![
        arborsync_core::config::SlaveAcl {
            id: "dev-alice".into(),
            public_keys: vec![arborsync_core::format_hex_key(&ALICE)],
            allowed_prefixes: vec!["/src".into()],
        },
        arborsync_core::config::SlaveAcl {
            id: "backup-1".into(),
            public_keys: vec![arborsync_core::format_hex_key(&BACKUP)],
            allowed_prefixes: vec!["/".into()],
        },
    ])
}

#[test]
fn recovery_write_intent_blocks_clean_abort_and_resolves_on_reopen() {
    use arborsync_core::master::{
        RecoveryControlError, StartRecoveryRequest, abort_recovery_offline,
    };
    use arborsync_core::recovery::{
        AbortPolicy, MasterRecoveryMark, RecoveryWriteIntent,
    };
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);

    let epoch_id = {
        let (store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_alice();
        m.seed_file(ALICE, "src", "/src/keep.txt", b"v1");

        let started = m
            .start_recovery(StartRecoveryRequest {
                prefix: p("/src"),
                source_slave: "dev-alice".into(),
                source_checkout: "src".into(),
                token: Some("rec-crash001".into()),
                replace: false,
            })
            .unwrap();
        assert_eq!(started.view.writes_applied, 0);
        let epoch_id = started.view.epoch_id;
        assert_eq!(store.recovery_intent(&p("/src")).unwrap(), None);

        // Simulate a crash between persisting the durable write intent +
        // mutating central disk and committing the redb index transaction.
        let intent = RecoveryWriteIntent {
            epoch_id,
            path: p("/src/keep.txt"),
        };
        store.put_recovery_intent(&p("/src"), &intent).unwrap();
        fs::write(s.central_root().join("src/keep.txt"), b"v2-crashed").unwrap();
        epoch_id
    };

    // Offline CleanOnly abort MUST refuse because the durable write intent exists.
    {
        let offline_store = RedbStorage::open_existing(&s.master_db()).unwrap();
        let err = abort_recovery_offline(&offline_store, &p("/src"), AbortPolicy::CleanOnly)
            .expect_err("offline CleanOnly abort must fail while write intent exists");
        assert!(
            matches!(
                err,
                RecoveryControlError::PartialAbortNeedsPolicy { ref prefix, writes }
                    if prefix == "/src" && writes >= 1
            ),
            "unexpected offline abort error: {err:?}"
        );
        assert_eq!(
            offline_store.recovery_intent(&p("/src")).unwrap(),
            Some(RecoveryWriteIntent {
                epoch_id,
                path: p("/src/keep.txt"),
            })
        );
    }

    // Reopening Master resolves the intent against disk atomically before rescan().
    let (store, mut m) = open_persistent_master(&s, &cfg_path);
    assert_eq!(store.recovery_intent(&p("/src")).unwrap(), None);
    assert!(store.list_recovery_intents().unwrap().is_empty());

    let indexed = m
        .meta(&p("/src/keep.txt"))
        .unwrap()
        .expect("resolved file must remain indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(b"v2-crashed"));
    assert_eq!(
        store
            .get_meta(&CheckoutId::master(), &p("/src/keep.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"v2-crashed")
    );

    let status = m.recovery_status();
    assert_eq!(status.len(), 1);
    assert!(status[0].writes_applied >= 1);
    assert!(matches!(
        store.recovery_mark(&p("/src")).unwrap(),
        Some(MasterRecoveryMark::Recovering {
            writes_applied,
            epoch_id: persisted_epoch,
            ..
        }) if persisted_epoch == epoch_id && writes_applied >= 1
    ));

    // Online CleanOnly abort MUST STILL refuse because writes_applied >= 1.
    let online_err = m
        .abort_recovery(&p("/src"), AbortPolicy::CleanOnly)
        .expect_err("online CleanOnly abort must still fail after startup intent resolution");
    assert!(
        matches!(
            online_err,
            RecoveryControlError::PartialAbortNeedsPolicy { ref prefix, writes }
                if prefix == "/src" && writes >= 1
        ),
        "unexpected online abort error: {online_err:?}"
    );

    // SealPartial succeeds cleanly and seals the partial recovery.
    let sealed_msg = m
        .abort_recovery(&p("/src"), AbortPolicy::SealPartial)
        .unwrap();
    assert!(sealed_msg.contains("sealed partial recovery"), "{sealed_msg}");
    assert!(matches!(
        store.recovery_mark(&p("/src")).unwrap(),
        Some(MasterRecoveryMark::Sealed(s)) if s.epoch_id == epoch_id
    ));
    assert!(store.list_recovery_intents().unwrap().is_empty());
}

#[test]
fn recovery_delete_intent_blocks_clean_abort_and_resolves_on_reopen() {
    use arborsync_core::master::{
        RecoveryControlError, StartRecoveryRequest, abort_recovery_offline,
    };
    use arborsync_core::recovery::{
        AbortPolicy, EpochId, MasterRecoveryMark, RecoveryWriteIntent,
    };
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);

    let epoch_id = {
        let (store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_alice();
        m.seed_file(ALICE, "src", "/src/gone.txt", b"v1");

        let started = m
            .start_recovery(StartRecoveryRequest {
                prefix: p("/src"),
                source_slave: "dev-alice".into(),
                source_checkout: "src".into(),
                token: Some("rec-crashdel".into()),
                replace: false,
            })
            .unwrap();
        assert_eq!(started.view.writes_applied, 0);
        let epoch_id = started.view.epoch_id;

        // Simulate crash after persisting intent and unlinking file, before DB commit.
        store
            .put_recovery_intent(
                &p("/src"),
                &RecoveryWriteIntent {
                    epoch_id,
                    path: p("/src/gone.txt"),
                },
            )
            .unwrap();
        // Also plant a stale intent for a non-recovering prefix to verify cleanup.
        store
            .put_recovery_intent(
                &p("/stale"),
                &RecoveryWriteIntent {
                    epoch_id: EpochId::random(),
                    path: p("/stale/orphan.txt"),
                },
            )
            .unwrap();
        fs::remove_file(s.central_root().join("src/gone.txt")).unwrap();
        epoch_id
    };

    // Offline CleanOnly abort refuses while delete intent is present.
    {
        let offline_store = RedbStorage::open_existing(&s.master_db()).unwrap();
        let err = abort_recovery_offline(&offline_store, &p("/src"), AbortPolicy::CleanOnly)
            .expect_err("offline CleanOnly abort must fail while delete intent exists");
        assert!(matches!(
            err,
            RecoveryControlError::PartialAbortNeedsPolicy { ref prefix, writes }
                if prefix == "/src" && writes >= 1
        ));
    }

    // Reopening Master drops the deleted path from the index, bumps writes_applied >= 1,
    // and clears both the resolved intent and the stale intent.
    let (store, mut m) = open_persistent_master(&s, &cfg_path);
    assert_eq!(store.recovery_intent(&p("/src")).unwrap(), None);
    assert_eq!(store.recovery_intent(&p("/stale")).unwrap(), None);
    assert!(store.list_recovery_intents().unwrap().is_empty());
    assert_eq!(m.meta(&p("/src/gone.txt")).unwrap(), None);
    assert_eq!(
        store
            .get_meta(&CheckoutId::master(), &p("/src/gone.txt"))
            .unwrap(),
        None
    );

    let status = m.recovery_status();
    assert_eq!(status.len(), 1);
    assert!(status[0].writes_applied >= 1);
    assert!(matches!(
        store.recovery_mark(&p("/src")).unwrap(),
        Some(MasterRecoveryMark::Recovering {
            writes_applied,
            epoch_id: persisted_epoch,
            ..
        }) if persisted_epoch == epoch_id && writes_applied >= 1
    ));

    let online_err = m
        .abort_recovery(&p("/src"), AbortPolicy::CleanOnly)
        .expect_err("online CleanOnly abort must fail after delete intent resolution");
    assert!(matches!(
        online_err,
        RecoveryControlError::PartialAbortNeedsPolicy { ref prefix, writes }
            if prefix == "/src" && writes >= 1
    ));
}

#[test]
fn recovery_commits_update_index_and_writes_atomically_and_diverged_delete_allows_clean_abort() {
    use arborsync_core::master::{RecoveryControlError, Reply as MasterReply, StartRecoveryRequest};
    use arborsync_core::protocol::TransferId;
    use arborsync_core::recovery::{AbortPolicy, MasterRecoveryMark, RecoveryClaim};
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (store, mut m) = open_persistent_master(&s, &cfg_path);
    m.sub_both();
    m.seed_dir(ALICE, "src", "/src/nonempty");
    m.seed_file(ALICE, "src", "/src/nonempty/child.txt", b"child");
    m.seed_dir(ALICE, "src", "/src/unindexed_dir");
    let _ = m.poll(ALICE);
    let _ = m.poll(BACKUP);

    // Recovery 1: non-recursive RecoveryDelete hitting DirNotEmpty (both on disk
    // with an unindexed child and via indexed children) must NOT block CleanOnly abort.
    let token1 = "rec-clean001".to_string();
    let started1 = m
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src"),
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: Some(token1.clone()),
            replace: false,
        })
        .unwrap();
    let epoch1 = started1.view.epoch_id;
    let _ = m
        .handle(
            ALICE,
            ProtocolMessage::EpochReport {
                checkouts: vec![],
                claims: vec![RecoveryClaim {
                    checkout_id: "src".into(),
                    prefix: p("/src"),
                    token: token1,
                }],
            },
        )
        .unwrap();
    let _ = m.poll(BACKUP);

    // Plant an unindexed child AFTER survey_prefix_for_recovery so on_delete reaches
    // apply::mutate (writing the durable intent) and hits Diverged(NonEmptyDir).
    fs::write(
        s.central_root().join("src/unindexed_dir/stray.txt"),
        b"stray",
    )
    .unwrap();
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryDelete {
                transfer_id: TransferId(10),
                checkout_id: "src".into(),
                epoch_id: epoch1,
                path: p("/src/unindexed_dir"),
                recursive: false,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::DirNotEmpty),
            ..
        })) => {}
        other => panic!("expected DirNotEmpty for unindexed child, got {other:?}"),
    }
    assert!(
        store.list_recovery_intents().unwrap().is_empty(),
        "diverged delete must clear durable intent"
    );
    assert_eq!(m.recovery_status()[0].writes_applied, 0);
    assert!(m.poll(BACKUP).is_empty(), "failed delete must not fan out");

    // Non-recursive delete on a dir with indexed children also leaves writes_applied == 0.
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryDelete {
                transfer_id: TransferId(11),
                checkout_id: "src".into(),
                epoch_id: epoch1,
                path: p("/src/nonempty"),
                recursive: false,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::DirNotEmpty),
            ..
        })) => {}
        other => panic!("expected DirNotEmpty for indexed child, got {other:?}"),
    }
    assert!(store.list_recovery_intents().unwrap().is_empty());
    assert_eq!(m.recovery_status()[0].writes_applied, 0);

    // CleanOnly abort MUST succeed because nothing modified central disk.
    m.abort_recovery(&p("/src"), AbortPolicy::CleanOnly)
        .expect("CleanOnly abort must succeed after diverged DirNotEmpty deletes");
    assert_eq!(store.recovery_mark(&p("/src")).unwrap(), None);
    assert!(store.list_recovery_intents().unwrap().is_empty());

    // Recovery 2: file push, dir push, and recursive delete each update index +
    // writes_applied in redb atomically, clear intents, and publish fan-out.
    let token2 = "rec-atomic02".to_string();
    let started2 = m
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src"),
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: Some(token2.clone()),
            replace: false,
        })
        .unwrap();
    let epoch2 = started2.view.epoch_id;
    let _ = m
        .handle(
            ALICE,
            ProtocolMessage::EpochReport {
                checkouts: vec![],
                claims: vec![RecoveryClaim {
                    checkout_id: "src".into(),
                    prefix: p("/src"),
                    token: token2,
                }],
            },
        )
        .unwrap();
    let _ = m.poll(BACKUP);

    // 1. File push (with a missing ancestor directory `/src/new_sub`).
    m.offer(b"pushed-bytes");
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryPush {
            transfer_id: TransferId(20),
            checkout_id: "src".into(),
            epoch_id: epoch2,
            path: p("/src/new_sub/pushed.txt"),
            new: file_meta(b"pushed-bytes"),
        },
    );
    assert_eq!(
        fs::read(s.central_root().join("src/new_sub/pushed.txt")).unwrap(),
        b"pushed-bytes"
    );
    assert!(
        store
            .get_meta(&CheckoutId::master(), &p("/src/new_sub"))
            .unwrap()
            .is_some_and(|meta| meta.is_dir()),
        "missing ancestor must be indexed in the same transaction"
    );
    assert_eq!(
        store
            .get_meta(&CheckoutId::master(), &p("/src/new_sub/pushed.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"pushed-bytes")
    );
    assert!(store.list_recovery_intents().unwrap().is_empty());
    assert_eq!(m.recovery_status()[0].writes_applied, 1);
    assert!(matches!(
        store.recovery_mark(&p("/src")).unwrap(),
        Some(MasterRecoveryMark::Recovering {
            writes_applied: 1,
            ..
        })
    ));
    let fanout1 = m.poll(BACKUP);
    assert!(
        fanout1.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/new_sub/pushed.txt")
        )),
        "expected post-commit fan-out for pushed file, got {fanout1:?}"
    );

    // 2. Directory push.
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryPush {
            transfer_id: TransferId(21),
            checkout_id: "src".into(),
            epoch_id: epoch2,
            path: p("/src/pushed_dir"),
            new: dir_meta(),
        },
    );
    assert!(s.central_root().join("src/pushed_dir").is_dir());
    assert!(
        store
            .get_meta(&CheckoutId::master(), &p("/src/pushed_dir"))
            .unwrap()
            .is_some_and(|meta| meta.is_dir())
    );
    assert!(store.list_recovery_intents().unwrap().is_empty());
    assert_eq!(m.recovery_status()[0].writes_applied, 2);
    assert!(matches!(
        store.recovery_mark(&p("/src")).unwrap(),
        Some(MasterRecoveryMark::Recovering {
            writes_applied: 2,
            ..
        })
    ));
    let fanout2 = m.poll(BACKUP);
    assert!(
        fanout2.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/pushed_dir") && new.is_dir()
        )),
        "expected post-commit fan-out for pushed dir, got {fanout2:?}"
    );

    // 3. Recursive delete.
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryDelete {
            transfer_id: TransferId(22),
            checkout_id: "src".into(),
            epoch_id: epoch2,
            path: p("/src/nonempty"),
            recursive: true,
        },
    );
    assert!(!s.central_root().join("src/nonempty").exists());
    assert_eq!(
        store
            .get_meta(&CheckoutId::master(), &p("/src/nonempty"))
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .get_meta(&CheckoutId::master(), &p("/src/nonempty/child.txt"))
            .unwrap(),
        None
    );
    assert!(store.list_recovery_intents().unwrap().is_empty());
    assert_eq!(m.recovery_status()[0].writes_applied, 3);
    assert!(matches!(
        store.recovery_mark(&p("/src")).unwrap(),
        Some(MasterRecoveryMark::Recovering {
            writes_applied: 3,
            ..
        })
    ));
    let fanout3 = m.poll(BACKUP);
    assert!(
        fanout3.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/nonempty")
        )),
        "expected post-commit fan-out for recursive delete, got {fanout3:?}"
    );

    let err = m
        .abort_recovery(&p("/src"), AbortPolicy::CleanOnly)
        .expect_err("CleanOnly abort must fail after 3 recovery writes");
    assert!(matches!(
        err,
        RecoveryControlError::PartialAbortNeedsPolicy { ref prefix, writes: 3 }
            if prefix == "/src"
    ));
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
    assert_eq!(file_msgs.len(), TOTAL_FILES);

    let settle_start = Instant::now();
    for msg in plan.send.into_iter().chain(file_msgs.into_iter()) {
        let ProtocolMessage::FileAnnounce {
            transfer_id,
            path,
            new,
            ..
        } = msg
        else {
            panic!("expected FileAnnounce, got {msg:?}");
        };
        let follow = a.send(cas_accept(
            transfer_id,
            "src",
            path.as_str(),
            Some(file_node(&new)),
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
    assert!(matches!(
        &next[..],
        [ProtocolMessage::FileAnnounce { path, new, .. }]
            if path == &p("/src/pkg_00/file_000.txt")
                && new.content_hash() == hash_bytes(b"updated-after-batch")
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
    let sig_req = a.send(announce("src", "/src/locked.txt", incoming_meta, None));
    let pending_id = match &sig_req[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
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
            [ProtocolMessage::FileAnnounce { path, .. }] if path == &p("/src/free.txt")
        ),
        "only unrelated sibling should dispatch while /src/locked.txt has pending inbound: {out:?}"
    );

    // Failing the inbound transfer releases its lock and unblocks the deferred local edit.
    let unblocked = a.send(ProtocolMessage::TransferResult(TransferResult {
        id: pending_id,
        checkout_id: "src".into(),
        path: p("/src/locked.txt"),
        outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
    }));
    assert!(
        unblocked.is_empty(),
        "local edit still requires hashing off-actor before announcing"
    );
    let after_hash = a.drain_hashes().unwrap();
    assert!(
        matches!(
            &after_hash[..],
            [ProtocolMessage::FileAnnounce { path, new, .. }]
                if path == &p("/src/locked.txt") && new.content_hash() == hash_bytes(b"local-draft")
        ),
        "deferred local edit must dispatch after pending inbound fails: {after_hash:?}"
    );

    // 2. Inbound pending_pull (from DirListResponse -> Pull) also blocks local dirty on
    //    overlapping paths, and releases cleanly once DirListResponse or FileAnnounce settles it.
    let pull_meta = file_meta(b"pulled-from-master");
    let _ = a.send(dir_list_resp(
        "src",
        "/src",
        None,
        vec![dir_file("pulled.txt", &pull_meta)],
        false,
    ));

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
            [ProtocolMessage::FileAnnounce { path, .. }] if path == &p("/src/sibling.txt")
        ),
        "only sibling should dispatch while /src/pulled.txt is in pending_pulls: {batch:?}"
    );

    // Resolving the pull via FileAnnounce -> bulk apply releases the inbound pull & transfer locks.
    let pull_sig = a.send(announce("src", "/src/pulled.txt", pull_meta, None));
    let pull_xfer_id = match &pull_sig[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest for pulled file, got {other:?}"),
    };
    a.apply_bulk(
        whole_header_id(pull_xfer_id, "src", "/src/pulled.txt", b"pulled-from-master"),
        b"pulled-from-master",
    )
    .unwrap();
    assert_eq!(fs::read(local.join("pulled.txt")).unwrap(), b"pulled-from-master");

    // A subsequent local edit on /src/pulled.txt must dispatch immediately (no leaked pull lock).
    fs::write(local.join("pulled.txt"), b"post-pull-edit").unwrap();
    let followup = a
        .note_local("src", LocalEvent::Changed(p("/src/pulled.txt")))
        .unwrap();
    assert!(
        matches!(
            &followup[..],
            [ProtocolMessage::FileAnnounce { path, new, .. }]
                if path == &p("/src/pulled.txt") && new.content_hash() == hash_bytes(b"post-pull-edit")
        ),
        "local edit after pull completion must not be blocked: {followup:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_child_survives() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use arborsync_core::path::RESERVED_CONFLICTS;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let dir = a.seed_remote_dir("src", "/src/d");
    let root = a.local("src");

    // Plant both a direct non-UTF-8 child and a file nested under a non-UTF-8 subdir.
    let direct_payload = b"precious-non-utf8-direct";
    let nested_payload = b"precious-non-utf8-nested";
    fs::write(root.join("d").join(OsStr::from_bytes(b"bad\xff")), direct_payload).unwrap();
    let bad_sub = root.join("d").join(OsStr::from_bytes(b"sub\xfe"));
    fs::create_dir(&bad_sub).unwrap();
    fs::write(bad_sub.join(OsStr::from_bytes(b"leaf\xfd")), nested_payload).unwrap();

    // Remote delete of `/src/d` must preserve both non-UTF-8 children under `.arborsync-conflicts/`.
    a.send(delete_msg("src", "/src/d", file_node(&dir)));
    assert!(!root.join("d").exists());

    let mut found_direct = false;
    let mut found_nested = false;
    let mut stack = vec![root.join(RESERVED_CONFLICTS)];
    while let Some(cur) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&cur) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if let Ok(bytes) = fs::read(&path) {
                    if bytes == direct_payload {
                        found_direct = true;
                    } else if bytes == nested_payload {
                        found_nested = true;
                    }
                }
            }
        }
    }
    assert!(
        found_direct,
        "direct non-UTF-8 child inside deleted dir must survive in .arborsync-conflicts"
    );
    assert!(
        found_nested,
        "file inside non-UTF-8 subdir inside deleted dir must survive in .arborsync-conflicts"
    );
}

fn start_armed_src_recovery(
    m: &mut TestMaster,
    prefix: &str,
    token: &str,
) -> arborsync_core::recovery::EpochId {
    use arborsync_core::master::StartRecoveryRequest;
    use arborsync_core::recovery::RecoveryClaim;
    let started = m
        .start_recovery(StartRecoveryRequest {
            prefix: p(prefix),
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: Some(token.into()),
            replace: false,
        })
        .unwrap();
    let _ = m
        .handle(
            ALICE,
            ProtocolMessage::EpochReport {
                checkouts: vec![],
                claims: vec![RecoveryClaim {
                    checkout_id: "src".into(),
                    prefix: p(prefix),
                    token: token.into(),
                }],
            },
        )
        .unwrap();
    started.view.epoch_id
}

#[test]
fn recovery_delete_without_index() {
    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::Reply as MasterReply;
    use arborsync_core::protocol::TransferId;
    use arborsync_core::recovery::RecoveryPhaseView;
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.seed_file(ALICE, "src", "/src/keep.txt", b"keep");

    let epoch_id = start_armed_src_recovery(&mut m, "/src", "rec-delnoix1");
    assert_eq!(m.recovery_status()[0].writes_applied, 0);

    // Deleting a path genuinely absent from both index and disk is a no-op
    // and must not bump writes_applied.
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryDelete {
            transfer_id: TransferId(1),
            checkout_id: "src".into(),
            epoch_id,
            path: p("/src/never_existed"),
            recursive: false,
        },
    );
    assert_eq!(m.recovery_status()[0].writes_applied, 0);

    // Plant an unindexed file and unindexed directories after the initial survey.
    let f = s.central_root().join("src/unindexed");
    fs::write(&f, b"stray-unindexed").unwrap();
    assert_eq!(m.meta(&p("/src/unindexed")).unwrap(), None);

    let nonempty = s.central_root().join("src/unindexed_dir");
    fs::create_dir(&nonempty).unwrap();
    let nonempty_child = nonempty.join("child.txt");
    fs::write(&nonempty_child, b"child").unwrap();
    assert_eq!(m.meta(&p("/src/unindexed_dir")).unwrap(), None);

    let empty_dir = s.central_root().join("src/unindexed_empty");
    fs::create_dir(&empty_dir).unwrap();
    assert_eq!(m.meta(&p("/src/unindexed_empty")).unwrap(), None);

    // Non-recursive delete on an unindexed non-empty dir must return DirNotEmpty,
    // keep the child intact, and leave writes_applied == 0.
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryDelete {
                transfer_id: TransferId(2),
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src/unindexed_dir"),
                recursive: false,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::DirNotEmpty),
            ..
        })) => {}
        other => panic!("expected DirNotEmpty for unindexed non-empty dir, got {other:?}"),
    }
    assert_eq!(fs::read(&nonempty_child).unwrap(), b"child");
    assert_eq!(m.recovery_status()[0].writes_applied, 0);

    // RecoveryDelete on an unindexed file MUST remove it from disk and bump writes_applied.
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryDelete {
            transfer_id: TransferId(3),
            checkout_id: "src".into(),
            epoch_id,
            path: p("/src/unindexed"),
            recursive: false,
        },
    );
    assert!(!f.exists(), "unindexed file must be removed on RecoveryDelete");
    assert_eq!(m.meta(&p("/src/unindexed")).unwrap(), None);
    assert_eq!(m.recovery_status()[0].writes_applied, 1);

    // Recursive delete removes the unindexed non-empty directory tree.
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryDelete {
            transfer_id: TransferId(4),
            checkout_id: "src".into(),
            epoch_id,
            path: p("/src/unindexed_dir"),
            recursive: true,
        },
    );
    assert!(!nonempty.exists());
    assert_eq!(m.recovery_status()[0].writes_applied, 2);

    // Non-recursive delete removes an unindexed empty directory via rmdir.
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryDelete {
            transfer_id: TransferId(5),
            checkout_id: "src".into(),
            epoch_id,
            path: p("/src/unindexed_empty"),
            recursive: false,
        },
    );
    assert!(!empty_dir.exists());
    assert_eq!(m.recovery_status()[0].writes_applied, 3);

    // Sealing now succeeds cleanly with no leftover unindexed files on disk.
    let root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. }) => {}
        other => panic!("expected RootAck(matched=true), got {other:?}"),
    }
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    assert!(!f.exists());
}

#[test]
fn recovery_cannot_seal_when_unindexed_central_file_exists_at_seal_time() {
    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::Reply as MasterReply;
    use arborsync_core::protocol::TransferId;
    use arborsync_core::recovery::RecoveryPhaseView;
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.seed_file(ALICE, "src", "/src/keep.txt", b"keep");

    let epoch_id = start_armed_src_recovery(&mut m, "/src", "rec-sealstr1");
    let stale_root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);

    // Plant an unindexed file on central directly before sealing.
    let stray = s.central_root().join("src/stray.txt");
    fs::write(&stray, b"stray-at-seal").unwrap();
    assert_eq!(m.meta(&p("/src/stray.txt")).unwrap(), None);

    // Reporting the stale root must NOT seal and must reconcile the stray file into the index.
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root: stale_root,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck {
            matched: false,
            master_root,
            ..
        }) => {
            assert_ne!(Some(master_root), stale_root);
        }
        other => panic!("expected RootAck(matched=false), got {other:?}"),
    }
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);
    let indexed_stray = m
        .meta(&p("/src/stray.txt"))
        .unwrap()
        .expect("pre-seal survey must index stray central file");
    assert_eq!(indexed_stray.content_hash(), hash_bytes(b"stray-at-seal"));

    // Deleting the stray file and re-reporting the root now seals cleanly.
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryDelete {
            transfer_id: TransferId(10),
            checkout_id: "src".into(),
            epoch_id,
            path: p("/src/stray.txt"),
            recursive: false,
        },
    );
    assert!(!stray.exists());

    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root: stale_root,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. }) => {}
        other => panic!("expected RootAck(matched=true) after deleting stray, got {other:?}"),
    }
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    assert!(!stray.exists());
}

#[test]
fn recovery_push_verifies_disk_when_index_appears_matching() {
    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::{Master, Reply as MasterReply};
    use arborsync_core::protocol::TransferId;
    use arborsync_core::recovery::RecoveryPhaseView;
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let seeded = m.seed_file(ALICE, "src", P, b"abc");
    let seeded_dir = m.seed_dir(ALICE, "src", "/src/d");

    let epoch_id = start_armed_src_recovery(&mut m, "/src", "rec-pushvrf1");

    // Overwrite central/src/x directly on disk with b"xyz" preserving exact size and mtime.
    let f = s.central_root().join("src/x");
    let orig_mtime = filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
    fs::write(&f, b"xyz").unwrap();
    filetime::set_file_mtime(&f, orig_mtime).unwrap();
    assert_eq!(m.meta(&p(P)).unwrap(), Some(seeded.clone()));

    // Bypass TestMaster auto-bulk to assert Master does NOT short-circuit Accepted.
    let sig_id = match Master::handle(
        &mut m,
        ALICE,
        ProtocolMessage::RecoveryPush {
            transfer_id: TransferId(20),
            checkout_id: "src".into(),
            epoch_id,
            path: p(P),
            new: seeded.clone(),
        },
    )
    .unwrap()
    {
        MasterReply::Send(ProtocolMessage::SignatureRequest {
            transfer_id,
            want_hash,
            ..
        }) => {
            assert_eq!(want_hash, hash_bytes(b"abc"));
            transfer_id
        }
        other => panic!("expected SignatureRequest when disk diverges from stale index, got {other:?}"),
    };

    // Completing bulk restores b"abc" on disk.
    match m
        .apply_bulk(ALICE, whole_header_id(sig_id, "src", P, b"abc"), b"abc")
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        })) => {}
        other => panic!("expected Accepted after bulk apply, got {other:?}"),
    }
    assert_eq!(fs::read(&f).unwrap(), b"abc");
    assert_eq!(m.recovery_status()[0].writes_applied, 1);

    // Also verify RecoveryPush for a directory whose index matches while disk dir is missing.
    let dir_host = s.central_root().join("src/d");
    fs::remove_dir(&dir_host).unwrap();
    assert!(!dir_host.exists());
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryPush {
            transfer_id: TransferId(21),
            checkout_id: "src".into(),
            epoch_id,
            path: p("/src/d"),
            new: seeded_dir,
        },
    );
    assert!(dir_host.is_dir(), "missing indexed directory must be restored on RecoveryPush");
    assert_eq!(m.recovery_status()[0].writes_applied, 2);

    // Sealing now succeeds cleanly.
    let root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. }) => {}
        other => panic!("expected RootAck(matched=true), got {other:?}"),
    }
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
}

#[test]
fn recovery_cannot_seal_while_pending_transfer_or_central_hash_is_outstanding() {
    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::{ApplyBulkPlan, Master, Reply as MasterReply};
    use arborsync_core::protocol::TransferId;
    use arborsync_core::recovery::RecoveryPhaseView;
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.seed_file(ALICE, "src", "/src/keep.txt", b"v1");

    let epoch_id = start_armed_src_recovery(&mut m, "/src", "rec-pending1");
    let pre_root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);

    // Start a RecoveryPush that leaves an unfinished pending transfer under /src.
    let sig_id = match Master::handle(
        &mut m,
        ALICE,
        ProtocolMessage::RecoveryPush {
            transfer_id: TransferId(30),
            checkout_id: "src".into(),
            epoch_id,
            path: p("/src/pending.txt"),
            new: file_meta(b"incoming"),
        },
    )
    .unwrap()
    {
        MasterReply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) => transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };

    // Must NOT seal while the transfer is in `master.pending`.
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root: pre_root,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck { matched: false, .. }) => {}
        other => panic!("expected RootAck(matched=false) while transfer pending, got {other:?}"),
    }
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);

    // Move the transfer into active_bulks (off-actor reconstruction in flight); must STILL refuse seal.
    let job = match m
        .prepare_apply_bulk(
            ALICE,
            whole_header_id(sig_id, "src", "/src/pending.txt", b"incoming"),
        )
        .unwrap()
    {
        ApplyBulkPlan::Reconstruct(job) => job,
        ApplyBulkPlan::Done(other) => panic!("expected Reconstruct job, got Done({other:?})"),
    };
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root: pre_root,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck { matched: false, .. }) => {}
        other => panic!("expected RootAck(matched=false) while bulk active, got {other:?}"),
    }
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);

    // Complete the bulk transfer, then re-send RecoveryRootReport -> seals cleanly.
    let mut stage = job.open_stage().unwrap();
    std::io::Write::write_all(&mut stage, b"incoming").unwrap();
    let outcome = job.complete_whole(stage);
    match m.finish_apply_bulk(ALICE, outcome).unwrap() {
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        })) => {}
        other => panic!("expected Accepted after finish_apply_bulk, got {other:?}"),
    }
    assert_eq!(
        fs::read(s.central_root().join("src/pending.txt")).unwrap(),
        b"incoming"
    );

    let post_root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root: post_root,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. }) => {}
        other => panic!("expected RootAck(matched=true) after transfer completes, got {other:?}"),
    }
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
}

#[test]
fn recovery_seal_rejects_unverifiable_entries_same_mtime_corruption_and_unindexed_absent_prefix() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::Reply as MasterReply;
    use arborsync_core::protocol::TransferId;
    use arborsync_core::recovery::RecoveryPhaseView;
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let seeded = m.seed_file(ALICE, "src", "/src/keep.txt", b"v1");

    let epoch_id = start_armed_src_recovery(&mut m, "/src", "rec-unverif1");
    let root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);

    // 1. A special file (FIFO) under /src blocks sealing even though index matches root.
    let fifo = s.central_root().join("src/stray.fifo");
    let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck { matched: false, .. }) => {}
        other => panic!("expected RootAck(matched=false) with FIFO on central, got {other:?}"),
    }
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);
    // RecoveryDelete removes even an unindexed FIFO cleanly.
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryDelete {
            transfer_id: TransferId(40),
            checkout_id: "src".into(),
            epoch_id,
            path: p("/src/stray.fifo"),
            recursive: false,
        },
    );
    assert!(fs::symlink_metadata(&fifo).is_err());

    // 2. An unreadable 0o000 file under /src also blocks sealing (when non-root) and
    //    can be deleted by RecoveryDelete without being indexed.
    if unsafe { libc::geteuid() } != 0 {
        let locked = s.central_root().join("src/locked.txt");
        fs::write(&locked, b"secret").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        match m
            .handle(
                ALICE,
                ProtocolMessage::RecoveryRootReport {
                    checkout_id: "src".into(),
                    epoch_id,
                    path: p("/src"),
                    root,
                    rescan_complete: true,
                },
            )
            .unwrap()
        {
            MasterReply::Send(ProtocolMessage::RootAck { matched: false, .. }) => {}
            other => panic!("expected RootAck(matched=false) with 0o000 file, got {other:?}"),
        }
        assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);

        m.expect_cas_accept(
            ALICE,
            ProtocolMessage::RecoveryDelete {
                transfer_id: TransferId(41),
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src/locked.txt"),
                recursive: false,
            },
        );
        assert!(fs::symlink_metadata(&locked).is_err());
    }

    // 3. Same-size, same-mtime central corruption is caught by the final verified survey
    //    even without an intervening RecoveryPush.
    let keep_host = s.central_root().join("src/keep.txt");
    let orig_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(&keep_host).unwrap());
    fs::write(&keep_host, b"v2").unwrap();
    filetime::set_file_mtime(&keep_host, orig_mtime).unwrap();

    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck {
            matched: false,
            master_root,
            ..
        }) => {
            assert_ne!(Some(master_root), root);
        }
        other => panic!("expected RootAck(matched=false) on same-mtime corruption, got {other:?}"),
    }
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);
    assert_eq!(
        m.meta(&p("/src/keep.txt")).unwrap().unwrap().content_hash(),
        hash_bytes(b"v2")
    );

    // Restore b"v1" and seal `/src`.
    m.offer(b"v1");
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryPush {
            transfer_id: TransferId(42),
            checkout_id: "src".into(),
            epoch_id,
            path: p("/src/keep.txt"),
            new: seeded,
        },
    );
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. }) => {}
        other => panic!("expected RootAck(matched=true) after restoring v1, got {other:?}"),
    }
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Sealed);

    // 4. Absent-prefix recovery (`root: None`) must NOT seal if an unindexed empty directory
    //    exists at the prefix on central disk.
    let epoch_sub = start_armed_src_recovery(&mut m, "/src/sub", "rec-abssub01");
    let sub_host = s.central_root().join("src/sub");
    fs::create_dir(&sub_host).unwrap();
    assert_eq!(m.meta(&p("/src/sub")).unwrap(), None);

    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id: epoch_sub,
                path: p("/src/sub"),
                root: None,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck { matched: false, .. }) => {}
        other => panic!("expected RootAck(matched=false) for unindexed empty prefix dir, got {other:?}"),
    }
    assert!(
        m.meta(&p("/src/sub"))
            .unwrap()
            .is_some_and(|meta| meta.is_dir())
    );
    assert_eq!(
        m.recovery_status()
            .into_iter()
            .find(|v| v.prefix == p("/src/sub"))
            .unwrap()
            .phase,
        RecoveryPhaseView::Syncing
    );

    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryDelete {
            transfer_id: TransferId(43),
            checkout_id: "src".into(),
            epoch_id: epoch_sub,
            path: p("/src/sub"),
            recursive: true,
        },
    );
    assert!(!sub_host.exists());
    match m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id: epoch_sub,
                path: p("/src/sub"),
                root: None,
                rescan_complete: true,
            },
        )
        .unwrap()
    {
        MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. }) => {}
        other => panic!("expected RootAck(matched=true) after deleting /src/sub, got {other:?}"),
    }
    assert_eq!(
        m.recovery_status()
            .into_iter()
            .find(|v| v.prefix == p("/src/sub"))
            .unwrap()
            .phase,
        RecoveryPhaseView::Sealed
    );
}

#[test]
fn old_reject_after_new_accept() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let f = a.local("src").join("x");

    fs::write(&f, b"old").unwrap();
    let first = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let id = match &first[..] {
        [ProtocolMessage::FileAnnounce { transfer_id, .. }] => *transfer_id,
        other => panic!("expected FileAnnounce for v1, got {other:?}"),
    };

    a.send(transfer_failed(id, "src", P, TransferFailure::KeepLive));

    fs::write(&f, b"next").unwrap();
    let second = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let (id2, v2) = match &second[..] {
        [ProtocolMessage::FileAnnounce { transfer_id, new, .. }] => (*transfer_id, new.clone()),
        other => panic!("expected FileAnnounce for v2, got {other:?}"),
    };
    assert_ne!(id, id2);

    let v2_node = file_node(&v2);
    assert!(a.send(cas_accept(id2, "src", P, Some(v2_node))).is_empty());
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(v2_node));

    // Delayed Rejected(None) for the already-settled v1 transfer must be ignored completely.
    assert!(a.send(cas_reject(id, "src", P, None)).is_empty());
    assert!(f.exists(), "stale reject must not delete accepted v2 file");
    assert_eq!(fs::read(&f).unwrap(), b"next");
    assert_eq!(a.meta("src", &p(P)).unwrap(), Some(v2));
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(v2_node));
    assert!(!conflict_sidecar_path(&a.local("src"), &p(P), &hash_bytes(b"next")).exists());
}

#[test]
fn corrupt_inbound_releases_edit() {
    use arborsync_core::protocol::BulkEncoding;
    use arborsync_core::slave::Reply as SlaveReply;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let f = a.local("src").join("x");

    let master_meta = file_meta(b"master-v1");
    let sig_req = a.send(announce("src", P, master_meta.clone(), None));
    let id = match &sig_req[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };

    // Local edit while inbound transfer is in flight must stay queued (blocked).
    fs::write(&f, b"local-draft").unwrap();
    assert!(
        a.note_local("src", LocalEvent::Changed(p(P)))
            .unwrap()
            .is_empty(),
        "local edit must be blocked while inbound transfer is active"
    );

    let corrupt_hdr = bulk_header_id(
        id,
        "src",
        P,
        master_meta.content_hash(),
        BulkEncoding::Whole,
        3,
    );

    // First corrupt delivery retries once; local edit must still remain blocked.
    match a.apply_bulk(corrupt_hdr.clone(), b"bad").unwrap() {
        SlaveReply::Send(msgs) => assert!(matches!(
            &msgs[..],
            [ProtocolMessage::SignatureRequest { transfer_id, .. }] if *transfer_id == id
        )),
        other => panic!("expected retry SignatureRequest, got {other:?}"),
    }
    assert!(
        a.drain_hashes().unwrap().is_empty(),
        "local edit must stay blocked until retry exhausts"
    );

    // Second corrupt delivery exhausts retry -> locally detected KeepLive releases lock & schedules edit.
    match a.apply_bulk(corrupt_hdr, b"bad").unwrap() {
        SlaveReply::Send(msgs) => assert!(matches!(
            &msgs[..],
            [ProtocolMessage::TransferResult(TransferResult {
                id: fid,
                checkout_id,
                path,
                outcome: TransferOutcome::Failed(TransferFailure::KeepLive),
            })] if *fid == id && checkout_id == "src" && path == &p(P)
        )),
        other => panic!("expected KeepLive TransferResult, got {other:?}"),
    }

    let announced = a.drain_hashes().unwrap();
    assert!(
        matches!(
            &announced[..],
            [ProtocolMessage::FileAnnounce { checkout_id, path, new, .. }]
                if checkout_id == "src" && path == &p(P) && new.content_hash() == hash_bytes(b"local-draft")
        ),
        "locally detected KeepLive must release and announce queued local draft: {announced:?}"
    );
}

#[test]
fn stale_accept_does_not_overwrite_last_synced() {
    use arborsync_core::protocol::TransferId;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let f = a.local("src").join("x");

    fs::write(&f, b"v1").unwrap();
    let first = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let (id, v1) = match &first[..] {
        [ProtocolMessage::FileAnnounce { transfer_id, new, .. }] => (*transfer_id, new.clone()),
        other => panic!("expected FileAnnounce for v1, got {other:?}"),
    };

    a.send(transfer_failed(id, "src", P, TransferFailure::KeepLive));

    fs::write(&f, b"v2-newer").unwrap();
    let second = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let (id2, v2) = match &second[..] {
        [ProtocolMessage::FileAnnounce { transfer_id, new, .. }] => (*transfer_id, new.clone()),
        other => panic!("expected FileAnnounce for v2, got {other:?}"),
    };

    let v1_node = file_node(&v1);
    let v2_node = file_node(&v2);
    assert_ne!(v1_node, v2_node);

    assert!(a.send(cas_accept(id2, "src", P, Some(v2_node))).is_empty());
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(v2_node));

    // Delayed Accepted(v1) for stale id, plus unknown / NONE ids, must NOT overwrite last_synced.
    assert!(a.send(cas_accept(id, "src", P, Some(v1_node))).is_empty());
    assert!(a.send(cas_accept(TransferId(999), "src", P, Some(v1_node))).is_empty());
    assert!(a.send(cas_accept(TransferId::NONE, "src", P, None)).is_empty());
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(v2_node));
}

#[test]
fn mismatched_checkout_or_path_transfer_result_does_not_consume_live_op() {
    let s = SyncSandbox::new();
    let mut a = backup_slave(&s, MemoryContent::new());
    let f = a.local("src").join("x");

    fs::write(&f, b"live-v1").unwrap();
    let first = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let (id, v1) = match &first[..] {
        [ProtocolMessage::FileAnnounce { transfer_id, new, .. }] => (*transfer_id, new.clone()),
        other => panic!("expected FileAnnounce, got {other:?}"),
    };
    let v1_node = file_node(&v1);

    // Mismatched path and mismatched checkout (both valid and unknown checkouts) must not touch
    // disk, must not mutate last_synced, and must NOT consume the live PendingOperation.
    assert!(a.send(cas_reject(id, "src", "/src/other", None)).is_empty());
    assert!(a.send(cas_reject(id, "bak", P, None)).is_empty());
    assert!(a.send(cas_reject(id, "other-ck", P, None)).is_empty());
    assert!(a.send(cas_accept(id, "src", "/src/other", Some(v1_node))).is_empty());
    assert!(a.send(cas_accept(id, "bak", P, Some(v1_node))).is_empty());
    assert!(a.send(transfer_failed(id, "src", "/src/other", TransferFailure::KeepLive)).is_empty());
    assert!(a.send(transfer_failed(id, "bak", P, TransferFailure::KeepLive)).is_empty());

    assert_eq!(fs::read(&f).unwrap(), b"live-v1");
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), None);

    // Queue a follow-up edit: it must STILL be blocked because `id` was never consumed.
    fs::write(&f, b"live-v2").unwrap();
    assert!(
        a.note_local("src", LocalEvent::Changed(p(P)))
            .unwrap()
            .is_empty(),
        "live op must still hold lock after mismatched TransferResults"
    );

    // Now the real Accepted for (id, "src", "/src/x") settles last_synced and unblocks live-v2.
    assert!(a.send(cas_accept(id, "src", P, Some(v1_node))).is_empty());
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(v1_node));

    let next = a.drain_hashes().unwrap();
    assert!(
        matches!(
            &next[..],
            [ProtocolMessage::FileAnnounce { checkout_id, path, new, basis, .. }]
                if checkout_id == "src"
                    && path == &p(P)
                    && new.content_hash() == hash_bytes(b"live-v2")
                    && *basis == Some(v1_node)
        ),
        "real Accepted must settle live op and unblock follow-up edit: {next:?}"
    );
}

#[test]
fn locally_detected_size_mismatch_releases_queued_local_edit() {
    use arborsync_core::meta::FileMetadata;
    use arborsync_core::slave::Reply as SlaveReply;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let f = a.local("src").join("x");

    let bogus = FileMetadata::file(999, MTIME, 0o100644, hash_bytes(b"abc"));
    let sig_req = a.send(announce("src", P, bogus, None));
    let id = match &sig_req[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };

    fs::write(&f, b"local-draft").unwrap();
    assert!(
        a.note_local("src", LocalEvent::Changed(p(P)))
            .unwrap()
            .is_empty(),
        "local edit must be blocked while inbound transfer is active"
    );

    match a
        .apply_bulk(whole_header_id(id, "src", P, b"abc"), b"abc")
        .unwrap()
    {
        SlaveReply::Send(msgs) => assert!(matches!(
            &msgs[..],
            [ProtocolMessage::TransferResult(TransferResult {
                id: fid,
                checkout_id,
                path,
                outcome: TransferOutcome::Failed(TransferFailure::SizeMismatch { got: 3, want: 999 }),
            })] if *fid == id && checkout_id == "src" && path == &p(P)
        )),
        other => panic!("expected SizeMismatch TransferResult, got {other:?}"),
    }

    let announced = a.drain_hashes().unwrap();
    assert!(
        matches!(
            &announced[..],
            [ProtocolMessage::FileAnnounce { checkout_id, path, new, .. }]
                if checkout_id == "src" && path == &p(P) && new.content_hash() == hash_bytes(b"local-draft")
        ),
        "locally detected SizeMismatch must release and announce queued local edit: {announced:?}"
    );
}

#[test]
fn bogus_accept_or_reject_on_live_inbound_does_not_consume_inbound() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let f = a.local("src").join("x");

    let master_meta = file_meta(b"master-bytes");
    let sig_req = a.send(announce("src", P, master_meta.clone(), None));
    let id = match &sig_req[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };

    // Unexpected Accepted / Rejected for an active Inbound op must not consume it or mutate state.
    assert!(a.send(cas_accept(id, "src", P, Some(file_node(&master_meta)))).is_empty());
    assert!(a.send(cas_reject(id, "src", P, None)).is_empty());
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), None);

    // Local edit is still blocked while the live inbound transfer awaits bulk bytes.
    fs::write(&f, b"local-draft").unwrap();
    assert!(
        a.note_local("src", LocalEvent::Changed(p(P)))
            .unwrap()
            .is_empty()
    );

    // Delivering the real bulk payload still commits cleanly and sidecars the local draft.
    a.apply_bulk(whole_header_id(id, "src", P, b"master-bytes"), b"master-bytes")
        .unwrap();
    assert_eq!(fs::read(&f).unwrap(), b"master-bytes");
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(file_node(&master_meta)));
    assert_eq!(
        fs::read(conflict_sidecar_path(&a.local("src"), &p(P), &hash_bytes(b"local-draft")))
            .unwrap(),
        b"local-draft"
    );
}

#[test]
fn aborted_outbound_fulfill_invalidates_stale_transfer_result() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let f = a.local("src").join("x");

    fs::write(&f, b"v1-original").unwrap();
    let first = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let (id1, v1) = match &first[..] {
        [ProtocolMessage::FileAnnounce { transfer_id, new, .. }] => (*transfer_id, new.clone()),
        other => panic!("expected FileAnnounce for v1, got {other:?}"),
    };

    // File mutates on disk before fulfill; SignatureRequest aborts with MissingHash and releases id1.
    fs::write(&f, b"v2-mutated").unwrap();
    let abort_out = a.send(sig_req_id(id1, "src", P, v1.content_hash(), Vec::new()));
    assert!(matches!(
        &abort_out[..],
        [ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
            ..
        })] if *id == id1
    ));

    let v2_msgs = a.drain_hashes().unwrap();
    let (id2, v2) = match &v2_msgs[..] {
        [ProtocolMessage::FileAnnounce { transfer_id, new, .. }]
            if new.content_hash() == hash_bytes(b"v2-mutated") =>
        {
            (*transfer_id, new.clone())
        }
        other => panic!("expected FileAnnounce for v2, got {other:?}"),
    };
    assert_ne!(id1, id2);

    let v2_node = file_node(&v2);
    assert!(a.send(cas_accept(id2, "src", P, Some(v2_node))).is_empty());
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(v2_node));

    // A delayed Rejected(None) or Accepted(v1) for id1 must be ignored completely.
    assert!(a.send(cas_reject(id1, "src", P, None)).is_empty());
    assert!(a.send(cas_accept(id1, "src", P, Some(file_node(&v1)))).is_empty());
    assert_eq!(fs::read(&f).unwrap(), b"v2-mutated");
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(v2_node));
}

#[test]
fn master_changed_same_stat() {
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_both();
    let old = m.seed_file(ALICE, "src", P, b"abc");
    let _ = m.poll(ALICE);
    let _ = m.poll(BACKUP);

    let f = s.central_root().join("src/x");
    let t = filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
    fs::write(&f, b"xyz").unwrap();
    filetime::set_file_mtime(&f, t).unwrap();

    m.note_local(LocalEvent::Changed(p(P))).unwrap();
    let updated = m.meta(&p(P)).unwrap().expect("indexed row after same-stat write");
    assert_eq!(updated.content_hash(), hash_bytes(b"xyz"));
    assert_eq!(updated.size(), old.size());
    assert_eq!(updated.mtime_ns(), old.mtime_ns());

    for peer in [ALICE, BACKUP] {
        assert!(matches!(
            &m.poll(peer)[..],
            [ProtocolMessage::FileAnnounce { path, new, basis, .. }]
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"xyz")
                    && *basis == Some(file_node(&old))
        ));
    }
}

#[test]
fn slave_changed_same_stat() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"abc");
    let f = a.local("src").join("x");
    let t = filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
    fs::write(&f, b"xyz").unwrap();
    filetime::set_file_mtime(&f, t).unwrap();

    let out = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert!(!out.is_empty(), "same-stat write must not be treated as an echo");
    assert!(matches!(
        &out[..],
        [ProtocolMessage::FileAnnounce { checkout_id, path, new, basis, .. }]
            if checkout_id == "src"
                && path == &p(P)
                && new.content_hash() == hash_bytes(b"xyz")
                && new.size() == old.size()
                && new.mtime_ns() == old.mtime_ns()
                && *basis == Some(file_node(&old))
    ));
    assert_eq!(a.meta("src", &p(P)).unwrap().unwrap().content_hash(), hash_bytes(b"xyz"));
}

#[test]
fn metadata_event_still_reuses_cached_hash_while_unmodified_changed_echo_is_silent() {
    use std::os::unix::fs::PermissionsExt;

    // Master: Metadata reuses cached hash (0 HashNeeds) & fans out new mode;
    // unmodified Changed echo rehashes silently with 0 fanout;
    // Changed on a directory does not force-rehash untouched sibling files.
    {
        let s = SyncSandbox::new();
        let mut m = two_slave_master(&s, MemoryContent::new());
        m.sub_both();
        let old = m.seed_file(ALICE, "src", P, b"abc");
        let _ = m.poll(ALICE);
        let _ = m.poll(BACKUP);

        let f = s.central_root().join("src/x");
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
        let meta_plan = m.plan_local(LocalEvent::Metadata(p(P))).unwrap();
        assert!(meta_plan.hash.is_empty(), "master Metadata must reuse cached hash");
        let after_chmod = m.meta(&p(P)).unwrap().unwrap();
        assert_eq!(after_chmod.content_hash(), old.content_hash());
        assert_eq!(after_chmod.mode() & 0o777, 0o755);
        assert!(matches!(
            &m.poll(BACKUP)[..],
            [ProtocolMessage::FileAnnounce { path, new, .. }]
                if path == &p(P) && new.content_hash() == old.content_hash() && (new.mode() & 0o777) == 0o755
        ));
        let _ = m.poll(ALICE);

        // Unmodified Changed echo produces 0 fanout after full verified metadata comparison.
        let echo_plan = m.plan_local(LocalEvent::Changed(p(P))).unwrap();
        assert_eq!(echo_plan.hash.len(), 1, "master Changed must verify file bytes");
        let dones: Vec<_> = echo_plan.hash.into_iter().map(|n| { m.start_hashed(&n.key); n.run() }).collect();
        assert!(m.commit_hashed_batch(dones).unwrap().hash.is_empty());
        assert!(m.poll(ALICE).is_empty(), "unmodified master Changed echo must not fan out");
        assert!(m.poll(BACKUP).is_empty(), "unmodified master Changed echo must not fan out");

        // Changed on parent directory does not force-rehash untouched sibling file.
        let dir_plan = m.plan_local(LocalEvent::Changed(p("/src"))).unwrap();
        assert!(dir_plan.hash.is_empty(), "directory child scan must reuse cached hashes");
        assert!(m.poll(BACKUP).is_empty());
    }

    // Slave: Metadata reuses cached hash (0 HashNeeds) & emits FileAnnounce immediately;
    // unmodified Changed echo rehashes silently with 0 messages;
    // Changed on parent directory does not force-rehash untouched sibling file.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let old = a.seed_remote_file("src", P, b"abc");
        let f = a.local("src").join("x");
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();

        let meta_plan = a.plan_local("src", LocalEvent::Metadata(p(P))).unwrap();
        assert!(meta_plan.hash.is_empty(), "slave Metadata must reuse cached hash");
        let (chmod_id, chmod_meta) = match &meta_plan.send[..] {
            [ProtocolMessage::FileAnnounce { transfer_id, path, new, .. }]
                if path == &p(P) && new.content_hash() == old.content_hash() && (new.mode() & 0o777) == 0o755 =>
            {
                (*transfer_id, new.clone())
            }
            other => panic!("expected immediate FileAnnounce on slave Metadata, got {other:?}"),
        };
        assert!(a.send(cas_accept(chmod_id, "src", P, Some(file_node(&chmod_meta)))).is_empty());

        // Unmodified Changed echo produces 0 messages after verified rehash.
        assert!(
            a.note_local("src", LocalEvent::Changed(p(P))).unwrap().is_empty(),
            "unmodified slave Changed echo must be silent"
        );

        // Changed on parent directory does not force-rehash or re-announce untouched sibling file.
        let dir_plan = a.plan_local("src", LocalEvent::Changed(p("/src"))).unwrap();
        assert!(dir_plan.hash.is_empty(), "slave child scan must reuse cached hashes");
        assert!(
            !dir_plan.send.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p(P)
            )),
            "untouched sibling file must not re-announce: {:?}",
            dir_plan.send
        );
    }
}

#[test]
fn changed_wins_over_metadata_in_same_batch_and_during_inflight_hash() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Slave: both orders of [Changed, Metadata] in plan_local_batch force rehash and emit
    //    both the same-stat content edit and mode change without committing a stale cached hash.
    for (label, changed_first) in [("changed_then_metadata", true), ("metadata_then_changed", false)] {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let _old = a.seed_remote_file("src", P, b"abc");
        let f = a.local("src").join("x");
        let t = filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
        fs::write(&f, b"xyz").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
        filetime::set_file_mtime(&f, t).unwrap();

        let events = if changed_first {
            vec![LocalEvent::Changed(p(P)), LocalEvent::Metadata(p(P))]
        } else {
            vec![LocalEvent::Metadata(p(P)), LocalEvent::Changed(p(P))]
        };
        let plan = a.plan_local_batch("src", events).unwrap();
        assert!(plan.send.is_empty(), "{label}: must not announce stale cached hash");
        assert_eq!(plan.hash.len(), 1, "{label}: Changed must win and force rehash");
        let dones: Vec<_> = plan.hash.into_iter().map(|n| { a.start_hashed(&n.key); n.run() }).collect();
        let msgs = a.commit_hashed_batch(dones).unwrap();
        assert!(matches!(
            &msgs[..],
            [ProtocolMessage::FileAnnounce { path, new, .. }]
                if path == &p(P) && new.content_hash() == hash_bytes(b"xyz") && (new.mode() & 0o777) == 0o755
        ), "{label}: unexpected msgs {msgs:?}");
    }

    // 2. Master: both orders of [Changed, Metadata] in plan_local_batch force rehash.
    for (label, changed_first) in [("changed_then_metadata", true), ("metadata_then_changed", false)] {
        let s = SyncSandbox::new();
        let mut m = two_slave_master(&s, MemoryContent::new());
        m.sub_both();
        let _old = m.seed_file(ALICE, "src", P, b"abc");
        let _ = m.poll(ALICE);
        let _ = m.poll(BACKUP);

        let f = s.central_root().join("src/x");
        let t = filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
        fs::write(&f, b"xyz").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
        filetime::set_file_mtime(&f, t).unwrap();

        let events = if changed_first {
            vec![LocalEvent::Changed(p(P)), LocalEvent::Metadata(p(P))]
        } else {
            vec![LocalEvent::Metadata(p(P)), LocalEvent::Changed(p(P))]
        };
        let plan = m.plan_local_batch(events).unwrap();
        assert_eq!(plan.hash.len(), 1, "{label}: Changed must win on master");
        assert!(m.poll(BACKUP).is_empty(), "{label}: must not fan out stale cached hash");
        let dones: Vec<_> = plan.hash.into_iter().map(|n| { m.start_hashed(&n.key); n.run() }).collect();
        assert!(m.commit_hashed_batch(dones).unwrap().hash.is_empty());
        assert!(matches!(
            &m.poll(BACKUP)[..],
            [ProtocolMessage::FileAnnounce { path, new, .. }]
                if path == &p(P) && new.content_hash() == hash_bytes(b"xyz") && (new.mode() & 0o777) == 0o755
        ));
    }

    // 3. Master: Metadata arriving while a Changed hash is already in flight must not
    //    invalidate the in-flight hash by committing a stale cached hash.
    {
        let s = SyncSandbox::new();
        let mut m = two_slave_master(&s, MemoryContent::new());
        m.sub_both();
        let _old = m.seed_file(ALICE, "src", P, b"abc");
        let _ = m.poll(ALICE);
        let _ = m.poll(BACKUP);

        let f = s.central_root().join("src/x");
        let t = filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
        fs::write(&f, b"xyz").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
        filetime::set_file_mtime(&f, t).unwrap();

        let p1 = m.plan_local(LocalEvent::Changed(p(P))).unwrap();
        assert_eq!(p1.hash.len(), 1);
        let p2 = m.plan_local(LocalEvent::Metadata(p(P))).unwrap();
        assert!(m.poll(BACKUP).is_empty(), "Metadata during in-flight hash must not commit stale hash");
        assert_eq!(p2.hash.len(), 1);
        let mut all_dones: Vec<_> = p1.hash.into_iter().chain(p2.hash).map(|n| { m.start_hashed(&n.key); n.run() }).collect();
        // Even if the superseded first hash finishes before the second, the verified content+mode commits.
        assert!(m.commit_hashed_batch(all_dones.drain(..)).unwrap().hash.is_empty());
        assert!(matches!(
            &m.poll(BACKUP)[..],
            [ProtocolMessage::FileAnnounce { path, new, .. }]
                if path == &p(P) && new.content_hash() == hash_bytes(b"xyz") && (new.mode() & 0o777) == 0o755
        ));
    }
}

#[test]
fn master_large_independent_pending_batch_scales_linearly() {
    use std::time::{Duration, Instant};

    use arborsync_core::master::{ApplyBulkPlan, Reply as MasterReply};
    use arborsync_core::protocol::TransferId;

    fn run_batch(count: usize) -> Duration {
        let s = SyncSandbox::new();
        let mut m = alice_master(&s, MemoryContent::new());
        m.sub_alice();

        let msgs: Vec<ProtocolMessage> = (0..count)
            .map(|i| {
                let body = format!("payload-{i}");
                ProtocolMessage::FileAnnounce {
                    transfer_id: TransferId((i as u64) + 1),
                    checkout_id: "src".into(),
                    path: p(&format!("/src/dir_{:02}/file_{:04}.txt", i / 100, i)),
                    new: file_meta(body.as_bytes()),
                    basis: None,
                }
            })
            .collect();

        let start = Instant::now();
        for msg in msgs {
            let reply = m.handle(ALICE, msg).unwrap();
            assert!(
                matches!(reply, MasterReply::Send(ProtocolMessage::SignatureRequest { .. })),
                "expected SignatureRequest, got {reply:?}"
            );
        }
        let elapsed = start.elapsed();

        let status = m.take_status();
        assert_eq!(status.slaves.len(), 1);
        assert_eq!(status.slaves[0].queues.pending, count);
        assert_eq!(status.queues.pending, count);
        elapsed
    }

    // Warm up allocator / redb paths so the 1,000 vs 4,000 ratio reflects steady-state scaling.
    let _ = run_batch(100);
    let t_1000 = run_batch(1_000);
    let t_4000 = run_batch(4_000);
    let ratio = t_4000.as_secs_f64() / t_1000.as_secs_f64().max(1e-9);
    eprintln!(
        "master pending batch scaling: n=1000 {t_1000:?}, n=4000 {t_4000:?}, ratio={ratio:.2}x"
    );
    assert!(
        t_4000 < Duration::from_secs(5),
        "4,000 simultaneous pending announces took too long: {t_4000:?}"
    );
    assert!(
        ratio < 9.0,
        "expected linear O(N) scaling (ratio ~4x, well below 16x quadratic): 1000={t_1000:?}, 4000={t_4000:?}, ratio={ratio:.2}x"
    );

    // Replacing a pending announce at the same (peer, checkout_id, path) drops the prior
    // pending transfer (and any active_bulks entry) without disturbing other peers or checkouts.
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.sub_backup(&[("bak", "/"), ("bak_src", "/src")]);

    let announce_id = |tid: u64, ck: &str, path: &str, body: &[u8]| ProtocolMessage::FileAnnounce {
        transfer_id: TransferId(tid),
        checkout_id: ck.into(),
        path: p(path),
        new: file_meta(body),
        basis: None,
    };

    let (id_a1, _, _) = m.expect_sig_req(ALICE, announce_id(101, "src", "/src/overlap.txt", b"alice-v1"));
    let (id_b1, _, _) = m.expect_sig_req(BACKUP, announce_id(201, "bak", "/src/overlap.txt", b"backup-bak"));
    let (id_b2, _, _) = m.expect_sig_req(BACKUP, announce_id(202, "bak_src", "/src/overlap.txt", b"backup-src"));

    // Start reconstructing ALICE's id_a1 so it is also present in active_bulks.
    let ApplyBulkPlan::Reconstruct(stale_job) = m
        .prepare_apply_bulk(
            ALICE,
            whole_header_id(id_a1, "src", "/src/overlap.txt", b"alice-v1"),
        )
        .unwrap()
    else {
        panic!("expected Reconstruct for id_a1");
    };

    // ALICE announces v2 at the same (peer, checkout_id, path); id_a1 must be dropped in O(1).
    let (id_a2, _, _) = m.expect_sig_req(ALICE, announce_id(102, "src", "/src/overlap.txt", b"alice-v2"));
    assert_ne!(id_a1, id_a2);

    // Stale reconstruction for id_a1 must fail with UnknownTransfer and not commit v1.
    let mut stage = stale_job.open_stage().unwrap();
    std::io::Write::write_all(&mut stage, b"alice-v1").unwrap();
    let stale_outcome = stale_job.complete_whole(stage);
    assert!(matches!(
        m.finish_apply_bulk(ALICE, stale_outcome).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
            ..
        })) if id == id_a1
    ));
    assert_eq!(m.meta(&p("/src/overlap.txt")).unwrap(), None);

    // Both BACKUP checkouts sharing the exact same path remain pending and intact.
    let status = m.take_status();
    let alice_pending = status
        .slaves
        .iter()
        .find(|p| p.slave_id == "dev-alice")
        .unwrap()
        .queues
        .pending;
    let backup_pending = status
        .slaves
        .iter()
        .find(|p| p.slave_id == "backup-1")
        .unwrap()
        .queues
        .pending;
    assert_eq!(alice_pending, 1);
    assert_eq!(backup_pending, 2);

    let ApplyBulkPlan::Reconstruct(job_b1) = m
        .prepare_apply_bulk(
            BACKUP,
            whole_header_id(id_b1, "bak", "/src/overlap.txt", b"backup-bak"),
        )
        .unwrap()
    else {
        panic!("expected Reconstruct for job_b1");
    };
    let job_b1_id = job_b1.job_id();
    drop(job_b1);
    m.cancel_apply_job(&(BACKUP, id_b1), job_b1_id);
    let ApplyBulkPlan::Reconstruct(job_b2) = m
        .prepare_apply_bulk(
            BACKUP,
            whole_header_id(id_b2, "bak_src", "/src/overlap.txt", b"backup-src"),
        )
        .unwrap()
    else {
        panic!("expected Reconstruct for job_b2");
    };
    let job_b2_id = job_b2.job_id();
    drop(job_b2);
    m.cancel_apply_job(&(BACKUP, id_b2), job_b2_id);

    // Replacing BACKUP's "bak" slot leaves BACKUP's "bak_src" slot untouched.
    let (id_b1_v2, _, _) = m.expect_sig_req(
        BACKUP,
        announce_id(203, "bak", "/src/overlap.txt", b"backup-bak-v2"),
    );
    assert_ne!(id_b1, id_b1_v2);
    assert!(matches!(
        m.apply_bulk(
            BACKUP,
            whole_header_id(id_b1, "bak", "/src/overlap.txt", b"backup-bak"),
            b"backup-bak",
        )
        .unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
            ..
        })) if id == id_b1
    ));
    let ApplyBulkPlan::Reconstruct(job_b2_again) = m
        .prepare_apply_bulk(
            BACKUP,
            whole_header_id(id_b2, "bak_src", "/src/overlap.txt", b"backup-src"),
        )
        .unwrap()
    else {
        panic!("expected Reconstruct for job_b2_again");
    };
    let job_b2_again_id = job_b2_again.job_id();
    drop(job_b2_again);
    m.cancel_apply_job(&(BACKUP, id_b2), job_b2_again_id);

    // ALICE's replacement id_a2 commits cleanly.
    assert!(matches!(
        m.apply_bulk(
            ALICE,
            whole_header_id(id_a2, "src", "/src/overlap.txt", b"alice-v2"),
            b"alice-v2",
        )
        .unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Accepted(_),
            ..
        })) if id == id_a2
    ));
    assert_eq!(
        fs::read(s.central_root().join("src/overlap.txt")).unwrap(),
        b"alice-v2"
    );
}

fn find_bytes_under(dir: &std::path::Path, needle: &[u8]) -> Vec<std::path::PathBuf> {
    let mut hits = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(md) = fs::symlink_metadata(&path) else {
                continue;
            };
            if md.file_type().is_dir() {
                stack.push(path);
            } else if md.file_type().is_file() && fs::read(&path).ok().as_deref() == Some(needle) {
                hits.push(path);
            }
        }
    }
    hits
}

#[test]
fn crash_after_delete_commit_before_detach() {
    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    {
        let (_store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_alice();
        let meta = m.seed_file(ALICE, "src", P, b"v1");
        m.expect_cas_accept(ALICE, delete_msg("src", P, file_node(&meta)));
    }
    // Simulate a crash between redb delete commit and `.record` detach using the
    // exact legacy v1 DisplacedRecord format.
    let displaced = s.central_root().join(".arborsync-tmp/displaced");
    fs::create_dir_all(&displaced).unwrap();
    fs::write(displaced.join("disp-test.entry"), b"v1").unwrap();
    let rec = bincode::serde::encode_to_vec(
        (1u8, "disp-test.entry", p(P), None::<u32>, None::<(u64, u64)>, 1u32),
        bincode::config::standard(),
    )
    .unwrap();
    fs::write(displaced.join("disp-test.record"), rec).unwrap();

    let (_store, m) = open_persistent_master(&s, &cfg_path);
    assert!(
        !s.central_root().join("src/x").exists(),
        "committed deletion must NOT be resurrected on restart"
    );
    assert_eq!(m.meta(&p(P)).unwrap(), None);
    assert!(!s.central_root().join(".arborsync-tmp").exists());
}

#[test]
fn crash_post_swap_pre_validation() {
    use std::os::unix::fs::MetadataExt;

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    {
        let (_store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_alice();
        m.seed_file(ALICE, "src", P, b"v1");
    }
    let live = s.central_root().join("src/x");
    fs::write(&live, b"incoming").unwrap();
    let md = fs::symlink_metadata(&live).unwrap();
    let displaced = s.central_root().join(".arborsync-tmp/displaced");
    fs::create_dir_all(&displaced).unwrap();
    fs::write(displaced.join("disp-swap.entry"), b"concurrent edit").unwrap();
    let rec = bincode::serde::encode_to_vec(
        (
            1u8,
            "disp-swap.entry",
            p(P),
            None::<u32>,
            Some((md.dev(), md.ino())),
            1u32,
        ),
        bincode::config::standard(),
    )
    .unwrap();
    fs::write(displaced.join("disp-swap.record"), rec).unwrap();

    let (_store, _m) = open_persistent_master(&s, &cfg_path);
    let hits = find_bytes_under(&s.central_root(), b"concurrent edit");
    assert!(
        !hits.is_empty(),
        "post-swap pre-validation crash recovery must NEVER discard unvalidated central edit"
    );
}

#[test]
fn v2_committed_delete_crash_reclaims_without_resurrection_and_prunes_mutation_id() {
    use arborsync_core::MutationId;

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let mid = MutationId::random();
    {
        let (store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_alice();
        let meta = m.seed_file(ALICE, "src", P, b"v1");
        m.expect_cas_accept(ALICE, delete_msg("src", P, file_node(&meta)));
        assert!(
            store.list_committed_mutations().unwrap().is_empty(),
            "COMMITTED_MUTATIONS should be empty at rest after normal delete"
        );
        // Simulate crash right after redb committed index removal + `mid`, before `.record` removal.
        store
            .write_batch(|batch| batch.put_committed_mutation(mid))
            .unwrap();
        plant_master_displaced_v2(
            &s.central_root(),
            "disp-del-committed",
            mid,
            "disp-del-committed.entry",
            b"v1",
            p(P),
            None,
            None,
            Some(meta),
        );
    }

    let (store, m) = open_persistent_master(&s, &cfg_path);
    assert!(
        !s.central_root().join("src/x").exists(),
        "v2 committed deletion must not be resurrected"
    );
    assert_eq!(m.meta(&p(P)).unwrap(), None);
    assert!(!s.central_root().join(".arborsync-tmp").exists());
    assert!(
        store.list_committed_mutations().unwrap().is_empty(),
        "committed mutation id must be pruned once reclaimed"
    );
}

#[test]
fn v2_uncommitted_delete_crash_restores_file_cleanly() {
    use arborsync_core::MutationId;

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    {
        let (_store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_alice();
        let meta = m.seed_file(ALICE, "src", P, b"keep-me");
        // Simulate crash after moving `src/x` to displaced/ and BEFORE redb commits.
        fs::remove_file(s.central_root().join("src/x")).unwrap();
        plant_master_displaced_v2(
            &s.central_root(),
            "disp-del-uncommitted",
            MutationId::random(),
            "disp-del-uncommitted.entry",
            b"keep-me",
            p(P),
            None,
            None,
            Some(meta),
        );
    }

    let (store, m) = open_persistent_master(&s, &cfg_path);
    assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), b"keep-me");
    assert_eq!(
        m.meta(&p(P)).unwrap().unwrap().content_hash(),
        hash_bytes(b"keep-me")
    );
    assert!(!s.central_root().join(".arborsync-tmp").exists());
    assert!(store.list_committed_mutations().unwrap().is_empty());
}

#[test]
fn v2_post_swap_pre_validation_crash_restores_concurrent_edit_to_target() {
    use std::os::unix::fs::MetadataExt;

    use arborsync_core::MutationId;

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    {
        let (_store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_alice();
        let v1_meta = m.seed_file(ALICE, "src", P, b"v1");
        let live = s.central_root().join("src/x");
        fs::write(&live, b"incoming").unwrap();
        let md = fs::symlink_metadata(&live).unwrap();
        let incoming_meta = arborsync_core::meta::observe_path(&live)
            .unwrap()
            .into_present()
            .unwrap()
            .into_inner();
        plant_master_displaced_v2(
            &s.central_root(),
            "disp-swap-uncommitted",
            MutationId::random(),
            "disp-swap-uncommitted.entry",
            b"concurrent edit",
            p(P),
            Some((md.dev(), md.ino())),
            Some(incoming_meta),
            Some(v1_meta),
        );
    }

    let (store, m) = open_persistent_master(&s, &cfg_path);
    assert_eq!(
        fs::read(s.central_root().join("src/x")).unwrap(),
        b"concurrent edit"
    );
    assert_eq!(
        m.meta(&p(P)).unwrap().unwrap().content_hash(),
        hash_bytes(b"concurrent edit")
    );
    assert!(!s.central_root().join(".arborsync-tmp").exists());
    assert!(store.list_committed_mutations().unwrap().is_empty());
}

#[test]
fn v2_post_swap_crash_with_post_crash_target_edit_retains_both_versions() {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    use arborsync_core::MutationId;

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let displaced_entry = {
        let (_store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_alice();
        let v1_meta = m.seed_file(ALICE, "src", P, b"v1");
        let live = s.central_root().join("src/x");
        fs::write(&live, b"incoming").unwrap();
        let md_before = fs::symlink_metadata(&live).unwrap();
        let incoming_meta = arborsync_core::meta::observe_path(&live)
            .unwrap()
            .into_present()
            .unwrap()
            .into_inner();
        let entry_path = plant_master_displaced_v2(
            &s.central_root(),
            "disp-swap-modified",
            MutationId::random(),
            "disp-swap-modified.entry",
            b"concurrent edit",
            p(P),
            Some((md_before.dev(), md_before.ino())),
            Some(incoming_meta),
            Some(v1_meta),
        );
        // External writer modifies `src/x` IN PLACE after the crash (keeping the exact `(dev, ino)`!).
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&live)
                .unwrap();
            f.write_all(b"post-crash-edit").unwrap();
            f.sync_all().unwrap();
        }
        let md_after = fs::symlink_metadata(&live).unwrap();
        assert_eq!(
            (md_before.dev(), md_before.ino()),
            (md_after.dev(), md_after.ino())
        );
        entry_path
    };

    let (_store, m) = open_persistent_master(&s, &cfg_path);
    assert_eq!(
        fs::read(s.central_root().join("src/x")).unwrap(),
        b"post-crash-edit"
    );
    assert_eq!(
        m.meta(&p(P)).unwrap().unwrap().content_hash(),
        hash_bytes(b"post-crash-edit")
    );
    assert!(
        !displaced_entry.exists() && !s.central_root().join(".arborsync-tmp/displaced").exists(),
        "resolved displaced record must be moved out of Bucket B (displaced/) into Bucket C (retained/)"
    );
    let retained_entry = s
        .central_root()
        .join(".arborsync-tmp/retained/disp-swap-modified.entry");
    assert!(
        retained_entry.exists(),
        "displaced concurrent edit must be durably quarantined in retained/ when target was modified after crash"
    );
    assert_eq!(fs::read(&retained_entry).unwrap(), b"concurrent edit");
}

#[test]
fn second_crash_during_restore_preserves_edit() {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    use arborsync_core::MutationId;

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    {
        let (_store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_alice();
        let v1_meta = m.seed_file(ALICE, "src", P, b"v1");

        // Simulate a second crash right after startup recovery's restore swap moved
        // the previously-live (post-crash edited!) `staged_ino` back into `displaced/`
        // and put `b"concurrent edit"` at `src/x`:
        // - `displaced/disp-second-crash.entry` has `(dev, ino) == staged_ino`
        //   BUT contains `b"another edit"` != `staged_meta` (`b"incoming"`).
        // - `src/x` holds `b"concurrent edit"`.
        let displaced = s.central_root().join(".arborsync-tmp/displaced");
        fs::create_dir_all(&displaced).unwrap();
        let entry_path = displaced.join("disp-second-crash.entry");
        fs::write(&entry_path, b"incoming").unwrap();
        let md_before = fs::symlink_metadata(&entry_path).unwrap();
        let incoming_meta = arborsync_core::meta::observe_path(&entry_path)
            .unwrap()
            .into_present()
            .unwrap()
            .into_inner();
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&entry_path)
                .unwrap();
            f.write_all(b"another edit").unwrap();
            f.sync_all().unwrap();
        }
        let md_after = fs::symlink_metadata(&entry_path).unwrap();
        assert_eq!(
            (md_before.dev(), md_before.ino()),
            (md_after.dev(), md_after.ino())
        );

        let live = s.central_root().join("src/x");
        fs::write(&live, b"concurrent edit").unwrap();
        plant_master_displaced_v2(
            &s.central_root(),
            "disp-second-crash",
            MutationId::random(),
            "disp-second-crash.entry",
            b"another edit",
            p(P),
            Some((md_before.dev(), md_before.ino())),
            Some(incoming_meta),
            Some(v1_meta),
        );
        // Verify plant_master_displaced_v2 kept the exact same inode.
        let md_planted = fs::symlink_metadata(&entry_path).unwrap();
        assert_eq!(
            (md_before.dev(), md_before.ino()),
            (md_planted.dev(), md_planted.ino())
        );
    }

    // Recovery MUST NOT delete `b"another edit"` based on `(dev, ino) == staged_ino` alone:
    // content verification fails (`b"another edit"` != `b"incoming"`), so `src/x` stays
    // `b"concurrent edit"` and `b"another edit"` is quarantined into `.arborsync-tmp/retained/`.
    {
        let (_store, m) = open_persistent_master(&s, &cfg_path);
        assert_eq!(
            fs::read(s.central_root().join("src/x")).unwrap(),
            b"concurrent edit"
        );
        assert_eq!(
            m.meta(&p(P)).unwrap().unwrap().content_hash(),
            hash_bytes(b"concurrent edit")
        );
        assert!(
            !s.central_root().join(".arborsync-tmp/displaced").exists(),
            "displaced/ must be clean after quarantine"
        );
        let retained_hits = find_bytes_under(
            &s.central_root().join(".arborsync-tmp/retained"),
            b"another edit",
        );
        assert!(
            !retained_hits.is_empty(),
            "second crash during restore MUST preserve `b\"another edit\"` in retained/"
        );
    }

    // A subsequent restart keeps BOTH versions intact.
    let (_store, m) = open_persistent_master(&s, &cfg_path);
    assert_eq!(
        fs::read(s.central_root().join("src/x")).unwrap(),
        b"concurrent edit"
    );
    assert_eq!(
        m.meta(&p(P)).unwrap().unwrap().content_hash(),
        hash_bytes(b"concurrent edit")
    );
    let retained_hits = find_bytes_under(
        &s.central_root().join(".arborsync-tmp/retained"),
        b"another edit",
    );
    assert!(!retained_hits.is_empty());
}

#[test]
fn retained_conflict_does_not_resurrect_subsequent_delete() {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    use arborsync_core::MutationId;

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    {
        let (_store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_alice();
        let v1_meta = m.seed_file(ALICE, "src", P, b"v1");

        let live = s.central_root().join("src/x");
        fs::write(&live, b"incoming").unwrap();
        let md_before = fs::symlink_metadata(&live).unwrap();
        let incoming_meta = arborsync_core::meta::observe_path(&live)
            .unwrap()
            .into_present()
            .unwrap()
            .into_inner();
        plant_master_displaced_v2(
            &s.central_root(),
            "disp-retain-no-resurrect",
            MutationId::random(),
            "disp-retain-no-resurrect.entry",
            b"concurrent edit",
            p(P),
            Some((md_before.dev(), md_before.ino())),
            Some(incoming_meta),
            Some(v1_meta),
        );
        // External writer edits `src/x` in place after crash (`b"another edit"` != `b"incoming"`).
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&live)
                .unwrap();
            f.write_all(b"another edit").unwrap();
            f.sync_all().unwrap();
        }
        let md_after = fs::symlink_metadata(&live).unwrap();
        assert_eq!(
            (md_before.dev(), md_before.ino()),
            (md_after.dev(), md_after.ino())
        );
    }

    // Restart #1: `b"concurrent edit"` is quarantined into `.arborsync-tmp/retained/`,
    // `displaced/` becomes clean, and Alice subsequently performs a valid CAS delete of `/src/x`.
    {
        let (_store, mut m) = open_persistent_master(&s, &cfg_path);
        assert_eq!(
            fs::read(s.central_root().join("src/x")).unwrap(),
            b"another edit"
        );
        assert!(
            !s.central_root().join(".arborsync-tmp/displaced").exists(),
            "displaced/ must be cleared once conflict is quarantined into retained/"
        );
        assert!(
            !find_bytes_under(
                &s.central_root().join(".arborsync-tmp/retained"),
                b"concurrent edit",
            )
            .is_empty(),
            "displaced conflict must be quarantined in retained/"
        );

        m.sub_alice();
        let cur_meta = m.meta(&p(P)).unwrap().expect("/src/x should be indexed");
        assert_eq!(cur_meta.content_hash(), hash_bytes(b"another edit"));
        m.expect_cas_accept(ALICE, delete_msg("src", P, file_node(&cur_meta)));
        assert!(!s.central_root().join("src/x").exists());
        assert_eq!(m.meta(&p(P)).unwrap(), None);
    }

    // Restart #2: `/src/x` MUST stay deleted (NEVER resurrected from the retained conflict),
    // while `b"concurrent edit"` remains safely preserved in `.arborsync-tmp/retained/`.
    let (_store, m) = open_persistent_master(&s, &cfg_path);
    assert!(
        !s.central_root().join("src/x").exists(),
        "retained conflict MUST NEVER resurrect a subsequently deleted file"
    );
    assert_eq!(m.meta(&p(P)).unwrap(), None);
    let retained_hits = find_bytes_under(
        &s.central_root().join(".arborsync-tmp/retained"),
        b"concurrent edit",
    );
    assert!(
        !retained_hits.is_empty(),
        "quarantined conflict in retained/ must remain preserved across restarts"
    );
}

#[test]
fn v2_slave_committed_and_uncommitted_crash_recovery() {
    use arborsync_core::{LoadedSlave, MutationId, RedbStorage, slave::Slave};

    let s = SyncSandbox::new();
    let local_src = s.path().join("alice-src");
    fs::create_dir_all(&local_src).unwrap();
    let cfg_path = s.write_slave_checkouts("dev-alice", &[("src", "/src", &local_src)]);
    let db_path = s.slave_db("dev-alice");

    let committed_mid = MutationId::random();
    let uncommitted_mid = MutationId::random();
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), store.clone()).unwrap();
        let v0 = file_meta(b"v0-clean");
        let _ = slave.handle(announce("src", P, v0.clone(), None)).unwrap();
        // Verify normal commit leaves COMMITTED_MUTATIONS empty at rest.
        assert!(store.list_committed_mutations().unwrap().is_empty());

        // 1. Committed fast-forward displacement: conflict decision already ran before redb commit,
        //    so startup MUST reclaim without writing a spurious conflict sidecar and prune `committed_mid`.
        store
            .write_batch(|batch| batch.put_committed_mutation(committed_mid))
            .unwrap();
        plant_slave_displaced_v2(
            &local_src,
            "disp-slave-committed",
            committed_mid,
            "disp-slave-committed.entry",
            b"already-clean-fast-forward",
            p("/x"),
            p(P),
        );

        // 2. Uncommitted displacement: crash before redb commit -> MUST rescue to `.arborsync-conflicts/`.
        plant_slave_displaced_v2(
            &local_src,
            "disp-slave-uncommitted",
            uncommitted_mid,
            "disp-slave-uncommitted.entry",
            b"unsynced-local-bytes",
            p("/y"),
            p("/src/y"),
        );
    }

    let store = RedbStorage::open(&db_path).unwrap();
    let _slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), store.clone()).unwrap();
    assert!(!local_src.join(".arborsync-tmp").exists());
    assert!(
        store.list_committed_mutations().unwrap().is_empty(),
        "slave committed mutation id must be pruned after startup reclaim"
    );

    let spurious_sidecar =
        conflict_sidecar_path(&local_src, &p(P), &hash_bytes(b"already-clean-fast-forward"));
    assert!(
        !spurious_sidecar.exists(),
        "committed slave mutation must NOT create a spurious conflict sidecar"
    );

    let rescued_sidecar = conflict_sidecar_path(
        &local_src,
        &p("/src/y"),
        &hash_bytes(b"unsynced-local-bytes"),
    );
    assert_eq!(fs::read(&rescued_sidecar).unwrap(), b"unsynced-local-bytes");
}

#[test]
fn change_during_seal() {
    use std::io::Write;
    use std::time::{Duration, Instant};

    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::Reply as MasterReply;
    use arborsync_core::recovery::RecoveryPhaseView;
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let large = s.central_root().join("src/sub/large");
    fs::create_dir_all(large.parent().unwrap()).unwrap();
    {
        let mut f = fs::File::create(&large).unwrap();
        let chunk = vec![0x5Au8; 1024 * 1024];
        for _ in 0..128 {
            f.write_all(&chunk).unwrap();
        }
        f.sync_all().unwrap();
    }

    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let epoch_id = start_armed_src_recovery(&mut m, "/src", "rec-sealtou1");
    let root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);

    let late = s.central_root().join("src/late");
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        fs::write(&late, b"late-concurrent-write").unwrap();
        Instant::now()
    });

    let ack = m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap();
    let end = Instant::now();
    let edited = writer.join().unwrap();

    assert!(
        edited < end,
        "concurrent write must happen before RecoveryRootReport finishes (edited={edited:?}, end={end:?})"
    );
    assert!(
        !matches!(
            ack,
            MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. })
        ),
        "recovery MUST NOT seal when /src/late appears during verification: {ack:?}"
    );
    assert_ne!(m.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);
}

#[test]
fn off_actor_verify_seal_invalidated_by_concurrent_watcher_and_preserves_unrelated_prefix() {
    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::{MasterStep, Reply as MasterReply};
    use arborsync_core::recovery::{RecoveryPhaseView, WireRecoveryKind};
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.sub_backup(&[("bak", "/"), ("other", "/other")]);
    m.seed_file(ALICE, "src", "/src/keep.txt", b"v1");
    let _ = m.poll(ALICE);
    let _ = m.poll(BACKUP);

    // Part 1: Start recovery on `/src`, obtain off-actor `VerifyRecoverySeal(job)`.
    // Concurrent writes on unrelated `/other` (both remote and local watcher) must
    // complete without holding up or invalidating `/src`'s seal.
    let epoch1 = start_armed_src_recovery(&mut m, "/src", "rec-offact01");
    let _ = m.poll(BACKUP);
    let root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);

    let MasterStep::VerifyRecoverySeal(job1) = m
        .step_session(
            None,
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id: epoch1,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    else {
        panic!("expected MasterStep::VerifyRecoverySeal for active recovery seal");
    };
    assert_eq!(job1.prefix(), &p("/src"));

    // While `job1` is off-actor, perform steady-state remote and local writes under `/other`.
    m.seed_file(BACKUP, "other", "/other/ok.txt", b"unrelated-remote");
    assert_eq!(
        fs::read(s.central_root().join("other/ok.txt")).unwrap(),
        b"unrelated-remote"
    );
    assert_eq!(
        m.meta(&p("/other/ok.txt")).unwrap().unwrap().content_hash(),
        hash_bytes(b"unrelated-remote")
    );

    s.tree(&s.central_root())
        .file("other/local.txt", b"unrelated-local");
    m.note_local(LocalEvent::Changed(p("/other/local.txt")))
        .unwrap();
    assert_eq!(
        m.meta(&p("/other/local.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"unrelated-local")
    );

    let outcome1 = job1.run().unwrap();
    assert!(!outcome1.concurrent_change());
    assert!(!outcome1.saw_unverifiable());

    let reply1 = m.finish_verify_recovery_seal(outcome1).unwrap();
    assert!(
        matches!(
            reply1,
            MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. })
        ),
        "unrelated /other writes must not invalidate /src seal, got {reply1:?}"
    );
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    let backup_msgs = m.poll(BACKUP);
    assert!(
        backup_msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::RecoveryState { entries }
                if entries.iter().any(|e| {
                    e.prefix == p("/src")
                        && e.epoch_id == epoch1
                        && matches!(e.kind, WireRecoveryKind::Sealed { .. })
                })
        )),
        "expected Sealed RecoveryState fanout to BACKUP, got {backup_msgs:?}"
    );

    // Part 2: Start another recovery on `/src`, obtain `VerifyRecoverySeal(job2)`,
    // run `job2.run()` cleanly off-actor, THEN deliver a watcher event under `/src`
    // (which is suppressed during active recovery!) BEFORE calling
    // `finish_verify_recovery_seal`. The per-prefix change generation must invalidate
    // the seal and keep recovery in `Syncing`.
    let epoch2 = start_armed_src_recovery(&mut m, "/src", "rec-offact02");
    let _ = m.poll(BACKUP);

    let MasterStep::VerifyRecoverySeal(job2) = m
        .step_session(
            None,
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id: epoch2,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    else {
        panic!("expected MasterStep::VerifyRecoverySeal for second recovery");
    };

    let outcome2 = job2.run().unwrap();
    assert!(!outcome2.concurrent_change());
    assert!(!outcome2.saw_unverifiable());

    // Watcher reports a change under recovering `/src`; watcher indexing is suppressed,
    // yet `/src`'s central change generation MUST advance and invalidate `outcome2`.
    let plan = m
        .plan_local(LocalEvent::Changed(p("/src/watched.txt")))
        .unwrap();
    assert!(
        plan.hash.is_empty(),
        "watcher processing under recovering /src must remain suppressed"
    );

    let reply2 = m.finish_verify_recovery_seal(outcome2).unwrap();
    assert!(
        matches!(
            reply2,
            MasterReply::Send(ProtocolMessage::RootAck { matched: false, .. })
        ),
        "concurrent watcher event under /src must invalidate off-actor seal, got {reply2:?}"
    );
    assert_ne!(m.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);

    // A subsequent clean report (with no intervening change) seals `epoch2`.
    let reply3 = m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id: epoch2,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap();
    assert!(
        matches!(
            reply3,
            MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. })
        ),
        "clean retry after watcher invalidation should seal, got {reply3:?}"
    );
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
}

#[test]
fn master_ignores_mismatched_failure() {
    use arborsync_core::master::Reply as MasterReply;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();

    let body = b"real-upload-bytes";
    let (id, _, _) = m.expect_sig_req(ALICE, announce("src", P, file_meta(body), None));

    // Deliver a TransferResult(Failed(MissingHash)) with matching id but mismatched path.
    let quiet = m
        .handle(
            ALICE,
            ProtocolMessage::TransferResult(TransferResult {
                id,
                checkout_id: "src".into(),
                path: p("/src/other"),
                outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
            }),
        )
        .unwrap();
    assert!(matches!(quiet, MasterReply::Quiet));

    // The live pending transfer for /src/x must survive and commit cleanly.
    let reply = m
        .apply_bulk(ALICE, whole_header_id(id, "src", P, body), body)
        .unwrap();
    assert!(
        matches!(
            &reply,
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                checkout_id,
                path,
                outcome: TransferOutcome::Accepted(_),
                ..
            })) if checkout_id == "src" && path == &p(P)
        ),
        "expected Accepted for /src/x after mismatched failure, got {reply:?}"
    );
    assert!(s.central_exists("src/x"));
    assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), body);
}

#[test]
fn master_ignores_mismatched_checkout_and_disallowed_outcomes_on_pending_upload() {
    use std::io::Write;
    use std::time::{Duration, Instant};

    use arborsync_core::master::{ApplyBulkPlan, Reply as MasterReply};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();

    let alice_pending = |m: &mut TestMaster| {
        m.take_status()
            .slaves
            .into_iter()
            .find(|peer| peer.slave_id == "dev-alice")
            .unwrap()
            .queues
            .pending
    };

    let body1 = b"pending-upload-v1";
    let (id1, _, _) = m.expect_sig_req(ALICE, announce("src", P, file_meta(body1), None));
    assert_eq!(alice_pending(&mut m), 1);

    let deliver_bogus = |m: &mut TestMaster, id| {
        for result in [
            TransferResult {
                id,
                checkout_id: "bak".into(),
                path: p(P),
                outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
            },
            TransferResult {
                id,
                checkout_id: "src".into(),
                path: p("/src/other"),
                outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
            },
            TransferResult {
                id,
                checkout_id: "src".into(),
                path: p(P),
                outcome: TransferOutcome::Accepted(None),
            },
            TransferResult {
                id,
                checkout_id: "src".into(),
                path: p(P),
                outcome: TransferOutcome::Rejected(None),
            },
        ] {
            let reply = m
                .handle(ALICE, ProtocolMessage::TransferResult(result))
                .unwrap();
            assert!(matches!(reply, MasterReply::Quiet));
        }
    };

    // 1. Before `prepare_apply_bulk`: mismatched checkout/path and Accepted/Rejected
    //    must leave `pending` completely untouched.
    deliver_bogus(&mut m, id1);
    assert_eq!(alice_pending(&mut m), 1);

    // Mismatched BulkHeader (same TransferId & want_hash, wrong path) must not match pending.
    let bad_hdr = whole_header_id(id1, "src", "/src/other", body1);
    assert!(matches!(
        m.prepare_apply_bulk(ALICE, bad_hdr).unwrap(),
        ApplyBulkPlan::Done(MasterReply::Send(ProtocolMessage::TransferResult(
            TransferResult {
                outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                ..
            }
        )))
    ));
    assert_eq!(alice_pending(&mut m), 1);

    // 2. Enter `active_bulks` via `prepare_apply_bulk`, then repeat all bogus TransferResults.
    let ApplyBulkPlan::Reconstruct(job1) = m
        .prepare_apply_bulk(ALICE, whole_header_id(id1, "src", P, body1))
        .unwrap()
    else {
        panic!("expected Reconstruct for live pending upload");
    };
    let future = Instant::now() + Duration::from_secs(60);
    assert!(
        m.reask_idle(ALICE, future).is_empty(),
        "in-flight active bulk must suppress idle re-ask"
    );

    deliver_bogus(&mut m, id1);
    assert_eq!(alice_pending(&mut m), 1);
    assert!(
        m.reask_idle(ALICE, future).is_empty(),
        "bogus TransferResults must not evict entry from active_bulks"
    );

    // Real bulk finishes and commits cleanly.
    let mut stage1 = job1.open_stage().unwrap();
    stage1.write_all(body1).unwrap();
    let outcome1 = job1.complete_whole(stage1);
    let reply1 = m.finish_apply_bulk(ALICE, outcome1).unwrap();
    assert!(
        matches!(
            &reply1,
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                checkout_id,
                path,
                outcome: TransferOutcome::Accepted(_),
                ..
            })) if checkout_id == "src" && path == &p(P)
        ),
        "expected Accepted after bogus results during active bulk, got {reply1:?}"
    );
    assert_eq!(alice_pending(&mut m), 0);
    assert!(s.central_exists("src/x"));
    assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), body1);

    // 3. Start a second transfer, enter `active_bulks`, and deliver a matching `Failed(MissingHash)`:
    //    this MUST settle and remove the pending transfer cleanly.
    let body2 = b"pending-upload-v2";
    let (id2, _, _) = m.expect_sig_req(ALICE, announce("src", "/src/y", file_meta(body2), None));
    assert_eq!(alice_pending(&mut m), 1);
    let ApplyBulkPlan::Reconstruct(job2) = m
        .prepare_apply_bulk(ALICE, whole_header_id(id2, "src", "/src/y", body2))
        .unwrap()
    else {
        panic!("expected Reconstruct for second pending upload");
    };

    let settled = m
        .handle(
            ALICE,
            ProtocolMessage::TransferResult(TransferResult {
                id: id2,
                checkout_id: "src".into(),
                path: p("/src/y"),
                outcome: TransferOutcome::Failed(TransferFailure::MissingHash),
            }),
        )
        .unwrap();
    assert!(matches!(settled, MasterReply::Quiet));
    assert_eq!(alice_pending(&mut m), 0);
    assert!(m.reask_idle(ALICE, future).is_empty());

    // Subsequent bulk completion for the settled transfer fails with UnknownTransfer.
    let mut stage2 = job2.open_stage().unwrap();
    stage2.write_all(body2).unwrap();
    let outcome2 = job2.complete_whole(stage2);
    assert!(matches!(
        m.finish_apply_bulk(ALICE, outcome2).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
            ..
        })) if id == id2
    ));
    assert!(!s.central_exists("src/y"));
}

#[test]
fn stable_rescans_should_allow_sealing() {
    use std::os::unix::fs::MetadataExt;

    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::{MasterStep, Reply as MasterReply};
    use arborsync_core::protocol::TransferId;
    use arborsync_core::recovery::RecoveryPhaseView;
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.seed_dir(ALICE, "src", "/src/sub");

    let epoch_id = start_armed_src_recovery(&mut m, "/src", "rec-rescan01");

    // Creating a child directory via RecoveryPush updates `/src/sub`'s POSIX mtime
    // on disk while the master index keeps `/src/sub`'s original mtime.
    m.expect_cas_accept(
        ALICE,
        ProtocolMessage::RecoveryPush {
            transfer_id: TransferId(1),
            checkout_id: "src".into(),
            epoch_id,
            path: p("/src/sub/newdir"),
            new: dir_meta(),
        },
    );
    let indexed_sub_mtime = m.meta(&p("/src/sub")).unwrap().unwrap().mtime_ns();
    let disk_sub_md = fs::symlink_metadata(s.central_root().join("src/sub")).unwrap();
    let disk_sub_mtime = disk_sub_md.mtime() * 1_000_000_000 + disk_sub_md.mtime_nsec();
    assert_ne!(
        indexed_sub_mtime, disk_sub_mtime,
        "precondition: /src/sub mtime on disk must differ from suppressed index"
    );

    let root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);

    let mut sealed_attempt = None;
    for attempt in 0..5 {
        let MasterStep::VerifyRecoverySeal(job) = m
            .step_session(
                None,
                ALICE,
                ProtocolMessage::RecoveryRootReport {
                    checkout_id: "src".into(),
                    epoch_id,
                    path: p("/src"),
                    root,
                    rescan_complete: true,
                },
            )
            .unwrap()
        else {
            panic!("expected MasterStep::VerifyRecoverySeal on attempt {attempt}");
        };

        // Periodic rescans overlapping off-actor seal verification on a stable tree
        // (even with POSIX directory mtime drift) must not advance change_gen.
        m.rescan().unwrap();
        let outcome = job.run().unwrap();
        assert!(!outcome.concurrent_change());
        assert!(!outcome.saw_unverifiable());
        m.rescan().unwrap();

        let reply = m.finish_verify_recovery_seal(outcome).unwrap();
        if matches!(
            reply,
            MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. })
        ) {
            sealed_attempt = Some(attempt);
            break;
        }
    }

    let attempt = sealed_attempt.expect("stable rescans must allow recovery to seal");
    assert_eq!(attempt, 0, "expected recovery to seal on attempt 0");
    assert!(attempt < 3);
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Sealed);
}

#[test]
fn seal_with_queued_watcher() {
    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::{MasterStep, Reply as MasterReply};
    use arborsync_core::recovery::RecoveryPhaseView;
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.seed_file(ALICE, "src", "/src/keep.txt", b"v1");

    let epoch_id = start_armed_src_recovery(&mut m, "/src", "rec-qwatch01");
    let root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);

    let MasterStep::VerifyRecoverySeal(job) = m
        .step_session(
            None,
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    else {
        panic!("expected MasterStep::VerifyRecoverySeal");
    };

    let outcome = job.run().unwrap();
    assert!(!outcome.concurrent_change());
    assert!(!outcome.saw_unverifiable());

    // Simulate a late central write occurring after `job.run()` returned and before
    // `finish_verify_recovery_seal()` settles on-actor, while the OS watcher event
    // is still queued and has not yet been delivered to the master actor.
    fs::write(s.central_root().join("src/late"), b"late-unwatched").unwrap();

    let reply = m.finish_verify_recovery_seal(outcome).unwrap();
    assert!(
        !matches!(
            reply,
            MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. })
        ),
        "must not seal when src/late appeared before settlement: {reply:?}"
    );
    assert!(matches!(
        reply,
        MasterReply::Send(ProtocolMessage::RootAck { matched: false, .. })
    ));
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);
    assert_eq!(m.meta(&p("/src/late")).unwrap(), None);
}

#[test]
fn rescan_detecting_genuine_new_central_file_still_invalidates_seal() {
    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::{MasterStep, Reply as MasterReply};
    use arborsync_core::recovery::RecoveryPhaseView;
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.seed_file(ALICE, "src", "/src/keep.txt", b"v1");

    let epoch_id = start_armed_src_recovery(&mut m, "/src", "rec-newfil01");
    let root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);

    let MasterStep::VerifyRecoverySeal(job1) = m
        .step_session(
            None,
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    else {
        panic!("expected MasterStep::VerifyRecoverySeal");
    };
    let gen1 = job1.verify_gen();
    let outcome1 = job1.run().unwrap();
    assert!(!outcome1.concurrent_change());

    // An external file appears under `/src`, discovered only via periodic `rescan()`.
    fs::write(s.central_root().join("src/intruder.txt"), b"external-write").unwrap();
    m.rescan().unwrap();

    // Confirm `change_gen` advanced on the first rescan discovering `intruder.txt`.
    let MasterStep::VerifyRecoverySeal(job2) = m
        .step_session(
            None,
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    else {
        panic!("expected MasterStep::VerifyRecoverySeal after rescan");
    };
    let gen2 = job2.verify_gen();
    assert!(
        gen2 > gen1,
        "rescan discovering genuine new file must advance change_gen (gen1={gen1}, gen2={gen2})"
    );

    // A second rescan while `intruder.txt` remains unchanged must NOT keep bumping `change_gen`.
    m.rescan().unwrap();
    let MasterStep::VerifyRecoverySeal(job3) = m
        .step_session(
            None,
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    else {
        panic!("expected MasterStep::VerifyRecoverySeal after second rescan");
    };
    assert_eq!(
        job3.verify_gen(),
        gen2,
        "repeated rescan of unchanged external file must not keep bumping change_gen"
    );

    // Settling the pre-rescan `outcome1` MUST be rejected and keep recovery in `Syncing`.
    let reply = m.finish_verify_recovery_seal(outcome1).unwrap();
    assert!(
        matches!(
            reply,
            MasterReply::Send(ProtocolMessage::RootAck { matched: false, .. })
        ),
        "expected RootAck(matched=false) after rescan detected intruder.txt, got {reply:?}"
    );
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);
}

#[test]
fn on_actor_pre_seal_barrier_catches_leaf_edit_between_run_and_finish() {
    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::{MasterStep, Reply as MasterReply};
    use arborsync_core::recovery::RecoveryPhaseView;
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.seed_file(ALICE, "src", "/src/doc.txt", b"original-doc");

    let epoch_id = start_armed_src_recovery(&mut m, "/src", "rec-leafbr01");
    let root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);

    let MasterStep::VerifyRecoverySeal(job) = m
        .step_session(
            None,
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root,
                rescan_complete: true,
            },
        )
        .unwrap()
    else {
        panic!("expected MasterStep::VerifyRecoverySeal");
    };

    let outcome = job.run().unwrap();
    assert!(!outcome.concurrent_change());
    assert!(!outcome.saw_unverifiable());

    // Modify `/src/doc.txt` on disk AFTER `job.run()` returns and BEFORE
    // `finish_verify_recovery_seal()` runs, with no watcher event delivered.
    fs::write(s.central_root().join("src/doc.txt"), b"edited-after-run").unwrap();

    let reply = m.finish_verify_recovery_seal(outcome).unwrap();
    assert!(
        matches!(
            reply,
            MasterReply::Send(ProtocolMessage::RootAck { matched: false, .. })
        ),
        "on-actor barrier must reject seal after leaf edit between run and finish, got {reply:?}"
    );
    assert_eq!(m.recovery_status()[0].phase, RecoveryPhaseView::Syncing);
    assert_eq!(
        m.meta(&p("/src/doc.txt")).unwrap().unwrap().content_hash(),
        hash_bytes(b"original-doc"),
        "stale snapshot must not overwrite index when on-actor barrier rejects"
    );
}

#[test]
fn announcement_does_not_consume_delete_ack() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let f = a.local("src").join("x");

    let v1 = a.seed_remote_file("src", P, b"v1-synced");
    let v1_node = file_node(&v1);
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(v1_node));

    fs::write(&f, b"v2-announced").unwrap();
    let first = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let (id, v2) = match &first[..] {
        [ProtocolMessage::FileAnnounce {
            transfer_id, new, ..
        }] => (*transfer_id, new.clone()),
        other => panic!("expected FileAnnounce for v2, got {other:?}"),
    };
    let v2_node = file_node(&v2);
    assert_ne!(v1_node, v2_node);

    // Queue a follow-up local edit while `id` is in flight; it must wait for `id`.
    fs::write(&f, b"v3-queued").unwrap();
    assert!(
        a.note_local("src", LocalEvent::Changed(p(P)))
            .unwrap()
            .is_empty(),
        "v3 edit must stay blocked while v2 FileAnnounce is in flight"
    );

    // A delete ack (`Accepted(None)`) carrying the FileAnnounce's TransferId MUST NOT
    // consume the Announce claim or wipe `last_synced`.
    assert!(a.send(cas_accept(id, "src", P, None)).is_empty());
    assert_eq!(
        a.last_synced("src", &p(P)).unwrap(),
        Some(v1_node),
        "delete ack must not clear last_synced for an in-flight FileAnnounce"
    );
    assert!(
        a.drain_hashes().unwrap().is_empty(),
        "delete ack must not consume FileAnnounce claim or unblock queued v3 edit"
    );

    // The matching `Accepted(Some(v2_node))` settles cleanly and unblocks v3 with basis = v2_node.
    assert!(a.send(cas_accept(id, "src", P, Some(v2_node))).is_empty());
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(v2_node));
    let follow = a.drain_hashes().unwrap();
    assert!(
        matches!(
            &follow[..],
            [ProtocolMessage::FileAnnounce { path, new, basis, .. }]
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"v3-queued")
                    && *basis == Some(v2_node)
        ),
        "expected v3 FileAnnounce after matching accept, got {follow:?}"
    );
}

#[test]
fn operation_settlement_enforces_full_outcome_and_expected_node_matrix() {
    use arborsync_core::FileNode;
    use arborsync_core::recovery::{EpochId, RecoveryEntry};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let local = a.local("src");
    let wrong_node = FileNode::from_bytes([0xde; 32]);
    let wrong_meta = file_meta(b"wrong-meta");

    // 1. Announce: ignores Accepted(None) and Accepted(Some(wrong_node)), settles on Accepted(Some(expected)).
    {
        let path = "/src/ann.txt";
        let host = local.join("ann.txt");
        let v1 = a.seed_remote_file("src", path, b"ann-v1");
        let v1_node = file_node(&v1);

        fs::write(&host, b"ann-v2").unwrap();
        let out = a.note_local("src", LocalEvent::Changed(p(path))).unwrap();
        let (ann_id, v2) = match &out[..] {
            [ProtocolMessage::FileAnnounce {
                transfer_id, new, ..
            }] => (*transfer_id, new.clone()),
            other => panic!("expected FileAnnounce, got {other:?}"),
        };
        let v2_node = file_node(&v2);
        assert_ne!(v2_node, wrong_node);

        fs::write(&host, b"ann-v3-queued").unwrap();
        assert!(a.note_local("src", LocalEvent::Changed(p(path))).unwrap().is_empty());

        for bogus in [
            cas_accept(ann_id, "src", path, None),
            cas_accept(ann_id, "src", path, Some(wrong_node)),
            cas_accept(ann_id, "src", path, Some(v1_node)),
        ] {
            assert!(a.send(bogus).is_empty());
            assert_eq!(a.last_synced("src", &p(path)).unwrap(), Some(v1_node));
            assert!(a.drain_hashes().unwrap().is_empty());
        }

        assert!(a.send(cas_accept(ann_id, "src", path, Some(v2_node))).is_empty());
        assert_eq!(a.last_synced("src", &p(path)).unwrap(), Some(v2_node));
        let follow = a.drain_hashes().unwrap();
        let (v3_id, v3) = match &follow[..] {
            [ProtocolMessage::FileAnnounce {
                transfer_id,
                path: mp,
                new,
                basis,
                ..
            }] if mp == &p(path)
                && new.content_hash() == hash_bytes(b"ann-v3-queued")
                && *basis == Some(v2_node) =>
            {
                (*transfer_id, new.clone())
            }
            other => panic!("expected queued v3 FileAnnounce, got {other:?}"),
        };
        assert!(a.send(cas_accept(v3_id, "src", path, Some(file_node(&v3)))).is_empty());
    }

    // 2. Delete: ignores Accepted(Some(wrong_node)), settles on Accepted(None) and clears last_synced.
    {
        let path = "/src/del.txt";
        let host = local.join("del.txt");
        let v1 = a.seed_remote_file("src", path, b"del-v1");
        let v1_node = file_node(&v1);

        fs::remove_file(&host).unwrap();
        let out = a.note_local("src", LocalEvent::Removed(p(path))).unwrap();
        let del_id = match &out[..] {
            [ProtocolMessage::Delete { transfer_id, .. }] => *transfer_id,
            other => panic!("expected Delete, got {other:?}"),
        };

        fs::write(&host, b"del-recreated").unwrap();
        assert!(a.note_local("src", LocalEvent::Changed(p(path))).unwrap().is_empty());

        for bogus in [
            cas_accept(del_id, "src", path, Some(wrong_node)),
            cas_accept(del_id, "src", path, Some(v1_node)),
        ] {
            assert!(a.send(bogus).is_empty());
            assert_eq!(a.last_synced("src", &p(path)).unwrap(), Some(v1_node));
            assert!(a.drain_hashes().unwrap().is_empty());
        }

        assert!(a.send(cas_accept(del_id, "src", path, None)).is_empty());
        assert_eq!(a.last_synced("src", &p(path)).unwrap(), None);
        let follow = a.drain_hashes().unwrap();
        let (re_id, re_meta) = match &follow[..] {
            [ProtocolMessage::FileAnnounce {
                transfer_id,
                path: mp,
                new,
                basis: None,
                ..
            }] if mp == &p(path) && new.content_hash() == hash_bytes(b"del-recreated") => {
                (*transfer_id, new.clone())
            }
            other => panic!("expected recreated FileAnnounce, got {other:?}"),
        };
        assert!(a.send(cas_accept(re_id, "src", path, Some(file_node(&re_meta)))).is_empty());
    }

    // 3. Rename: ignores Accepted(None), Accepted(Some(wrong_node)), and Accepted(Some(expected)) on `from`;
    //    settles ONLY on Accepted(Some(expected_to_node)) on `to`.
    {
        let from = "/src/ren_from.txt";
        let to = "/src/ren_to.txt";
        let v1 = a.seed_remote_file("src", from, b"ren-v1");
        let v1_node = file_node(&v1);
        assert_eq!(a.last_synced("src", &p(from)).unwrap(), Some(v1_node));
        assert_eq!(a.last_synced("src", &p(to)).unwrap(), None);

        fs::rename(local.join("ren_from.txt"), local.join("ren_to.txt")).unwrap();
        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p(from),
                    to: p(to),
                },
            )
            .unwrap();
        let (ren_id, to_new) = match &out[..] {
            [ProtocolMessage::Rename {
                transfer_id,
                to_new,
                ..
            }] => (*transfer_id, to_new.clone()),
            other => panic!("expected Rename, got {other:?}"),
        };
        let expected_to = file_node(&to_new);
        assert_ne!(expected_to, wrong_node);

        // Queue a follow-up edit at `to` while the Rename claim is live.
        fs::write(local.join("ren_to.txt"), b"ren-v2-edited").unwrap();
        assert!(a.note_local("src", LocalEvent::Changed(p(to))).unwrap().is_empty());

        for bogus in [
            cas_accept(ren_id, "src", to, None),
            cas_accept(ren_id, "src", to, Some(wrong_node)),
            cas_accept(ren_id, "src", from, Some(expected_to)),
            cas_accept(ren_id, "src", from, None),
        ] {
            assert!(a.send(bogus).is_empty());
            assert_eq!(a.last_synced("src", &p(from)).unwrap(), Some(v1_node));
            assert_eq!(a.last_synced("src", &p(to)).unwrap(), None);
            assert!(a.drain_hashes().unwrap().is_empty());
        }

        assert!(a.send(cas_accept(ren_id, "src", to, Some(expected_to))).is_empty());
        assert_eq!(a.last_synced("src", &p(from)).unwrap(), None);
        assert_eq!(a.last_synced("src", &p(to)).unwrap(), Some(expected_to));
        let follow = a.drain_hashes().unwrap();
        let (v2_id, v2_meta) = match &follow[..] {
            [ProtocolMessage::FileAnnounce {
                transfer_id,
                path: mp,
                new,
                basis,
                ..
            }] if mp == &p(to)
                && new.content_hash() == hash_bytes(b"ren-v2-edited")
                && *basis == Some(expected_to) =>
            {
                (*transfer_id, new.clone())
            }
            other => panic!("expected queued edit at rename target, got {other:?}"),
        };
        assert!(a.send(cas_accept(v2_id, "src", to, Some(file_node(&v2_meta)))).is_empty());
    }

    // 4 & 5. RecoveryPush & RecoveryDelete: reject inconsistent Accepted nodes AND Rejected(_);
    //        verify recovery ops stay pending (blocking RecoveryRootReport) until valid Accepted settles.
    {
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        let (_, _) = a
            .arm_source_recovery("src", Some(p("/src")), Some("rec-mat001".into()))
            .unwrap();
        let ep = EpochId::from_bytes([0x66; 16]);
        let _ = a.send(ProtocolMessage::RecoveryState {
            entries: vec![RecoveryEntry::recovering(
                p("/src"),
                ep,
                1,
                Some("src".into()),
            )],
        });
        let _ = a.finish_crawl().unwrap();
        let _ = a.poll_convergence_reports().unwrap();

        // 4. RecoveryPush
        let rp_path = "/src/rp.txt";
        let rp_host = local.join("rp.txt");
        fs::write(&rp_host, b"rec-push-body").unwrap();
        let rp_out = a.note_local("src", LocalEvent::Changed(p(rp_path))).unwrap();
        let (rp_id, rp_meta) = match &rp_out[..] {
            [ProtocolMessage::RecoveryPush {
                transfer_id, new, ..
            }] => (*transfer_id, new.clone()),
            other => panic!("expected RecoveryPush, got {other:?}"),
        };
        let rp_node = file_node(&rp_meta);
        assert_ne!(rp_node, wrong_node);
        assert!(a.poll_convergence_reports().unwrap().is_empty());

        for bogus in [
            cas_accept(rp_id, "src", rp_path, None),
            cas_accept(rp_id, "src", rp_path, Some(wrong_node)),
            cas_reject(rp_id, "src", rp_path, None),
            cas_reject(rp_id, "src", rp_path, Some(wrong_meta.clone())),
        ] {
            assert!(a.send(bogus).is_empty());
            assert_eq!(a.last_synced("src", &p(rp_path)).unwrap(), None);
            assert!(
                a.poll_convergence_reports().unwrap().is_empty(),
                "inconsistent result must leave RecoveryPush pending and suppress convergence report"
            );
        }

        let rp_settled = a.send(cas_accept(rp_id, "src", rp_path, Some(rp_node)));
        assert!(
            rp_settled
                .iter()
                .any(|m| matches!(m, ProtocolMessage::RecoveryRootReport { .. })),
            "valid Accepted(Some(rp_node)) must settle RecoveryPush and emit RecoveryRootReport: {rp_settled:?}"
        );
        assert_eq!(a.last_synced("src", &p(rp_path)).unwrap(), Some(rp_node));

        // 5. RecoveryDelete
        fs::remove_file(&rp_host).unwrap();
        let rd_out = a.note_local("src", LocalEvent::Removed(p(rp_path))).unwrap();
        let rd_id = match &rd_out[..] {
            [ProtocolMessage::RecoveryDelete { transfer_id, .. }] => *transfer_id,
            other => panic!("expected RecoveryDelete, got {other:?}"),
        };
        assert!(a.poll_convergence_reports().unwrap().is_empty());

        for bogus in [
            cas_accept(rd_id, "src", rp_path, Some(wrong_node)),
            cas_accept(rd_id, "src", rp_path, Some(rp_node)),
            cas_reject(rd_id, "src", rp_path, None),
            cas_reject(rd_id, "src", rp_path, Some(rp_meta.clone())),
        ] {
            assert!(a.send(bogus).is_empty());
            assert_eq!(a.last_synced("src", &p(rp_path)).unwrap(), Some(rp_node));
            assert!(
                a.poll_convergence_reports().unwrap().is_empty(),
                "inconsistent result must leave RecoveryDelete pending and suppress convergence report"
            );
        }

        let rd_settled = a.send(cas_accept(rd_id, "src", rp_path, None));
        assert!(
            rd_settled
                .iter()
                .any(|m| matches!(m, ProtocolMessage::RecoveryRootReport { .. })),
            "valid Accepted(None) must settle RecoveryDelete and emit RecoveryRootReport: {rd_settled:?}"
        );
        assert_eq!(a.last_synced("src", &p(rp_path)).unwrap(), None);

        let _ = a.cancel_source_recovery("src").unwrap();
    }

    // 6. InboundTransfer: ignores Accepted(None), Accepted(Some(_)), and Rejected(_);
    //    settles ONLY on Failed(_) and unblocks queued local work.
    {
        let in_path = "/src/inb.txt";
        let in_host = local.join("inb.txt");
        let incoming = file_meta(b"remote-inbound-bytes");
        let in_node = file_node(&incoming);

        let sig_req = a.send(announce("src", in_path, incoming.clone(), None));
        let in_id = match &sig_req[..] {
            [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
            other => panic!("expected SignatureRequest, got {other:?}"),
        };

        fs::write(&in_host, b"local-waiting-on-inbound").unwrap();
        assert!(a.note_local("src", LocalEvent::Changed(p(in_path))).unwrap().is_empty());

        for bogus in [
            cas_accept(in_id, "src", in_path, None),
            cas_accept(in_id, "src", in_path, Some(wrong_node)),
            cas_accept(in_id, "src", in_path, Some(in_node)),
            cas_reject(in_id, "src", in_path, None),
            cas_reject(in_id, "src", in_path, Some(incoming.clone())),
        ] {
            assert!(a.send(bogus).is_empty());
            assert_eq!(a.last_synced("src", &p(in_path)).unwrap(), None);
            assert!(
                a.drain_hashes().unwrap().is_empty(),
                "bogus outcome must not settle InboundTransfer or unblock queued local work"
            );
        }

        assert!(
            a.send(transfer_failed(
                in_id,
                "src",
                in_path,
                TransferFailure::MissingHash
            ))
            .is_empty()
        );
        let unblocked = a.drain_hashes().unwrap();
        assert!(
            matches!(
                &unblocked[..],
                [ProtocolMessage::FileAnnounce { path, new, .. }]
                    if path == &p(in_path)
                        && new.content_hash() == hash_bytes(b"local-waiting-on-inbound")
            ),
            "Failed(MissingHash) must settle InboundTransfer and unblock queued local edit: {unblocked:?}"
        );
    }
}

#[test]
fn recovery_commit_does_not_rollback_after_db_commit_even_when_ancestor_unreadable() {
    use std::os::unix::fs::PermissionsExt;

    use arborsync_core::master::{Master, StartRecoveryRequest};
    use arborsync_core::protocol::TransferId;
    use arborsync_core::recovery::RecoveryClaim;
    use arborsync_core::{LoadedMaster, RedbStorage};

    let s = SyncSandbox::new();
    let ro_host = s.central_root().join("src/ro");
    fs::create_dir_all(&ro_host).unwrap();
    fs::set_permissions(&ro_host, fs::Permissions::from_mode(0o555)).unwrap();

    let cfg_path = s.write_master_config(vec![
        arborsync_core::config::SlaveAcl {
            id: "dev-alice".into(),
            public_keys: vec![arborsync_core::keys::format_hex_key(&ALICE)],
            allowed_prefixes: vec!["/src".into()],
        },
        arborsync_core::config::SlaveAcl {
            id: "backup-1".into(),
            public_keys: vec![arborsync_core::keys::format_hex_key(&BACKUP)],
            allowed_prefixes: vec!["/".into()],
        },
    ]);
    let store = RedbStorage::open(&s.master_db()).unwrap();
    let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap();
    m.handle(ALICE, subscribe("dev-alice", &[("src", "/src")]))
        .unwrap();
    m.handle(BACKUP, subscribe("backup-1", &[("bak", "/")]))
        .unwrap();
    let _ = m.poll(BACKUP);

    let token = "rec-rotest01".to_string();
    let started = m
        .start_recovery(StartRecoveryRequest {
            prefix: p("/src"),
            source_slave: "dev-alice".into(),
            source_checkout: "src".into(),
            token: Some(token.clone()),
            replace: false,
        })
        .unwrap();
    m.handle(
        ALICE,
        ProtocolMessage::EpochReport {
            checkouts: vec![],
            claims: vec![RecoveryClaim {
                checkout_id: "src".into(),
                prefix: p("/src"),
                token,
            }],
        },
    )
    .unwrap();
    let _ = m.poll(BACKUP);

    let body = b"nested-under-readonly-dir";
    let child_path = "/src/ro/child.txt";
    let child_meta = file_meta(body);
    let sig_reply = m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryPush {
                transfer_id: TransferId(1),
                checkout_id: "src".into(),
                epoch_id: started.view.epoch_id,
                path: p(child_path),
                new: child_meta.clone(),
            },
        )
        .unwrap();
    let pull_id = match sig_reply {
        arborsync_core::master::Reply::Send(ProtocolMessage::SignatureRequest {
            transfer_id, ..
        }) => transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let done = m
        .apply_bulk(
            ALICE,
            whole_header_id(pull_id, "src", child_path, body),
            body,
        )
        .unwrap();
    assert!(matches!(
        done,
        arborsync_core::master::Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(_)),
            ..
        }))
    ));
    assert_eq!(m.meta(&p(child_path)).unwrap(), Some(child_meta));
    assert_eq!(fs::read(ro_host.join("child.txt")).unwrap(), body);
    assert_eq!(
        fs::symlink_metadata(&ro_host).unwrap().permissions().mode() & 0o777,
        0o555
    );

    let fanout = m.poll(BACKUP);
    assert!(
        fanout.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p(child_path)
        )),
        "expected backup fanout for {child_path}, got {fanout:?}"
    );

    fs::set_permissions(&ro_host, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn cross_checkout_dir_rename_announce_to_fans_out_remapped_descendants_with_updated_root_meta() {
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.sub_backup(&[("bak", "/"), ("out", "/outside")]);

    let root = s.central_root();
    s.tree(&root).file("outside/tree/sub/a.txt", b"alpha");
    s.tree(&root).file("outside/tree/sub/b.txt", b"beta");
    m.rescan().unwrap();
    let _ = m.poll(ALICE);
    let _ = m.poll(BACKUP);

    let from_dir = m.meta(&p("/outside/tree")).unwrap().unwrap();
    let updated_to_dir = arborsync_core::meta::FileMetadata::directory(
        from_dir.mtime_ns() + 5_000_000_000,
        0o040750,
    );
    let reply = m
        .handle(
            BACKUP,
            ProtocolMessage::Rename {
                transfer_id: arborsync_core::protocol::TransferId(42),
                op_id: None,
                checkout_id: "bak".into(),
                from: p("/outside/tree"),
                to: p("/src/new_parent/tree"),
                from_basis: file_node(&from_dir),
                to_new: updated_to_dir.clone(),
            },
        )
        .unwrap();
    assert!(matches!(
        reply,
        arborsync_core::master::Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if node == file_node(&updated_to_dir)
    ));

    // Missing ancestor `/src/new_parent` and remapped subtree must all be committed atomically.
    assert!(m.meta(&p("/src/new_parent")).unwrap().is_some());
    assert_eq!(
        m.meta(&p("/src/new_parent/tree")).unwrap(),
        Some(updated_to_dir.clone())
    );
    assert_eq!(m.meta(&p("/outside/tree")).unwrap(), None);
    assert_eq!(
        m.meta(&p("/src/new_parent/tree/sub/a.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"alpha")
    );
    assert_eq!(
        m.meta(&p("/src/new_parent/tree/sub/b.txt"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"beta")
    );

    // ALICE (`/src`) receives AnnounceTo fanout with exact remapped descendants
    // (shallowest-first) and the updated `to_new` metadata on `/src/new_parent/tree`.
    let alice_msgs = m.poll(ALICE);
    let announced: Vec<_> = alice_msgs
        .into_iter()
        .map(|msg| match msg {
            ProtocolMessage::FileAnnounce {
                checkout_id,
                path,
                new,
                basis,
                ..
            } => {
                assert_eq!(checkout_id, "src");
                assert_eq!(basis, None);
                (path, new)
            }
            other => panic!("expected FileAnnounce for ALICE, got {other:?}"),
        })
        .collect();
    let announced_paths: Vec<_> = announced.iter().map(|(path, _)| path.clone()).collect();
    assert_eq!(
        announced_paths,
        vec![
            p("/src/new_parent/tree"),
            p("/src/new_parent/tree/sub"),
            p("/src/new_parent/tree/sub/a.txt"),
            p("/src/new_parent/tree/sub/b.txt"),
        ]
    );
    assert_eq!(announced[0].1, updated_to_dir);
    assert_eq!(announced[2].1.content_hash(), hash_bytes(b"alpha"));
    assert_eq!(announced[3].1.content_hash(), hash_bytes(b"beta"));

    // BACKUP's secondary `/outside` checkout receives DeleteFrom fanout (deepest-first).
    let backup_msgs = m.poll(BACKUP);
    let deleted_paths: Vec<_> = backup_msgs
        .into_iter()
        .map(|msg| match msg {
            ProtocolMessage::Delete {
                checkout_id, path, ..
            } => {
                assert_eq!(checkout_id, "out");
                path
            }
            other => panic!("expected Delete for BACKUP out checkout, got {other:?}"),
        })
        .collect();
    assert_eq!(
        deleted_paths,
        vec![
            p("/outside/tree/sub/a.txt"),
            p("/outside/tree/sub/b.txt"),
            p("/outside/tree/sub"),
            p("/outside/tree"),
        ]
    );
}

#[test]
fn same_content_recreate_settles_old_upload() {
    use arborsync_core::master::Reply;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_both();
    let mut a = alice_slave(&s, MemoryContent::new());
    let basis = m.seed_file(ALICE, "src", P, b"basis");
    a.seed_remote_file("src", P, b"basis");
    m.poll(ALICE);
    m.poll(BACKUP);
    let live = a.local("src").join("x");
    let body = b"same bytes";
    fs::write(&live, body).unwrap();
    let upload = a
        .note_local("src", LocalEvent::Changed(p(P)))
        .unwrap()
        .remove(0);
    let ProtocolMessage::FileAnnounce {
        transfer_id: id,
        ref new,
        ..
    } = upload
    else {
        panic!()
    };
    let expected = file_node(new);
    let (pull, _, _) = m.expect_sig_req(ALICE, upload);
    assert_eq!(pull, id);
    m.expect_cas_accept(BACKUP, delete_msg("bak", P, file_node(&basis)));
    let winner = m.seed_file(BACKUP, "bak", P, body);
    assert_ne!(file_node(&winner), expected);
    a.offer(body);
    for msg in m.poll(ALICE) {
        a.send_and_drain(msg);
    }
    assert_eq!(fs::read(&live).unwrap(), body);
    let Reply::Send(msg) = m
        .apply_bulk(ALICE, whole_header_id(id, "src", P, body), body)
        .unwrap()
    else {
        panic!()
    };
    assert!(
        matches!(
            &msg,
            ProtocolMessage::TransferResult(TransferResult {
                id: rid,
                outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                ..
            }) if *rid == id
        ),
        "invalidated upload must fail with UnknownTransfer, got {msg:?}"
    );
    a.send_and_drain(msg);
    fs::write(&live, b"next local edit").unwrap();
    let next = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert!(
        matches!(next.as_slice(), [ProtocolMessage::FileAnnounce { .. }]),
        "next edit blocked: {next:?}"
    );
}

#[test]
fn master_replays_only_genuine_completed_transfers_never_live_byte_coincidences() {
    use arborsync_core::master::Reply as MasterReply;
    use arborsync_core::protocol::TransferId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_both();

    // 1. Alice genuinely commits upload id1 with body1 and metadata m1.
    let body1 = b"alice-original-v1";
    let m1 = file_meta_at(body1, MTIME, 0o100644);
    let id1 = TransferId(11);
    let (pull1, _, _) = m.expect_sig_req(
        ALICE,
        ProtocolMessage::FileAnnounce {
            transfer_id: id1,
            checkout_id: "src".into(),
            path: p(P),
            new: m1.clone(),
            basis: None,
        },
    );
    assert_eq!(pull1, id1);
    let hdr1 = whole_header_id(id1, "src", P, body1);
    assert!(matches!(
        m.apply_bulk(ALICE, hdr1.clone(), body1).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            checkout_id,
            path,
            outcome: TransferOutcome::Accepted(Some(node)),
        })) if id == id1 && checkout_id == "src" && path == p(P) && node == file_node(&m1)
    ));

    // 2. Backup overwrites `/src/x` with completely different bytes & metadata.
    let body2 = b"backup-overwrote-with-different-bytes";
    let m2 = file_meta_at(body2, MTIME + 50, 0o100755);
    let (pull_b, _, _) = m.expect_sig_req(
        BACKUP,
        ProtocolMessage::FileAnnounce {
            transfer_id: TransferId(11),
            checkout_id: "bak".into(),
            path: p(P),
            new: m2.clone(),
            basis: Some(file_node(&m1)),
        },
    );
    assert!(matches!(
        m.apply_bulk(BACKUP, whole_header_id(pull_b, "bak", P, body2), body2)
            .unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if node == file_node(&m2)
    ));
    assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), body2);

    // 3. Duplicate bulk for Alice's committed id1 MUST still replay Alice's exact
    //    original Accepted(Some(file_node(&m1))) even though disk now holds body2/m2!
    assert!(matches!(
        m.apply_bulk(ALICE, hdr1.clone(), body1).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            checkout_id,
            path,
            outcome: TransferOutcome::Accepted(Some(node)),
        })) if id == id1 && checkout_id == "src" && path == p(P) && node == file_node(&m1)
    ));
    // And replaying must not touch central disk.
    assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), body2);

    // 4. Mismatched want_hash, path, or peer for the same TransferId must miss and return UnknownTransfer.
    assert!(matches!(
        m.apply_bulk(ALICE, whole_header_id(id1, "src", P, body2), body2)
            .unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
            ..
        })) if id == id1
    ));
    assert!(matches!(
        m.apply_bulk(ALICE, whole_header_id(id1, "src", "/src/other", body1), body1)
            .unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
            ..
        })) if id == id1
    ));
    // Backup sending Alice's TransferId=11 with body1 (not Backup's body2) must miss too.
    assert!(matches!(
        m.apply_bulk(BACKUP, whole_header_id(id1, "bak", P, body1), body1)
            .unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
            ..
        })) if id == id1
    ));

    // 5. An invalidated/never-committed transfer whose want_hash matches current live
    //    bytes on disk MUST return Failed(UnknownTransfer), never Accepted!
    let stale_id = TransferId(12);
    let m_stale = file_meta_at(body2, MTIME + 99, 0o100644);
    let (pull_stale, _, _) = m.expect_sig_req(
        ALICE,
        ProtocolMessage::FileAnnounce {
            transfer_id: stale_id,
            checkout_id: "src".into(),
            path: p(P),
            new: m_stale,
            basis: Some(file_node(&m2)),
        },
    );
    // Invalidate via a Delete from Backup, then recreate with the exact same bytes `body2`.
    m.expect_cas_accept(BACKUP, delete_msg("bak", P, file_node(&m2)));
    m.seed_file(BACKUP, "bak", P, body2);
    assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), body2);
    assert!(matches!(
        m.apply_bulk(ALICE, whole_header_id(pull_stale, "src", P, body2), body2)
            .unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
            ..
        })) if id == pull_stale
    ));

    // 6. Terminal CAS Rejected and SizeMismatch outcomes are also cached and replayed verbatim.
    let rej_body = b"stale-cas-upload";
    let rej_meta = file_meta_at(rej_body, MTIME + 110, 0o100644);
    let rej_id = TransferId(13);
    let current_x = m.meta(&p(P)).unwrap().unwrap();
    let (pull_rej, _, _) = m.expect_sig_req(
        ALICE,
        ProtocolMessage::FileAnnounce {
            transfer_id: rej_id,
            checkout_id: "src".into(),
            path: p(P),
            new: rej_meta,
            basis: Some(file_node(&current_x)),
        },
    );
    let winner_body = b"concurrent-winner";
    let winner_after = file_meta_at(winner_body, MTIME + 115, 0o100644);
    let (pull_win, _, _) = m.expect_sig_req(
        BACKUP,
        ProtocolMessage::FileAnnounce {
            transfer_id: TransferId(100),
            checkout_id: "bak".into(),
            path: p(P),
            new: winner_after.clone(),
            basis: Some(file_node(&current_x)),
        },
    );
    assert!(matches!(
        m.apply_bulk(
            BACKUP,
            whole_header_id(pull_win, "bak", P, winner_body),
            winner_body,
        )
        .unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if node == file_node(&winner_after)
    ));
    let rej_hdr = whole_header_id(pull_rej, "src", P, rej_body);
    for _ in 0..2 {
        assert!(matches!(
            m.apply_bulk(ALICE, rej_hdr.clone(), rej_body).unwrap(),
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                id,
                outcome: TransferOutcome::Rejected(Some(cur)),
                ..
            })) if id == rej_id && cur == winner_after
        ));
    }

    let lied_body = b"five!";
    let lied_meta =
        arborsync_core::meta::FileMetadata::file(999, MTIME + 120, 0o100644, hash_bytes(lied_body));
    let lied_id = TransferId(14);
    let (pull_lied, _, _) = m.expect_sig_req(
        ALICE,
        ProtocolMessage::FileAnnounce {
            transfer_id: lied_id,
            checkout_id: "src".into(),
            path: p("/src/lied"),
            new: lied_meta,
            basis: None,
        },
    );
    let lied_hdr = whole_header_id(pull_lied, "src", "/src/lied", lied_body);
    for _ in 0..2 {
        assert!(matches!(
            m.apply_bulk(ALICE, lied_hdr.clone(), lied_body).unwrap(),
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                id,
                outcome: TransferOutcome::Failed(TransferFailure::SizeMismatch { got: 5, want: 999 }),
                ..
            })) if id == lied_id
        ));
    }
}

#[test]
fn master_clears_completed_transfers_on_disconnect_and_checkout_drop() {
    use arborsync_core::config::LoadedMaster;
    use arborsync_core::master::Reply as MasterReply;
    use arborsync_core::protocol::TransferId;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.sub_backup(&[("bak", "/"), ("bak_src", "/src")]);

    let body_a = b"alice-session-1";
    let meta_a = file_meta_at(body_a, MTIME, 0o100644);
    let id1 = TransferId(1);
    let (pull_a, _, _) = m.expect_sig_req(
        ALICE,
        ProtocolMessage::FileAnnounce {
            transfer_id: id1,
            checkout_id: "src".into(),
            path: p("/src/a"),
            new: meta_a.clone(),
            basis: None,
        },
    );
    let hdr_a = whole_header_id(pull_a, "src", "/src/a", body_a);
    assert!(matches!(
        m.apply_bulk(ALICE, hdr_a.clone(), body_a).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if node == file_node(&meta_a)
    ));

    let body_b = b"backup-file";
    let meta_b = file_meta_at(body_b, MTIME, 0o100644);
    let (pull_b, _, _) = m.expect_sig_req(
        BACKUP,
        ProtocolMessage::FileAnnounce {
            transfer_id: id1,
            checkout_id: "bak_src".into(),
            path: p("/src/b"),
            new: meta_b.clone(),
            basis: None,
        },
    );
    let hdr_b = whole_header_id(pull_b, "bak_src", "/src/b", body_b);
    assert!(matches!(
        m.apply_bulk(BACKUP, hdr_b.clone(), body_b).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if node == file_node(&meta_b)
    ));

    // Before disconnect, duplicate replays Accepted.
    assert!(matches!(
        m.apply_bulk(ALICE, hdr_a.clone(), body_a).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if node == file_node(&meta_a)
    ));

    // Disconnect + reconnect Alice (restarting TransferId at 1): old session cache MUST be cleared.
    m.disconnect(ALICE);
    m.sub_alice();
    assert!(matches!(
        m.apply_bulk(ALICE, hdr_a.clone(), body_a).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
            ..
        })) if id == pull_a
    ));

    // Backup's cached outcome MUST remain intact after Alice disconnected.
    assert!(matches!(
        m.apply_bulk(BACKUP, hdr_b.clone(), body_b).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if node == file_node(&meta_b)
    ));

    // Re-subscribing Backup (session replace) clears Backup's cache too.
    m.sub_backup(&[("bak", "/"), ("bak_src", "/src")]);
    assert!(matches!(
        m.apply_bulk(BACKUP, hdr_b.clone(), body_b).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
            ..
        })) if id == pull_b
    ));

    // Commit two transfers across Backup's two checkouts ("bak" on `/` and "bak_src" on `/src`),
    // then narrow Backup's ACL via reload so `"bak"` is dropped while `"bak_src"` remains.
    let body_c = b"backup-root-file";
    let meta_c = file_meta_at(body_c, MTIME + 1, 0o100644);
    let (pull_c, _, _) = m.expect_sig_req(
        BACKUP,
        ProtocolMessage::FileAnnounce {
            transfer_id: TransferId(2),
            checkout_id: "bak".into(),
            path: p("/root_only.txt"),
            new: meta_c.clone(),
            basis: None,
        },
    );
    let hdr_c = whole_header_id(pull_c, "bak", "/root_only.txt", body_c);
    assert!(matches!(
        m.apply_bulk(BACKUP, hdr_c.clone(), body_c).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if node == file_node(&meta_c)
    ));

    let body_d = b"backup-src-file";
    let meta_d = file_meta_at(body_d, MTIME + 2, 0o100644);
    let (pull_d, _, _) = m.expect_sig_req(
        BACKUP,
        ProtocolMessage::FileAnnounce {
            transfer_id: TransferId(3),
            checkout_id: "bak_src".into(),
            path: p("/src/kept.txt"),
            new: meta_d.clone(),
            basis: None,
        },
    );
    let hdr_d = whole_header_id(pull_d, "bak_src", "/src/kept.txt", body_d);
    assert!(matches!(
        m.apply_bulk(BACKUP, hdr_d.clone(), body_d).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if node == file_node(&meta_d)
    ));

    // Narrow Backup's ACL to `["/src"]`, dropping checkout `"bak"` (`/`), while keeping `"bak_src"`.
    let narrowed_cfg = s.write_master_config(vec![
        slave_acl("dev-alice", ALICE, &["/src"]),
        slave_acl("backup-1", BACKUP, &["/src"]),
    ]);
    m.reload(LoadedMaster::load(&narrowed_cfg).unwrap()).unwrap();

    // `"bak_src"`'s cached outcome MUST survive dropping `"bak"`.
    assert!(matches!(
        m.apply_bulk(BACKUP, hdr_d, body_d).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if node == file_node(&meta_d)
    ));
    // `"bak"` was dropped, so it returns not_subscribed (`UnknownCheckout`).
    assert!(matches!(
        m.apply_bulk(BACKUP, hdr_c, body_c).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Failed(TransferFailure::UnknownCheckout),
            ..
        }))
    ));
}

#[test]
fn slave_replays_only_completed_inbound_transfers_never_live_byte_coincidences() {
    use std::io::Write;

    use arborsync_core::meta::FileMetadata;
    use arborsync_core::protocol::TransferId;
    use arborsync_core::slave::{ApplyBulkPlan as SlaveApplyPlan, Reply as SlaveReply};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());

    // 1. Genuine inbound bulk commits -> duplicate replays silent empty ack even after overwrite.
    let v1 = b"inbound-v1";
    let m1 = file_meta_at(v1, MTIME, 0o100644);
    let id1 = match &a.send(announce("src", P, m1.clone(), None))[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let hdr1 = whole_header_id(id1, "src", P, v1);
    assert!(matches!(
        a.apply_bulk(hdr1.clone(), v1).unwrap(),
        SlaveReply::Send(msgs) if msgs.is_empty()
    ));
    assert_eq!(fs::read(a.local("src").join("x")).unwrap(), v1);

    // Overwrite live file with v2.
    let v2 = b"inbound-v2-different";
    let m2 = file_meta_at(v2, MTIME + 10, 0o100644);
    let id2 = match &a.send(announce("src", P, m2.clone(), Some(file_node(&m1))))[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    assert!(matches!(
        a.apply_bulk(whole_header_id(id2, "src", P, v2), v2).unwrap(),
        SlaveReply::Send(msgs) if msgs.is_empty()
    ));
    assert_eq!(fs::read(a.local("src").join("x")).unwrap(), v2);

    // Duplicate bulk for genuinely committed id1 STILL silently acks (empty Send) without clobbering v2.
    assert!(matches!(
        a.apply_bulk(hdr1.clone(), v1).unwrap(),
        SlaveReply::Send(msgs) if msgs.is_empty()
    ));
    assert_eq!(fs::read(a.local("src").join("x")).unwrap(), v2);

    // 2. Unknown TransferId whose want_hash matches live disk bytes (`v2`) MUST return
    //    Failed(UnknownTransfer), NOT silent empty ack!
    let unknown_id = TransferId(999);
    assert!(matches!(
        a.apply_bulk(whole_header_id(unknown_id, "src", P, v2), v2)
            .unwrap(),
        SlaveReply::Send(msgs) if matches!(
            &msgs[..],
            [ProtocolMessage::TransferResult(TransferResult {
                id,
                outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                ..
            })] if *id == unknown_id
        )
    ));

    // 3. Invalidated inbound bulk staged before a Delete + recreate with the same bytes (`v3`)
    //    MUST return Failed(UnknownTransfer) on finish_apply_bulk, NOT silent empty ack!
    let v3 = b"recreated-same-bytes";
    let m3 = file_meta_at(v3, MTIME + 20, 0o100644);
    let id3 = match &a.send(announce("src", P, m3.clone(), Some(file_node(&m2))))[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let SlaveApplyPlan::Reconstruct(job3) = a
        .prepare_apply_bulk(whole_header_id(id3, "src", P, v3))
        .unwrap()
    else {
        panic!("expected Reconstruct");
    };
    let mut stage3 = job3.open_stage().unwrap();
    stage3.write_all(v3).unwrap();
    let outcome3 = job3.complete_whole(stage3);

    // Delete invalidates id3; a fresh announce + bulk installs the exact same bytes `v3` under id4.
    a.send(delete_msg("src", P, file_node(&m2)));
    let id4 = match &a.send(announce("src", P, file_meta_at(v3, MTIME + 25, 0o100644), None))[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    assert!(matches!(
        a.apply_bulk(whole_header_id(id4, "src", P, v3), v3).unwrap(),
        SlaveReply::Send(msgs) if msgs.is_empty()
    ));
    assert_eq!(fs::read(a.local("src").join("x")).unwrap(), v3);

    assert!(matches!(
        a.finish_apply_bulk(outcome3).unwrap(),
        SlaveReply::Send(msgs) if matches!(
            &msgs[..],
            [ProtocolMessage::TransferResult(TransferResult {
                id,
                outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                ..
            })] if *id == id3
        )
    ));

    // 4. Genuine SizeMismatch terminal failure is cached and replayed on duplicate bulk.
    let lied_body = b"five!";
    let bogus = FileMetadata::file(999, MTIME + 30, 0o100644, hash_bytes(lied_body));
    let id_bad = match &a.send(announce("src", "/src/lied", bogus, None))[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let hdr_bad = whole_header_id(id_bad, "src", "/src/lied", lied_body);
    for _ in 0..2 {
        assert!(matches!(
            a.apply_bulk(hdr_bad.clone(), lied_body).unwrap(),
            SlaveReply::Send(msgs) if matches!(
                &msgs[..],
                [ProtocolMessage::TransferResult(TransferResult {
                    id,
                    outcome: TransferOutcome::Failed(TransferFailure::SizeMismatch { got: 5, want: 999 }),
                    ..
                })] if *id == id_bad
            )
        ));
    }

    // 5. Disconnect / reset_session_state clears completed_inbound so old id1 no longer silently acks.
    a.reset_session_state();
    assert!(matches!(
        a.apply_bulk(hdr1, v1).unwrap(),
        SlaveReply::Send(msgs) if matches!(
            &msgs[..],
            [ProtocolMessage::TransferResult(TransferResult {
                id,
                outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                ..
            })] if *id == id1
        )
    ));
}

#[test]
fn recovery_with_replaced_parent() {
    let s = SyncSandbox::new();
    let cfg = two_slave_master_config(&s);
    let root = s.central_root();
    {
        let (_db, mut m) = open_persistent_master(&s, &cfg);
        m.sub_alice();
        let basis = m.seed_file(ALICE, "src", P, b"basis");
        let slot = plant_master_displaced_v2(
            &root,
            "disp-restart",
            arborsync_core::MutationId::random(),
            "disp-restart.entry",
            b"concurrent edit",
            p(P),
            None,
            None,
            Some(basis),
        );
        fs::rename(root.join("src/x"), slot).unwrap();
        fs::rename(root.join("src"), root.join("old")).unwrap();
        fs::write(root.join("src"), b"new file").unwrap();
    }
    let (_db, _m) = open_persistent_master(&s, &cfg);
    assert_eq!(fs::read(root.join("src")).unwrap(), b"new file");
    assert!(
        root.join(".arborsync-tmp/retained/disp-restart.entry")
            .exists()
    );
}

#[test]
fn master_open_with_obstructed_symlink_and_file_ancestors_quarantines_and_reopens_cleanly() {
    use std::os::unix::fs::symlink;

    let s = SyncSandbox::new();
    let cfg = two_slave_master_config(&s);
    let root = s.central_root();
    let outside = s.path().join("external_dir");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("sentinel.txt"), b"outside-untouched").unwrap();
    let dangling_target = s.path().join("dangling_nonexistent");

    {
        let (_db, mut m) = open_persistent_master(&s, &cfg);
        m.sub_alice();
        let basis = m.seed_file(ALICE, "src", P, b"basis");

        // 1. RestoreIfMissing with symlink ancestor pointing outside central root (`/ext/x` and `/ext_deep/sub/x`).
        symlink(&outside, root.join("ext")).unwrap();
        plant_master_displaced_v2(
            &root,
            "disp-ext",
            arborsync_core::MutationId::random(),
            "disp-ext.entry",
            b"ext-displaced-bytes",
            p("/ext/x"),
            None,
            None,
            Some(basis.clone()),
        );
        symlink(&outside, root.join("ext_deep")).unwrap();
        plant_master_displaced_v2(
            &root,
            "disp-ext-deep",
            arborsync_core::MutationId::random(),
            "disp-ext-deep.entry",
            b"ext-deep-bytes",
            p("/ext_deep/sub/x"),
            None,
            None,
            Some(basis.clone()),
        );

        // 2. RestoreIfMissing with dangling symlink ancestor (`/dangling/x`).
        symlink(&dangling_target, root.join("dangling")).unwrap();
        plant_master_displaced_v2(
            &root,
            "disp-dangling",
            arborsync_core::MutationId::random(),
            "disp-dangling.entry",
            b"dangling-displaced-bytes",
            p("/dangling/x"),
            None,
            None,
            Some(basis.clone()),
        );

        // 3. Master RollbackCheck with regular-file ancestor AND external symlink ancestor.
        fs::write(root.join("rb_file"), b"replacement-file").unwrap();
        plant_rollback_check_edited_v2(
            &root,
            "disp-rb-file",
            arborsync_core::MutationId::random(),
            "disp-rb-file.entry",
            b"staged-file",
            b"user-edit-rb-file",
            p("/rb_file/x"),
            None,
        );
        symlink(&outside, root.join("rb_sym")).unwrap();
        plant_rollback_check_edited_v2(
            &root,
            "disp-rb-sym",
            arborsync_core::MutationId::random(),
            "disp-rb-sym.entry",
            b"staged-sym",
            b"user-edit-rb-sym",
            p("/rb_sym/x"),
            None,
        );

        // 4. RestoreIfMissing with missing (non-obstructed) intermediate parent (`/missing/sub/ok.txt`).
        plant_master_displaced_v2(
            &root,
            "disp-missing-ok",
            arborsync_core::MutationId::random(),
            "disp-missing-ok.entry",
            b"restored-through-missing-parent",
            p("/missing/sub/ok.txt"),
            None,
            None,
            Some(basis),
        );
    }

    // First restart: Master::open MUST succeed cleanly.
    {
        let (_db, _m) = open_persistent_master(&s, &cfg);
        assert_eq!(
            fs::read(outside.join("sentinel.txt")).unwrap(),
            b"outside-untouched"
        );
        assert!(!outside.join("x").exists());
        assert!(!outside.join("sub").exists());
        assert!(!dangling_target.exists());
        assert!(
            fs::symlink_metadata(root.join("ext"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            fs::symlink_metadata(root.join("dangling"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(root.join("rb_file")).unwrap(), b"replacement-file");

        let retained = root.join(".arborsync-tmp/retained");
        assert!(!root.join(".arborsync-tmp/displaced").exists());
        assert_eq!(
            fs::read(retained.join("disp-ext.entry")).unwrap(),
            b"ext-displaced-bytes"
        );
        assert_eq!(
            fs::read(retained.join("disp-ext-deep.entry")).unwrap(),
            b"ext-deep-bytes"
        );
        assert_eq!(
            fs::read(retained.join("disp-dangling.entry")).unwrap(),
            b"dangling-displaced-bytes"
        );
        assert_eq!(
            fs::read(retained.join("disp-rb-file.entry")).unwrap(),
            b"user-edit-rb-file"
        );
        assert_eq!(
            fs::read(retained.join("disp-rb-sym.entry")).unwrap(),
            b"user-edit-rb-sym"
        );
        assert_eq!(
            fs::read(root.join("missing/sub/ok.txt")).unwrap(),
            b"restored-through-missing-parent"
        );
    }

    // Second restart after quarantine MUST remain completely clean and idempotent.
    let (_db, _m) = open_persistent_master(&s, &cfg);
    assert!(!outside.join("x").exists());
    assert!(!outside.join("sub").exists());
    assert_eq!(fs::read(root.join("rb_file")).unwrap(), b"replacement-file");
    assert_eq!(
        fs::read(root.join(".arborsync-tmp/retained/disp-ext.entry")).unwrap(),
        b"ext-displaced-bytes"
    );
    assert_eq!(
        fs::read(root.join("missing/sub/ok.txt")).unwrap(),
        b"restored-through-missing-parent"
    );
}

#[test]
fn slave_open_with_obstructed_rollback_check_ancestors_rescues_and_reopens_cleanly() {
    use std::os::unix::fs::symlink;

    use arborsync_core::config::LoadedSlave;
    use arborsync_core::slave::Slave;
    use arborsync_core::storage::{MutationId, RedbStorage};

    let s = SyncSandbox::new();
    let local_src = s.path().join("alice-src");
    fs::create_dir_all(&local_src).unwrap();
    let outside = s.path().join("slave_outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep.txt"), b"external-keep").unwrap();
    let cfg_path = s.write_slave_checkouts("dev-alice", &[("src", "/src", &local_src)]);
    let db_path = s.slave_db("dev-alice");

    {
        let store = RedbStorage::open(&db_path).unwrap();
        let _slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), store).unwrap();

        fs::write(local_src.join("file_anc"), b"slave-new-file").unwrap();
        symlink(&outside, local_src.join("sym_anc")).unwrap();

        plant_rollback_check_edited_v2(
            &local_src,
            "disp-slave-rb-file",
            MutationId::random(),
            "disp-slave-rb-file.entry",
            b"staged-file",
            b"slave-user-edit-file",
            p("/file_anc/x"),
            Some(p("/src/file_anc/x")),
        );
        plant_rollback_check_edited_v2(
            &local_src,
            "disp-slave-rb-sym",
            MutationId::random(),
            "disp-slave-rb-sym.entry",
            b"staged-sym",
            b"slave-user-edit-sym",
            p("/sym_anc/x"),
            Some(p("/src/sym_anc/x")),
        );
    }

    // First Slave::open MUST succeed cleanly and rescue both edits into `.arborsync-conflicts/`.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let _slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), store).unwrap();
    }
    assert_eq!(
        fs::read(local_src.join("file_anc")).unwrap(),
        b"slave-new-file"
    );
    assert!(
        fs::symlink_metadata(local_src.join("sym_anc"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!outside.join("x").exists());
    assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"external-keep");
    assert!(!local_src.join(".arborsync-tmp").exists());

    let sc_file = conflict_sidecar_path(
        &local_src,
        &p("/src/file_anc/x"),
        &hash_bytes(b"slave-user-edit-file"),
    );
    let sc_sym = conflict_sidecar_path(
        &local_src,
        &p("/src/sym_anc/x"),
        &hash_bytes(b"slave-user-edit-sym"),
    );
    assert_eq!(fs::read(&sc_file).unwrap(), b"slave-user-edit-file");
    assert_eq!(fs::read(&sc_sym).unwrap(), b"slave-user-edit-sym");

    // Second Slave::open MUST remain clean and idempotent.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let _slave = Slave::open(LoadedSlave::load(&cfg_path).unwrap(), store).unwrap();
    }
    assert_eq!(
        fs::read(local_src.join("file_anc")).unwrap(),
        b"slave-new-file"
    );
    assert_eq!(fs::read(&sc_file).unwrap(), b"slave-user-edit-file");
    assert_eq!(fs::read(&sc_sym).unwrap(), b"slave-user-edit-sym");
    assert!(!local_src.join(".arborsync-tmp").exists());
}

#[test]
fn master_active_recovery_large_batch_scales_linearly() {
    use std::time::{Duration, Instant};

    use arborsync_core::SubtreeRoot;
    use arborsync_core::master::Reply as MasterReply;
    use arborsync_core::protocol::TransferId;
    use arborsync_core::recovery::RecoveryPhaseView;
    use arborsync_core::storage::CheckoutId;

    let s = SyncSandbox::new();
    let mut m = alice_master(&s, MemoryContent::new());
    m.sub_alice();

    // Pre-seed a set of obsolete central files + a directory that will be replaced
    // by a file during active recovery, plus ASCII-adjacent sibling files.
    let stale_count = 60usize;
    let restore_count = 500usize;
    let mut next_tid = 1u64;
    let mut alloc_tid = || {
        let id = TransferId(next_tid);
        next_tid += 1;
        id
    };

    for i in 0..stale_count {
        let rel = format!("src/stale/old_{i:04}.txt");
        let host = s.central_root().join(&rel);
        fs::create_dir_all(host.parent().unwrap()).unwrap();
        fs::write(&host, format!("stale-{i}")).unwrap();
    }
    for (rel, body) in [
        ("src/edge/a/nested/leaf.txt", "nested-before"),
        ("src/edge/a-1", "sibling-dash"),
        ("src/edge/a.txt", "sibling-dot"),
        ("src/edge/a0", "sibling-zero"),
    ] {
        let host = s.central_root().join(rel);
        fs::create_dir_all(host.parent().unwrap()).unwrap();
        fs::write(&host, body).unwrap();
    }
    m.rescan().unwrap();

    let epoch_id = start_armed_src_recovery(&mut m, "/src", "rec-scale001");
    let started = Instant::now();

    // 1. Pipeline all 500 RecoveryPushes first so `Master::pending` holds 500
    //    entries simultaneously while RecoveryDeletes execute (exercising both
    //    O(log P) `BulkApplyTracker::remove_by_prefix` and O(log N) `ObservedTree`).
    let mut pending_pushes: Vec<(TransferId, String, Vec<u8>)> = Vec::with_capacity(restore_count);
    for i in 0..restore_count {
        let path_str = format!("/src/batch/d{:02}/file_{i:04}.txt", i / 50);
        let body = format!("restored-body-{i}").into_bytes();
        let tid = alloc_tid();
        let reply = m
            .handle(
                ALICE,
                ProtocolMessage::RecoveryPush {
                    transfer_id: tid,
                    checkout_id: "src".into(),
                    epoch_id,
                    path: p(&path_str),
                    new: file_meta(&body),
                },
            )
            .unwrap();
        let pull_id = match reply {
            MasterReply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) => transfer_id,
            other => panic!("expected SignatureRequest for {path_str}, got {other:?}"),
        };
        pending_pushes.push((pull_id, path_str, body));
    }

    // 2. Delete all 60 obsolete files while the 500 pushes remain pending in `Master::pending`.
    for i in 0..stale_count {
        let path_str = format!("/src/stale/old_{i:04}.txt");
        let reply = m
            .handle(
                ALICE,
                ProtocolMessage::RecoveryDelete {
                    transfer_id: alloc_tid(),
                    checkout_id: "src".into(),
                    epoch_id,
                    path: p(&path_str),
                    recursive: false,
                },
            )
            .unwrap();
        assert!(
            matches!(
                reply,
                MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                    outcome: TransferOutcome::Accepted(None),
                    ..
                }))
            ),
            "expected Accepted delete for {path_str}, got {reply:?}"
        );
    }
    // Remove the now-empty `/src/stale` directory too.
    let stale_dir_reply = m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryDelete {
                transfer_id: alloc_tid(),
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src/stale"),
                recursive: true,
            },
        )
        .unwrap();
    assert!(matches!(
        stale_dir_reply,
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(None),
            ..
        }))
    ));

    // 3. Apply all 500 bulk bodies (with an intervening `rescan()` mid-batch to
    //    verify `ObservedTree` stays aligned with disk across periodic rescans).
    for (idx, (pull_id, path_str, body)) in pending_pushes.iter().enumerate() {
        let reply = m
            .apply_bulk(
                ALICE,
                whole_header_id(*pull_id, "src", path_str, body),
                body,
            )
            .unwrap();
        assert!(
            matches!(
                reply,
                MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                    outcome: TransferOutcome::Accepted(Some(_)),
                    ..
                }))
            ),
            "expected Accepted for {path_str}, got {reply:?}"
        );
        if idx == restore_count / 2 {
            m.rescan().unwrap();
        }
    }

    // 4. Replace directory `/src/edge/a` (which had `/src/edge/a/nested/leaf.txt`)
    //    with a regular file, verifying strict descendants are pruned while
    //    ASCII-adjacent siblings (`a-1`, `a.txt`, `a0`) remain untouched.
    let replace_body = b"a-is-now-a-file";
    let replace_reply = m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryPush {
                transfer_id: alloc_tid(),
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src/edge/a"),
                new: file_meta(replace_body),
            },
        )
        .unwrap();
    let replace_pull_id = match replace_reply {
        MasterReply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) => transfer_id,
        other => panic!("expected SignatureRequest for /src/edge/a, got {other:?}"),
    };
    let replace_done = m
        .apply_bulk(
            ALICE,
            whole_header_id(replace_pull_id, "src", "/src/edge/a", replace_body),
            replace_body,
        )
        .unwrap();
    assert!(matches!(
        replace_done,
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(Some(_)),
            ..
        }))
    ));

    // Intervening full rescan after all writes/deletes must stay consistent with
    // `ObservedTree` and allow clean sealing.
    m.rescan().unwrap();
    assert_eq!(
        m.recovery_status()[0].writes_applied,
        (stale_count + 1 + restore_count + 1) as u64
    );

    let expected_root = m
        .storage_handle()
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .map(SubtreeRoot::from);
    let seal_reply = m
        .handle(
            ALICE,
            ProtocolMessage::RecoveryRootReport {
                checkout_id: "src".into(),
                epoch_id,
                path: p("/src"),
                root: expected_root,
                rescan_complete: true,
            },
        )
        .unwrap();
    assert!(
        matches!(
            seal_reply,
            MasterReply::Send(ProtocolMessage::RootAck { matched: true, .. })
        ),
        "expected clean seal after large recovery batch, got {seal_reply:?}"
    );
    let elapsed = started.elapsed();
    eprintln!(
        "end-to-end active recovery batch (500 pushes + 61 deletes + 2 rescans + seal): {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "500-file active recovery batch took unexpectedly long: {elapsed:?}"
    );

    let views = m.recovery_status();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].phase, RecoveryPhaseView::Sealed);

    // Spot-check restored files, removed stale files, dir->file replacement, and siblings.
    assert!(!s.central_root().join("src/stale").exists());
    assert_eq!(
        fs::read(s.central_root().join("src/batch/d00/file_0000.txt")).unwrap(),
        b"restored-body-0"
    );
    assert_eq!(
        fs::read(s.central_root().join("src/batch/d09/file_0499.txt")).unwrap(),
        b"restored-body-499"
    );
    assert_eq!(
        fs::read(s.central_root().join("src/edge/a")).unwrap(),
        replace_body
    );
    assert_eq!(m.meta(&p("/src/edge/a/nested/leaf.txt")).unwrap(), None);
    assert_eq!(
        fs::read(s.central_root().join("src/edge/a-1")).unwrap(),
        b"sibling-dash"
    );
    assert_eq!(
        fs::read(s.central_root().join("src/edge/a.txt")).unwrap(),
        b"sibling-dot"
    );
    assert_eq!(
        fs::read(s.central_root().join("src/edge/a0")).unwrap(),
        b"sibling-zero"
    );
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

    let reply = a.send(dir_list_resp(
        "src",
        "/src",
        None,
        vec![dir_child_dir(
            "x",
            arborsync_core::merkle::empty_dir_node(),
        )],
        false,
    ));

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
    assert!(!disk_md.file_type().is_symlink(), "disk must not remain a symlink");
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

    let _reply = a.send(dir_list_resp(
        "src",
        "/src",
        None,
        vec![dir_child_dir(
            "x",
            arborsync_core::merkle::empty_dir_node(),
        )],
        false,
    ));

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

    let _reply = a.send(dir_list_resp(
        "src",
        "/src",
        None,
        vec![dir_child_dir(
            "x",
            arborsync_core::merkle::empty_dir_node(),
        )],
        false,
    ));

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

    let _reply = a.send(dir_list_resp(
        "src",
        "/src",
        None,
        vec![dir_child_dir(
            "x",
            arborsync_core::merkle::empty_dir_node(),
        )],
        false,
    ));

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
    assert_eq!(disk_md.permissions().mode() & 0o7777, 0o750);
    assert_eq!(
        fs::read(host.join("keep.txt")).unwrap(),
        b"local-child-data"
    );
    let idx = a.meta("src", &p(P)).unwrap().expect("dir must be indexed");
    assert!(idx.is_dir(), "index must record a dir, got {idx:?}");
    assert_eq!(idx.mode() & 0o7777, 0o750);
}

#[test]
fn master_duplicate() {
    use std::io::Write;
    use arborsync_core::master::Reply;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let body = b"right";
    let (id, _, _) = m.expect_sig_req(
        ALICE,
        ProtocolMessage::FileAnnounce {
            transfer_id: arborsync_core::protocol::TransferId(11),
            checkout_id: "src".into(),
            path: p(P),
            new: file_meta(body),
            basis: None,
        },
    );
    let h = whole_header_id(id, "src", P, body);
    let arborsync_core::master::ApplyBulkPlan::Reconstruct(job) =
        m.prepare_apply_bulk(ALICE, h.clone()).unwrap()
    else {
        panic!()
    };
    let mut st = job.open_stage().unwrap();
    st.write_all(b"wrong").unwrap();
    let failure = job.complete_whole(st);
    let ok = m.apply_bulk(ALICE, h, body).unwrap();
    let late = m.finish_apply_bulk(ALICE, failure).unwrap();
    assert!(matches!(
        ok,
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        }))
    ));
    assert!(matches!(
        late,
        Reply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        }))
    ));
}

#[test]
fn slave_duplicate() {
    use std::io::Write;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let body = b"right";
    let msg = a.send(announce("src", P, file_meta(body), None));
    let [
        ProtocolMessage::SignatureRequest {
            transfer_id: id, ..
        },
    ] = msg.as_slice()
    else {
        panic!()
    };
    let h = whole_header_id(*id, "src", P, body);
    let arborsync_core::slave::ApplyBulkPlan::Reconstruct(job) =
        a.prepare_apply_bulk(h.clone()).unwrap()
    else {
        panic!()
    };
    let mut st = job.open_stage().unwrap();
    st.write_all(b"wrong").unwrap();
    let failure = job.complete_whole(st);
    let ok = a.apply_bulk(h, body).unwrap();
    assert!(matches!(ok, arborsync_core::slave::Reply::Send(ref v) if v.is_empty()));
    let late = a.finish_apply_bulk(failure).unwrap();
    assert!(matches!(late, arborsync_core::slave::Reply::Send(ref v) if v.is_empty()));
}

#[test]
fn concurrent_failed_duplicate_after_invalidated_transfer_returns_unknown_transfer() {
    use std::io::Write;
    use arborsync_core::master::Reply as MasterReply;
    use arborsync_core::protocol::TransferId;
    use arborsync_core::slave::Reply as SlaveReply;

    // 1. Master: an invalidated/never-committed transfer whose failed reconstruction
    //    finishes late MUST return Failed(UnknownTransfer), even if central disk now
    //    holds identical bytes from a separate transfer.
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_both();
    let body = b"right-bytes";
    let meta1 = file_meta_at(body, MTIME, 0o100644);
    let (id1, _, _) = m.expect_sig_req(
        ALICE,
        ProtocolMessage::FileAnnounce {
            transfer_id: TransferId(31),
            checkout_id: "src".into(),
            path: p(P),
            new: meta1,
            basis: None,
        },
    );
    let h1 = whole_header_id(id1, "src", P, body);
    let arborsync_core::master::ApplyBulkPlan::Reconstruct(mjob) =
        m.prepare_apply_bulk(ALICE, h1).unwrap()
    else {
        panic!("expected Reconstruct on master");
    };
    let mut mst = mjob.open_stage().unwrap();
    mst.write_all(b"corrupt").unwrap();
    let m_late_failure = mjob.complete_whole(mst);

    // Invalidate id1 without committing it: Alice cancels with MissingHash,
    // and Backup commits the exact same bytes to central disk.
    m.handle(
        ALICE,
        ProtocolMessage::transfer_failed(id1, "src", p(P), TransferFailure::MissingHash),
    )
    .unwrap();
    m.seed_file(BACKUP, "bak", P, body);
    assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), body);

    let m_late = m.finish_apply_bulk(ALICE, m_late_failure).unwrap();
    assert!(
        matches!(
            m_late,
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                id,
                ref checkout_id,
                ref path,
                outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
            })) if id == id1 && checkout_id == "src" && path == &p(P)
        ),
        "invalidated master transfer must return UnknownTransfer, got {m_late:?}"
    );

    // 2. Slave: an invalidated/never-committed inbound transfer whose failed
    //    reconstruction finishes late MUST return Failed(UnknownTransfer), even
    //    if local disk holds identical bytes from a superseding transfer.
    let mut a = alice_slave(&s, MemoryContent::new());
    let msg = a.send(announce("src", P, file_meta_at(body, MTIME, 0o100644), None));
    let [ProtocolMessage::SignatureRequest { transfer_id: sid1, .. }] = msg.as_slice() else {
        panic!("expected SignatureRequest on slave, got {msg:?}");
    };
    let arborsync_core::slave::ApplyBulkPlan::Reconstruct(sjob) = a
        .prepare_apply_bulk(whole_header_id(*sid1, "src", P, body))
        .unwrap()
    else {
        panic!("expected Reconstruct on slave");
    };
    let mut sst = sjob.open_stage().unwrap();
    sst.write_all(b"corrupt").unwrap();
    let s_late_failure = sjob.complete_whole(sst);

    // Supersede sid1 with a fresh announce + commit of the exact same bytes under sid2.
    let msg2 = a.send(announce("src", P, file_meta_at(body, MTIME + 10, 0o100644), None));
    let [ProtocolMessage::SignatureRequest { transfer_id: sid2, .. }] = msg2.as_slice() else {
        panic!("expected second SignatureRequest on slave, got {msg2:?}");
    };
    assert_ne!(*sid1, *sid2);
    assert!(matches!(
        a.apply_bulk(whole_header_id(*sid2, "src", P, body), body)
            .unwrap(),
        SlaveReply::Send(ref v) if v.is_empty()
    ));
    assert_eq!(fs::read(a.local("src").join("x")).unwrap(), body);

    let s_late = a.finish_apply_bulk(s_late_failure).unwrap();
    assert!(
        matches!(
            s_late,
            SlaveReply::Send(ref v) if matches!(
                v.as_slice(),
                [ProtocolMessage::TransferResult(TransferResult {
                    id,
                    checkout_id,
                    path,
                    outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                })] if id == sid1 && checkout_id == "src" && path == &p(P)
            )
        ),
        "invalidated slave transfer must return UnknownTransfer, got {s_late:?}"
    );
}

#[test]
fn concurrent_duplicate_after_terminal_keep_live_replays_keep_live() {
    use std::io::Write;
    use arborsync_core::master::Reply as MasterReply;
    use arborsync_core::protocol::TransferId;
    use arborsync_core::slave::Reply as SlaveReply;

    // 1. Master: concurrent duplicate jobs (both Failed and Ready) arriving after
    //    terminal KeepLive MUST replay Failed(KeepLive), never UnknownTransfer or Accepted.
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let body = b"keep-live-payload";
    let (id, _, _) = m.expect_sig_req(
        ALICE,
        ProtocolMessage::FileAnnounce {
            transfer_id: TransferId(41),
            checkout_id: "src".into(),
            path: p(P),
            new: file_meta(body),
            basis: None,
        },
    );
    let h = whole_header_id(id, "src", P, body);

    let arborsync_core::master::ApplyBulkPlan::Reconstruct(m_job_fail) =
        m.prepare_apply_bulk(ALICE, h.clone()).unwrap()
    else {
        panic!("expected Reconstruct");
    };
    let arborsync_core::master::ApplyBulkPlan::Reconstruct(m_job_ready) =
        m.prepare_apply_bulk(ALICE, h.clone()).unwrap()
    else {
        panic!("expected Reconstruct");
    };
    let mut mst = m_job_fail.open_stage().unwrap();
    mst.write_all(b"corrupt-late").unwrap();
    let m_late_fail = m_job_fail.complete_whole(mst);
    let mut mst_ok = m_job_ready.open_stage().unwrap();
    mst_ok.write_all(body).unwrap();
    let m_late_ready = m_job_ready.complete_whole(mst_ok);

    // First bad bulk -> Retry; second bad bulk -> terminal Failed(KeepLive).
    assert!(matches!(
        m.apply_bulk(ALICE, h.clone(), b"bad-1").unwrap(),
        MasterReply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. })
            if transfer_id == id
    ));
    assert!(matches!(
        m.apply_bulk(ALICE, h.clone(), b"bad-2").unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id: rid,
            checkout_id,
            path,
            outcome: TransferOutcome::Failed(TransferFailure::KeepLive),
        })) if rid == id && checkout_id == "src" && path == p(P)
    ));

    // Late Failed, late Ready, and fresh duplicate bulk all replay Failed(KeepLive).
    for reply in [
        m.finish_apply_bulk(ALICE, m_late_fail).unwrap(),
        m.finish_apply_bulk(ALICE, m_late_ready).unwrap(),
        m.apply_bulk(ALICE, h, body).unwrap(),
    ] {
        assert!(
            matches!(
                reply,
                MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                    id: rid,
                    ref checkout_id,
                    ref path,
                    outcome: TransferOutcome::Failed(TransferFailure::KeepLive),
                })) if rid == id && checkout_id == "src" && path == &p(P)
            ),
            "expected replayed Failed(KeepLive) on master, got {reply:?}"
        );
    }
    assert!(!s.central_root().join("src/x").exists());

    // 2. Slave: concurrent duplicate jobs (both Failed and Ready) arriving after
    //    terminal KeepLive MUST replay Failed(KeepLive), never UnknownTransfer or empty ack.
    let mut a = alice_slave(&s, MemoryContent::new());
    let msg = a.send(announce("src", P, file_meta(body), None));
    let [ProtocolMessage::SignatureRequest { transfer_id: sid, .. }] = msg.as_slice() else {
        panic!("expected SignatureRequest on slave, got {msg:?}");
    };
    let sh = whole_header_id(*sid, "src", P, body);

    let arborsync_core::slave::ApplyBulkPlan::Reconstruct(s_job_fail) =
        a.prepare_apply_bulk(sh.clone()).unwrap()
    else {
        panic!("expected Reconstruct");
    };
    let arborsync_core::slave::ApplyBulkPlan::Reconstruct(s_job_ready) =
        a.prepare_apply_bulk(sh.clone()).unwrap()
    else {
        panic!("expected Reconstruct");
    };
    let mut sst = s_job_fail.open_stage().unwrap();
    sst.write_all(b"corrupt-late").unwrap();
    let s_late_fail = s_job_fail.complete_whole(sst);
    let mut sst_ok = s_job_ready.open_stage().unwrap();
    sst_ok.write_all(body).unwrap();
    let s_late_ready = s_job_ready.complete_whole(sst_ok);

    // First bad bulk -> Retry; second bad bulk -> terminal Failed(KeepLive).
    assert!(matches!(
        a.apply_bulk(sh.clone(), b"bad-1").unwrap(),
        SlaveReply::Send(ref v) if matches!(
            v.as_slice(),
            [ProtocolMessage::SignatureRequest { transfer_id, .. }] if transfer_id == sid
        )
    ));
    assert!(matches!(
        a.apply_bulk(sh.clone(), b"bad-2").unwrap(),
        SlaveReply::Send(ref v) if matches!(
            v.as_slice(),
            [ProtocolMessage::TransferResult(TransferResult {
                id: rid,
                checkout_id,
                path,
                outcome: TransferOutcome::Failed(TransferFailure::KeepLive),
            })] if rid == sid && checkout_id == "src" && path == &p(P)
        )
    ));

    // Late Failed, late Ready, and fresh duplicate bulk all replay Failed(KeepLive).
    for reply in [
        a.finish_apply_bulk(s_late_fail).unwrap(),
        a.finish_apply_bulk(s_late_ready).unwrap(),
        a.apply_bulk(sh, body).unwrap(),
    ] {
        assert!(
            matches!(
                reply,
                SlaveReply::Send(ref v) if matches!(
                    v.as_slice(),
                    [ProtocolMessage::TransferResult(TransferResult {
                        id: rid,
                        checkout_id,
                        path,
                        outcome: TransferOutcome::Failed(TransferFailure::KeepLive),
                    })] if rid == sid && checkout_id == "src" && path == &p(P)
                )
            ),
            "expected replayed Failed(KeepLive) on slave, got {reply:?}"
        );
    }
    assert!(!a.local("src").join("x").exists());
}

#[test]
fn post_crash_directory_mode_change() {
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };
    let s = SyncSandbox::new();
    let cfg = two_slave_master_config(&s);
    let root = s.central_root();
    let target = root.join("src/x");
    {
        let (_db, mut m) = open_persistent_master(&s, &cfg);
        m.sub_alice();
        let basis = m.seed_file(ALICE, "src", P, b"basis");
        let prev = root.join("src/prev");
        fs::rename(&target, &prev).unwrap();
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let md = fs::metadata(&target).unwrap();
        let slot = plant_master_displaced_v2(
            &root,
            "disp-restart",
            arborsync_core::MutationId::random(),
            "disp-restart.entry",
            b"basis",
            p(P),
            Some((md.dev(), md.ino())),
            Some(dir_meta()),
            Some(basis),
        );
        fs::rename(prev, slot).unwrap();
    }
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    let (_db, _m) = open_persistent_master(&s, &cfg);
    assert!(target.is_dir(), "new target: {:?}", fs::read(&target));
    assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o700);
    // Displaced original must also be preserved in Bucket C (`retained/`).
    let retained = root.join(".arborsync-tmp/retained/disp-restart.entry");
    assert_eq!(fs::read(&retained).unwrap(), b"basis");
}

#[test]
fn changed_during_sidecar() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();
    let h = host.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !root.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::remove_dir(&h).unwrap();
        fs::write(&h, b"new user file").unwrap();
    });
    let reply = a.send(dir_list_resp(
        "src",
        "/src",
        None,
        vec![dir_child_dir("x", arborsync_core::merkle::empty_dir_node())],
        false,
    ));
    t.join().unwrap();
    let index = a.meta("src", &p(P)).unwrap();
    assert!(
        !index.as_ref().is_some_and(|m| m.is_dir()),
        "index must not record fabricated dir: {index:?}"
    );
    assert_eq!(fs::read(&host).unwrap(), b"new user file");
    // Must NOT have requested children for the diverged non-dir path:
    assert!(
        !reply.iter().any(|m| matches!(
            m,
            ProtocolMessage::DirListRequest { path, .. } if path == &p(P)
        )),
        "should not request DirList for diverged path: {reply:?}"
    );
    // Conflict sidecar for the displaced 16MB file must exist and .arborsync-tmp/displaced must be clean!
    let conflicts_dir = a.local("src").join(".arborsync-conflicts/src");
    let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(conflict_entries.len(), 1, "expected 1 conflict sidecar: {conflict_entries:?}");
    assert_eq!(
        fs::metadata(&conflict_entries[0]).unwrap().len(),
        16 * 1024 * 1024
    );
    assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());

    // Draining pending hashes scheduled by the divergence must observe
    // "new user file" and announce it cleanly to the master.
    let announced = a.drain_hashes().unwrap();
    assert!(
        announced.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && !new.is_dir() && new.content_hash() == hash_bytes(b"new user file")
        )),
        "draining hashes after divergence must announce the new user file: {announced:?}"
    );
    let indexed_after = a.meta("src", &p(P)).unwrap().expect("new file indexed");
    assert!(!indexed_after.is_dir());
    assert_eq!(indexed_after.content_hash(), hash_bytes(b"new user file"));
}

#[test]
fn changed_during_sidecar_rescan_also_announces_new_file() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();
    let h = host.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !root.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::remove_dir(&h).unwrap();
        fs::write(&h, b"new user file via rescan").unwrap();
    });
    let reply = a.send(dir_list_resp(
        "src",
        "/src",
        None,
        vec![dir_child_dir("x", arborsync_core::merkle::empty_dir_node())],
        false,
    ));
    t.join().unwrap();
    assert!(
        !reply.iter().any(|m| matches!(
            m,
            ProtocolMessage::DirListRequest { path, .. } if path == &p(P)
        )),
        "should not request DirList for diverged path: {reply:?}"
    );

    // Simulate a reconnect before the queued hash ran: SubscribeAck clears
    // outbound/hash state and starts a fresh rescan, which must observe and
    // announce the real user file cleanly.
    let mut rescan_msgs = a.send(subscribe_ack_empty("src", "/src"));
    rescan_msgs.extend(a.finish_crawl().unwrap());
    assert!(
        rescan_msgs.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P)
                    && !new.is_dir()
                    && new.content_hash() == hash_bytes(b"new user file via rescan")
        )),
        "rescan after divergence must announce the new user file: {rescan_msgs:?}"
    );
    let indexed = a.meta("src", &p(P)).unwrap().expect("rescan indexed new file");
    assert!(!indexed.is_dir());
    assert_eq!(
        indexed.content_hash(),
        hash_bytes(b"new user file via rescan")
    );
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
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let body = b"data";
    let (id, _, _) = m.expect_sig_req(
        ALICE,
        decode_control(
            &encode_control(&ProtocolMessage::FileAnnounce {
                transfer_id: TransferId(11),
                checkout_id: "src".into(),
                path: p(P),
                new: file_meta_at(body, MTIME, mode),
                basis: None,
            })
            .unwrap(),
        )
        .unwrap()
        .0,
    );
    let _reply = m
        .apply_bulk(ALICE, whole_header_id(id, "src", P, body), body)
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
        let mut frame = encode_control(&ProtocolMessage::FileAnnounce {
            transfer_id: TransferId(transfer_id),
            checkout_id: "src".into(),
            path: p(path),
            new: canonical.clone(),
            basis: None,
        })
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
    let (file_id, _, _) = m.expect_sig_req(ALICE, file_msg);
    let reply = m
        .apply_bulk(ALICE, whole_header_id(file_id, "src", file_path, body), body)
        .unwrap();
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
    let (link_id, _, _) = m.expect_sig_req(ALICE, link_msg);
    let reply = m
        .apply_bulk(
            ALICE,
            whole_header_id(link_id, "src", link_path, target),
            target,
        )
        .unwrap();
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

#[test]
fn active_after_duplicate_cancel() {
    use arborsync_core::master::ApplyBulkPlan;
    use std::time::{Duration, Instant};
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let body = b"data";
    let (id, _, _) = m.expect_sig_req(ALICE, announce("src", P, file_meta(body), None));
    let h = whole_header_id(id, "src", P, body);
    let ApplyBulkPlan::Reconstruct(first) = m.prepare_apply_bulk(ALICE, h.clone()).unwrap() else {
        panic!()
    };
    let ApplyBulkPlan::Reconstruct(second) = m.prepare_apply_bulk(ALICE, h).unwrap() else {
        panic!()
    };
    let first_id = first.job_id();
    let second_id = second.job_id();
    let future = Instant::now() + Duration::from_secs(60);
    assert!(m.reask_idle(ALICE, future).is_empty());
    drop(first);
    m.cancel_apply_job(&(ALICE, id), first_id);
    let reasked = m.reask_idle(ALICE, future);
    assert!(reasked.is_empty());
    drop(second);
    m.cancel_apply_job(&(ALICE, id), second_id);
    assert_eq!(m.reask_idle(ALICE, future).len(), 1);
}

#[test]
fn drop_first_then_second_retries_releases_active_jobs() {
    use arborsync_core::master::{ApplyBulkPlan, Reply as MasterReply};
    use std::io::Write;
    use std::time::{Duration, Instant};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();

    // 1. Automatic RAII release: drop(first) WITHOUT any manual cancel_apply_job,
    //    then second finishes with Retry -> active_jobs is empty so reask_idle emits 1 request.
    let body1 = b"raii-drop-then-retry";
    let (id1, _, _) = m.expect_sig_req(ALICE, announce("src", "/src/r1", file_meta(body1), None));
    let h1 = whole_header_id(id1, "src", "/src/r1", body1);
    let ApplyBulkPlan::Reconstruct(first1) = m.prepare_apply_bulk(ALICE, h1.clone()).unwrap()
    else {
        panic!("expected Reconstruct for first1");
    };
    let ApplyBulkPlan::Reconstruct(second1) = m.prepare_apply_bulk(ALICE, h1).unwrap() else {
        panic!("expected Reconstruct for second1");
    };
    let future = Instant::now() + Duration::from_secs(60);
    assert!(m.reask_idle(ALICE, future).is_empty());

    drop(first1);
    // second1 is still alive -> reask_idle remains suppressed.
    assert!(m.reask_idle(ALICE, future).is_empty());

    let mut st1 = second1.open_stage().unwrap();
    st1.write_all(b"corrupt-1").unwrap();
    let fail1 = second1.complete_whole(st1);
    assert!(matches!(
        m.finish_apply_bulk(ALICE, fail1).unwrap(),
        MasterReply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) if transfer_id == id1
    ));
    let later = Instant::now() + Duration::from_secs(120);
    assert_eq!(
        m.reask_idle(ALICE, later).len(),
        1,
        "RAII drop(first1) + Retry on second1 must leave zero active jobs"
    );

    // 2. Explicit cancel_apply_job(first_id) followed by second failing with Retry
    //    also leaves zero active jobs and emits 1 SignatureRequest on reask_idle.
    let body2 = b"explicit-cancel-then-retry";
    let (id2, _, _) = m.expect_sig_req(ALICE, announce("src", "/src/r2", file_meta(body2), None));
    let h2 = whole_header_id(id2, "src", "/src/r2", body2);
    let ApplyBulkPlan::Reconstruct(first2) = m.prepare_apply_bulk(ALICE, h2.clone()).unwrap()
    else {
        panic!("expected Reconstruct for first2");
    };
    let ApplyBulkPlan::Reconstruct(second2) = m.prepare_apply_bulk(ALICE, h2).unwrap() else {
        panic!("expected Reconstruct for second2");
    };
    let first2_id = first2.job_id();
    m.cancel_apply_job(&(ALICE, id2), first2_id);
    drop(first2);
    // Clear id1 first so reask_idle only observes id2.
    assert!(matches!(
        m.apply_bulk(ALICE, whole_header_id(id1, "src", "/src/r1", body1), body1)
            .unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        }))
    ));
    assert!(m.reask_idle(ALICE, later).is_empty());

    let mut st2 = second2.open_stage().unwrap();
    st2.write_all(b"corrupt-2").unwrap();
    let fail2 = second2.complete_whole(st2);
    assert!(matches!(
        m.finish_apply_bulk(ALICE, fail2).unwrap(),
        MasterReply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) if transfer_id == id2
    ));
    let even_later = Instant::now() + Duration::from_secs(180);
    assert_eq!(
        m.reask_idle(ALICE, even_later).len(),
        1,
        "explicit cancel_apply_job(first2_id) + Retry on second2 must leave zero active jobs"
    );
}

#[test]
fn cancel_apply_job_idempotency_supersede_isolation_and_retry_overlap() {
    use arborsync_core::master::{ApplyBulkPlan, Reply as MasterReply};
    use std::io::Write;
    use std::time::{Duration, Instant};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let future = Instant::now() + Duration::from_secs(60);

    // 1. cancel_apply_job idempotency: cancelling first.job_id() twice leaves second active.
    let body1 = b"idempotent-cancel";
    let (id1, _, _) = m.expect_sig_req(ALICE, announce("src", P, file_meta(body1), None));
    let h1 = whole_header_id(id1, "src", P, body1);
    let ApplyBulkPlan::Reconstruct(first) = m.prepare_apply_bulk(ALICE, h1.clone()).unwrap() else {
        panic!("expected Reconstruct for first");
    };
    let ApplyBulkPlan::Reconstruct(second) = m.prepare_apply_bulk(ALICE, h1.clone()).unwrap() else {
        panic!("expected Reconstruct for second");
    };
    let first_id = first.job_id();
    let second_id = second.job_id();
    assert_ne!(first_id, second_id);
    assert!(m.reask_idle(ALICE, future).is_empty());

    drop(first);
    m.cancel_apply_job(&(ALICE, id1), first_id);
    m.cancel_apply_job(&(ALICE, id1), first_id);
    assert!(
        m.reask_idle(ALICE, future).is_empty(),
        "duplicate cancel of first_id must leave second active"
    );

    drop(second);
    m.cancel_apply_job(&(ALICE, id1), second_id);
    assert_eq!(m.reask_idle(ALICE, future).len(), 1);

    // 2. Overlapping Job 1 finishing with Retry while Job 2 is still running keeps reask_idle suppressed,
    //    and cancelling Job 2 afterward re-enables reask_idle.
    let ApplyBulkPlan::Reconstruct(retry_job1) = m.prepare_apply_bulk(ALICE, h1.clone()).unwrap()
    else {
        panic!("expected Reconstruct for retry_job1");
    };
    let ApplyBulkPlan::Reconstruct(retry_job2) = m.prepare_apply_bulk(ALICE, h1).unwrap() else {
        panic!("expected Reconstruct for retry_job2");
    };
    let retry_job2_id = retry_job2.job_id();
    let mut bad_stage = retry_job1.open_stage().unwrap();
    bad_stage.write_all(b"corrupt").unwrap();
    let bad_outcome = retry_job1.complete_whole(bad_stage);
    assert!(matches!(
        m.finish_apply_bulk(ALICE, bad_outcome).unwrap(),
        MasterReply::Send(ProtocolMessage::SignatureRequest { transfer_id, .. }) if transfer_id == id1
    ));
    let later = Instant::now() + Duration::from_secs(120);
    assert!(
        m.reask_idle(ALICE, later).is_empty(),
        "Retry on job1 must keep reask_idle suppressed while job2 is still active"
    );
    drop(retry_job2);
    m.cancel_apply_job(&(ALICE, id1), retry_job2_id);
    assert_eq!(m.reask_idle(ALICE, later).len(), 1);

    // 3. Stale cancel_apply_job after pending entry superseding never decrements the newer entry's count.
    let ApplyBulkPlan::Reconstruct(stale_job) = m
        .prepare_apply_bulk(ALICE, whole_header_id(id1, "src", P, body1))
        .unwrap()
    else {
        panic!("expected Reconstruct for stale_job");
    };
    let stale_id = stale_job.job_id();
    let body2 = b"newer-superseding-version";
    let (id2, _, _) = m.expect_sig_req(ALICE, announce("src", P, file_meta(body2), None));
    assert_ne!(id1, id2);
    let ApplyBulkPlan::Reconstruct(fresh_job) = m
        .prepare_apply_bulk(ALICE, whole_header_id(id2, "src", P, body2))
        .unwrap()
    else {
        panic!("expected Reconstruct for fresh_job");
    };
    let fresh_id = fresh_job.job_id();
    assert_ne!(stale_id, fresh_id);

    drop(stale_job);
    m.cancel_apply_job(&(ALICE, id1), stale_id);
    m.cancel_apply_job(&(ALICE, id2), stale_id);
    assert!(
        m.reask_idle(ALICE, later).is_empty(),
        "stale cancel after supersede must not decrement newer entry's active count"
    );
    drop(fresh_job);
    m.cancel_apply_job(&(ALICE, id2), fresh_id);
    assert_eq!(m.reask_idle(ALICE, later).len(), 1);
}

#[test]
fn slave_cancel_apply_job_keeps_overlapping_job_commit_intact() {
    use arborsync_core::slave::{ApplyBulkPlan as SlaveApplyPlan, Reply as SlaveReply};
    use std::io::Write;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let body = b"slave-overlap-body";
    let msg = a.send(announce("src", P, file_meta(body), None));
    let [ProtocolMessage::SignatureRequest { transfer_id: id, .. }] = msg.as_slice() else {
        panic!("expected SignatureRequest on slave, got {msg:?}");
    };
    let id = *id;
    let h = whole_header_id(id, "src", P, body);

    let SlaveApplyPlan::Reconstruct(first) = a.prepare_apply_bulk(h.clone()).unwrap() else {
        panic!("expected Reconstruct for first");
    };
    let SlaveApplyPlan::Reconstruct(second) = a.prepare_apply_bulk(h).unwrap() else {
        panic!("expected Reconstruct for second");
    };
    let first_id = first.job_id();
    let second_id = second.job_id();
    assert_ne!(first_id, second_id);

    // Abort first stream and double-cancel its job_id; second job still commits cleanly.
    drop(first);
    a.cancel_apply_job(id, first_id);
    a.cancel_apply_job(id, first_id);

    let mut stage = second.open_stage().unwrap();
    stage.write_all(body).unwrap();
    let outcome = second.complete_whole(stage);
    assert_eq!(outcome.job_id(), second_id);
    assert!(matches!(
        a.finish_apply_bulk(outcome).unwrap(),
        SlaveReply::Send(ref v) if v.is_empty()
    ));
    assert_eq!(std::fs::read(a.local("src").join("x")).unwrap(), body);
}

#[test]
fn direct_announce_during_sidecar() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();
    let h = host.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !root.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::remove_dir(&h).unwrap();
        fs::write(&h, b"new user file").unwrap();
    });
    let reply = a.send(announce("src", P, dir_meta(), None));
    t.join().unwrap();
    let index = a.meta("src", &p(P)).unwrap();
    assert!(
        !index.as_ref().is_some_and(|m| m.is_dir()),
        "index must not record dir: {index:?} (reply={reply:?})"
    );
    assert_eq!(fs::read(&host).unwrap(), b"new user file");
    assert!(a.last_synced("src", &p(P)).unwrap().is_none());
    assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());

    // Conflict sidecar for the displaced 16MB file must exist.
    let conflicts_dir = a.local("src").join(".arborsync-conflicts/src");
    let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        conflict_entries.len(),
        1,
        "expected 1 conflict sidecar: {conflict_entries:?}"
    );
    assert_eq!(
        fs::metadata(&conflict_entries[0]).unwrap().len(),
        16 * 1024 * 1024
    );

    // Reconciliation scheduled by divergence must hash and announce the new user file.
    let announced = a.drain_hashes().unwrap();
    assert!(
        announced.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && !new.is_dir() && new.content_hash() == hash_bytes(b"new user file")
        )),
        "draining hashes after divergence must announce the new user file: {announced:?}"
    );
    let indexed_after = a.meta("src", &p(P)).unwrap().expect("new file indexed");
    assert!(!indexed_after.is_dir());
    assert_eq!(indexed_after.content_hash(), hash_bytes(b"new user file"));
}

#[test]
fn bulk_install_during_sidecar_divergence() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let incoming = b"incoming-master-file";
    let sig_req = a.send(announce("src", P, file_meta(incoming), None));
    let [ProtocolMessage::SignatureRequest { transfer_id: id, .. }] = sig_req.as_slice() else {
        panic!("expected SignatureRequest for incoming file, got {sig_req:?}");
    };
    let id = *id;

    let h = host.clone();
    let r = root.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::remove_file(&h).unwrap();
        fs::write(&h, b"new user file").unwrap();
    });
    let reply = a
        .apply_bulk(whole_header_id(id, "src", P, incoming), incoming)
        .unwrap();
    t.join().unwrap();

    assert_eq!(
        a.meta("src", &p(P)).unwrap(),
        None,
        "index must not commit stale announced file (reply={reply:?})"
    );
    assert!(a.last_synced("src", &p(P)).unwrap().is_none());
    assert_eq!(fs::read(&host).unwrap(), b"new user file");
    assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());

    let conflicts_dir = a.local("src").join(".arborsync-conflicts/src");
    let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        conflict_entries.len(),
        1,
        "expected 1 conflict sidecar: {conflict_entries:?}"
    );
    assert_eq!(
        fs::metadata(&conflict_entries[0]).unwrap().len(),
        16 * 1024 * 1024
    );

    let announced = a.drain_hashes().unwrap();
    assert!(
        announced.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && !new.is_dir() && new.content_hash() == hash_bytes(b"new user file")
        )),
        "draining hashes after bulk install divergence must announce new user file: {announced:?}"
    );
    let indexed_after = a.meta("src", &p(P)).unwrap().expect("new file indexed");
    assert_eq!(indexed_after.content_hash(), hash_bytes(b"new user file"));
}

#[test]
fn rename_during_sidecar_divergence() {
    use arborsync_core::protocol::TransferId;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let from_meta = a.seed_remote_file("src", "/src/from", b"moved-payload");
    let root = a.local("src").to_path_buf();
    let to_host = root.join("to");
    fs::File::create(&to_host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let to_h = to_host.clone();
    let r = root.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::remove_file(&to_h).unwrap();
        fs::write(&to_h, b"new user file").unwrap();
    });
    let reply = a.send(ProtocolMessage::Rename {
        transfer_id: TransferId::NONE,
        op_id: None,
        checkout_id: "src".into(),
        from: p("/src/from"),
        to: p("/src/to"),
        from_basis: file_node(&from_meta),
        to_new: from_meta.clone(),
    });
    t.join().unwrap();

    assert_eq!(
        a.meta("src", &p("/src/to")).unwrap(),
        None,
        "index must not commit stale renamed target (reply={reply:?})"
    );
    assert!(a.last_synced("src", &p("/src/to")).unwrap().is_none());
    assert_eq!(fs::read(&to_host).unwrap(), b"new user file");
    assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());

    let conflicts_dir = a.local("src").join(".arborsync-conflicts/src");
    let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        conflict_entries.len(),
        1,
        "expected 1 conflict sidecar: {conflict_entries:?}"
    );
    assert_eq!(
        fs::metadata(&conflict_entries[0]).unwrap().len(),
        16 * 1024 * 1024
    );

    let announced = a.drain_hashes().unwrap();
    assert!(
        announced.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/to")
                    && !new.is_dir()
                    && new.content_hash() == hash_bytes(b"new user file")
        )),
        "draining hashes after rename divergence must announce new user file: {announced:?}"
    );
    let indexed_after = a.meta("src", &p("/src/to")).unwrap().expect("new file indexed");
    assert_eq!(indexed_after.content_hash(), hash_bytes(b"new user file"));
}

#[test]
fn legacy_mode_index_after_upgrade() {
    use std::os::unix::fs::PermissionsExt;

    use arborsync_core::hash::{ContentHash, FileNode};
    use arborsync_core::merkle::{DirChild, dir_node};
    use arborsync_core::meta::EntryKind;
    use arborsync_core::path::EntryName;
    use arborsync_core::storage::{CheckoutId, RedbStorage};
    use redb::{Database, TableDefinition};
    use serde::Serialize;

    const META_T: TableDefinition<&[u8], &[u8]> = TableDefinition::new("meta");
    const DIR_NODES_T: TableDefinition<&[u8], &[u8]> = TableDefinition::new("dir_nodes");
    const CHILDREN_T: TableDefinition<&[u8], &[u8]> = TableDefinition::new("children");

    #[derive(Serialize)]
    #[serde(rename = "FileMetadata")]
    enum LegacyWireMeta {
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
    }

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let host_x = s.central_root().join("src/x");
    fs::create_dir_all(host_x.parent().unwrap()).unwrap();
    fs::write(&host_x, b"legacy-mode-payload").unwrap();
    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o644)).unwrap();

    // Seed an indexed database on disk, capture live metadata, then close it.
    let (src_meta, x_meta) = {
        let (_store, m) = open_persistent_master(&s, &cfg_path);
        (
            m.meta(&p("/src")).unwrap().unwrap(),
            m.meta(&p(P)).unwrap().unwrap(),
        )
    };
    assert_eq!(x_meta.mode(), 0o100644);

    // Compute the exact legacy FileNode and stale Merkle hashes produced by a
    // pre-canonicalization schema-v2 database storing mode `0o644` (missing S_IFREG).
    let mut legacy_buf = [0u8; 53];
    legacy_buf[0] = u8::from(EntryKind::File);
    legacy_buf[1..33].copy_from_slice(x_meta.content_hash().as_bytes());
    legacy_buf[33..41].copy_from_slice(&x_meta.size().to_be_bytes());
    legacy_buf[41..49].copy_from_slice(&x_meta.mtime_ns().to_be_bytes());
    legacy_buf[49..53].copy_from_slice(&0o644u32.to_be_bytes());
    let legacy_x_node = FileNode::from_bytes(*blake3::hash(&legacy_buf).as_bytes());
    assert_ne!(legacy_x_node, file_node(&x_meta));

    let stale_src = dir_node(&[DirChild::File {
        name: EntryName::parse("x").unwrap(),
        node: legacy_x_node,
    }]);
    let stale_root = dir_node(&[dir_child_dir("src", stale_src)]);

    // Downgrade the persisted redb rows to schema v2 with non-canonical mode 0o644
    // and matching stale `children` + `dir_nodes`.
    {
        let db = Database::open(s.master_db()).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut meta_t = txn.open_table(META_T).unwrap();
            let mut dir_t = txn.open_table(DIR_NODES_T).unwrap();
            let mut child_t = txn.open_table(CHILDREN_T).unwrap();

            let mut src_val = 2u16.to_le_bytes().to_vec();
            src_val.extend(
                bincode::serde::encode_to_vec(
                    &LegacyWireMeta::Dir {
                        mtime_ns: src_meta.mtime_ns(),
                        mode: 0o040755,
                    },
                    bincode::config::standard(),
                )
                .unwrap(),
            );
            meta_t.insert(b"\0/src".as_slice(), src_val.as_slice()).unwrap();

            let mut x_val = 2u16.to_le_bytes().to_vec();
            x_val.extend(
                bincode::serde::encode_to_vec(
                    &LegacyWireMeta::File {
                        size: x_meta.size(),
                        mtime_ns: x_meta.mtime_ns(),
                        mode: 0o644,
                        content_hash: x_meta.content_hash(),
                    },
                    bincode::config::standard(),
                )
                .unwrap(),
            );
            meta_t.insert(b"\0/src/x".as_slice(), x_val.as_slice()).unwrap();

            let mut x_child = [0u8; 33];
            x_child[0] = u8::from(EntryKind::File);
            x_child[1..33].copy_from_slice(legacy_x_node.as_bytes());
            child_t
                .insert(b"\0/src\0x".as_slice(), x_child.as_slice())
                .unwrap();

            let mut src_child = [0u8; 33];
            src_child[0] = u8::from(EntryKind::Dir);
            src_child[1..33].copy_from_slice(stale_src.as_bytes());
            child_t
                .insert(b"\0/\0src".as_slice(), src_child.as_slice())
                .unwrap();

            dir_t
                .insert(b"\0/src".as_slice(), stale_src.as_bytes().as_slice())
                .unwrap();
            dir_t
                .insert(b"\0/".as_slice(), stale_root.as_bytes().as_slice())
                .unwrap();
        }
        txn.commit().unwrap();
    }

    // Read-only `open_existing` still reads canonicalized metadata without mutating.
    {
        let ro = RedbStorage::open_existing(&s.master_db()).unwrap();
        assert_eq!(
            ro.get_meta(&CheckoutId::master(), &p(P)).unwrap().unwrap().mode(),
            0o100644
        );
        assert_eq!(
            ro.get_dir_node(&CheckoutId::master(), &p("/src")).unwrap(),
            Some(stale_src)
        );
        assert_eq!(
            ro.get_dir_node(&CheckoutId::master(), &p("/")).unwrap(),
            Some(stale_root)
        );
    }

    // Reopening via `RedbStorage::open` + `Master::open` migrates v2 -> v3 atomically,
    // repairing `children` and ancestor `dir_nodes` even though `rescan()` sees indexed == disk.
    let (store, mut m) = open_persistent_master(&s, &cfg_path);
    m.rescan().unwrap();

    let now = m.meta(&p(P)).unwrap().unwrap();
    assert_eq!(now.mode(), 0o100644);
    let expected_parent = dir_node(&[dir_file("x", &now)]);
    let stored = store
        .get_dir_node(&CheckoutId::master(), &p("/src"))
        .unwrap()
        .unwrap();
    assert_eq!(stored, expected_parent);

    let expected_root = dir_node(&[dir_child_dir("src", expected_parent)]);
    assert_eq!(
        store.get_dir_node(&CheckoutId::master(), &p("/")).unwrap(),
        Some(expected_root)
    );
}

#[test]
fn old_failures_do_not_cancel_reused_transfer() {
    use arborsync_core::master::{ApplyBulkPlan, Reply as MasterReply};
    use arborsync_core::protocol::TransferId;
    use std::io::Write;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let body = b"reused-transfer-payload";
    let meta = file_meta(body);
    let reused_id = TransferId(1);
    let make_announce = || ProtocolMessage::FileAnnounce {
        transfer_id: reused_id,
        checkout_id: "src".into(),
        path: p(P),
        new: meta.clone(),
        basis: None,
    };

    // Session 1: prepare three failed outcomes and one ready outcome under gen=1.
    let (id1, _, _) = m.expect_sig_req(ALICE, make_announce());
    assert_eq!(id1, reused_id);
    let hdr = whole_header_id(reused_id, "src", P, body);
    let bad_outcome = |m: &mut TestMaster| {
        let ApplyBulkPlan::Reconstruct(job) = m.prepare_apply_bulk(ALICE, hdr.clone()).unwrap()
        else {
            panic!("expected Reconstruct");
        };
        let mut st = job.open_stage().unwrap();
        st.write_all(b"corrupt").unwrap();
        job.complete_whole(st)
    };
    let old_fail_1 = bad_outcome(&mut m);
    let old_fail_2 = bad_outcome(&mut m);
    let old_fail_after_commit = bad_outcome(&mut m);
    let ApplyBulkPlan::Reconstruct(old_ready_job) =
        m.prepare_apply_bulk(ALICE, hdr.clone()).unwrap()
    else {
        panic!("expected Reconstruct for old_ready_job");
    };
    let mut ok_stage = old_ready_job.open_stage().unwrap();
    ok_stage.write_all(body).unwrap();
    let old_ready = old_ready_job.complete_whole(ok_stage);

    // Disconnect and reconnect Alice reusing the exact same TransferId(1), checkout, path, and hash.
    m.disconnect(ALICE);
    m.sub_alice();
    let (id2, _, _) = m.expect_sig_req(ALICE, make_announce());
    assert_eq!(id2, reused_id);

    // Delivering BOTH stale gen=1 failures (and stale gen=1 Ready) MUST return
    // Failed(UnknownTransfer) and MUST NOT consume retry budget or cancel gen=2!
    for stale in [old_fail_1, old_fail_2, old_ready] {
        assert!(matches!(
            m.finish_apply_bulk(ALICE, stale).unwrap(),
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                id,
                outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                ..
            })) if id == reused_id
        ));
    }
    assert_eq!(m.meta(&p(P)).unwrap(), None);

    // Prepare a real gen=2 duplicate job alongside the committing transfer.
    let ApplyBulkPlan::Reconstruct(gen2_dup_job) =
        m.prepare_apply_bulk(ALICE, hdr.clone()).unwrap()
    else {
        panic!("expected Reconstruct for gen2_dup_job");
    };
    let mut dup_stage = gen2_dup_job.open_stage().unwrap();
    dup_stage.write_all(b"corrupt-dup").unwrap();
    let gen2_dup_fail = gen2_dup_job.complete_whole(dup_stage);

    // Session 2's live transfer still commits cleanly.
    assert!(matches!(
        m.apply_bulk(ALICE, hdr.clone(), body).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if id == reused_id && node == file_node(&meta)
    ));
    assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), body);

    // Stale gen=1 outcome delivered AFTER gen=2 commits MUST return Failed(UnknownTransfer),
    // never replaying gen=2's Accepted!
    assert!(matches!(
        m.finish_apply_bulk(ALICE, old_fail_after_commit).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
            ..
        })) if id == reused_id
    ));

    // By contrast, a genuine gen=2 duplicate outcome replays gen=2's exact Accepted!
    assert!(matches!(
        m.finish_apply_bulk(ALICE, gen2_dup_fail).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            id,
            outcome: TransferOutcome::Accepted(Some(node)),
            ..
        })) if id == reused_id && node == file_node(&meta)
    ));
}

#[test]
fn sync_io_error_releases_job() {
    use arborsync_core::master::Reply as MasterReply;
    use arborsync_core::path::RESERVED_TMP;
    use std::time::{Duration, Instant};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let body = b"sync-io-error-body";
    let (id, _, _) = m.expect_sig_req(ALICE, announce("src", P, file_meta(body), None));
    let hdr = whole_header_id(id, "src", P, body);

    // Replace `.arborsync-tmp` with a regular file so `prepare_apply_bulk` succeeds
    // (for Whole encoding) and registers the job, while `job.run_slice` fails with I/O error.
    let tmp_path = s.central_root().join(RESERVED_TMP);
    if tmp_path.is_dir() {
        fs::remove_dir_all(&tmp_path).unwrap();
    }
    fs::write(&tmp_path, b"blocker").unwrap();

    assert!(
        m.apply_bulk(ALICE, hdr.clone(), body).is_err(),
        "staging I/O error must propagate from Master::apply_bulk"
    );

    // Active job registration MUST be released immediately so reask_idle emits 1 request.
    let future = Instant::now() + Duration::from_secs(60);
    assert_eq!(
        m.reask_idle(ALICE, future).len(),
        1,
        "reask_idle must not stay wedged after Master::apply_bulk I/O error"
    );

    // Restoring `.arborsync-tmp` allows the retry to commit cleanly.
    fs::remove_file(&tmp_path).unwrap();
    assert!(matches!(
        m.apply_bulk(ALICE, hdr, body).unwrap(),
        MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
            outcome: TransferOutcome::Accepted(_),
            ..
        }))
    ));
    assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), body);
}

#[test]
fn slave_sync_io_error_releases_job() {
    use arborsync_core::path::RESERVED_TMP;
    use arborsync_core::slave::Reply as SlaveReply;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let body = b"slave-sync-io-error-body";
    let sig_req = a.send(announce("src", P, file_meta(body), None));
    let [ProtocolMessage::SignatureRequest { transfer_id: id, .. }] = sig_req.as_slice() else {
        panic!("expected SignatureRequest on slave, got {sig_req:?}");
    };
    let id = *id;
    let hdr = whole_header_id(id, "src", P, body);

    let tmp_path = a.local("src").join(RESERVED_TMP);
    if tmp_path.is_dir() {
        fs::remove_dir_all(&tmp_path).unwrap();
    }
    fs::write(&tmp_path, b"blocker").unwrap();

    assert!(
        a.apply_bulk(hdr.clone(), body).is_err(),
        "staging I/O error must propagate from Slave::apply_bulk"
    );

    // Restoring `.arborsync-tmp` lets the transfer complete cleanly without leaked jobs or broken state.
    fs::remove_file(&tmp_path).unwrap();
    assert!(matches!(
        a.apply_bulk(hdr, body).unwrap(),
        SlaveReply::Send(msgs) if msgs.is_empty()
    ));
    assert_eq!(fs::read(a.local("src").join("x")).unwrap(), body);
}

#[test]
fn slave_old_failures_do_not_cancel_reused_inbound_transfer() {
    use arborsync_core::slave::{ApplyBulkPlan as SlaveApplyPlan, Reply as SlaveReply};
    use std::io::Write;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let body = b"slave-stale-failure-isolation";
    let meta = file_meta(body);

    // 1. Cancelled jobs on the SAME active inbound TransferId MUST NOT consume its retry
    //    budget or cancel it when their late Failed outcomes arrive.
    let sig1 = a.send(announce("src", P, meta.clone(), None));
    let [ProtocolMessage::SignatureRequest { transfer_id: id1, .. }] = sig1.as_slice() else {
        panic!("expected SignatureRequest for id1, got {sig1:?}");
    };
    let id1 = *id1;
    let hdr1 = whole_header_id(id1, "src", P, body);

    let make_bad = |a: &mut TestSlave, hdr: &arborsync_core::protocol::BulkHeader| {
        let SlaveApplyPlan::Reconstruct(job) = a.prepare_apply_bulk(hdr.clone()).unwrap() else {
            panic!("expected Reconstruct");
        };
        let job_id = job.job_id();
        let mut st = job.open_stage().unwrap();
        st.write_all(b"corrupt").unwrap();
        (job_id, job.complete_whole(st))
    };
    let (j1, cancelled_fail_1) = make_bad(&mut a, &hdr1);
    let (j2, cancelled_fail_2) = make_bad(&mut a, &hdr1);
    a.cancel_apply_job(id1, j1);
    a.cancel_apply_job(id1, j2);

    for stale in [cancelled_fail_1, cancelled_fail_2] {
        assert!(matches!(
            a.finish_apply_bulk(stale).unwrap(),
            SlaveReply::Send(ref msgs) if matches!(
                msgs.as_slice(),
                [ProtocolMessage::TransferResult(TransferResult {
                    id,
                    outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                    ..
                })] if *id == id1
            )
        ));
    }

    // 2. Disconnect/reconnect (`reset_session_state`) + re-announce: stale outcomes prepared
    //    before disconnect MUST return Failed(UnknownTransfer) both before and after the new
    //    session's inbound transfer commits.
    let (_, pre_disconnect_fail_1) = make_bad(&mut a, &hdr1);
    let (_, pre_disconnect_fail_2) = make_bad(&mut a, &hdr1);

    a.reset_session_state();
    let sig2 = a.send(announce("src", P, meta, None));
    let [ProtocolMessage::SignatureRequest { transfer_id: id2, .. }] = sig2.as_slice() else {
        panic!("expected SignatureRequest for id2, got {sig2:?}");
    };
    let id2 = *id2;
    let hdr2 = whole_header_id(id2, "src", P, body);

    assert!(matches!(
        a.finish_apply_bulk(pre_disconnect_fail_1).unwrap(),
        SlaveReply::Send(ref msgs) if matches!(
            msgs.as_slice(),
            [ProtocolMessage::TransferResult(TransferResult {
                id,
                outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                ..
            })] if *id == id1
        )
    ));

    // Session 2's inbound transfer commits cleanly.
    assert!(matches!(
        a.apply_bulk(hdr2, body).unwrap(),
        SlaveReply::Send(msgs) if msgs.is_empty()
    ));
    assert_eq!(fs::read(a.local("src").join("x")).unwrap(), body);

    // Late stale failure from session 1 delivered AFTER session 2 commits MUST still return
    // Failed(UnknownTransfer), never silently acking!
    assert!(matches!(
        a.finish_apply_bulk(pre_disconnect_fail_2).unwrap(),
        SlaveReply::Send(ref msgs) if matches!(
            msgs.as_slice(),
            [ProtocolMessage::TransferResult(TransferResult {
                id,
                outcome: TransferOutcome::Failed(TransferFailure::UnknownTransfer),
                ..
            })] if *id == id1
        )
    ));
}

#[test]
fn chmod_during_sidecar() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let h = host.clone();
    let r = root.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::set_permissions(&h, fs::Permissions::from_mode(0o700)).unwrap();
    });
    let reply = a.send(announce("src", P, dir_meta(), None));
    t.join().unwrap();

    let md = fs::symlink_metadata(&host).unwrap();
    assert!(md.file_type().is_dir(), "installed directory must remain on disk");
    assert_eq!(
        md.mode() & 0o777,
        0o700,
        "concurrent 0o700 chmod must survive on disk"
    );

    let index = a.meta("src", &p(P)).unwrap();
    assert!(
        index.as_ref().is_none_or(|m| (m.mode() & 0o777) != 0o755),
        "index must not hold stale 0o755 mode: {index:?} (reply={reply:?})"
    );
    assert_eq!(
        index.as_ref().map(|m| m.mode() & 0o777),
        Some(0o700),
        "reconciled index should reflect live 0o700 mode: {index:?}"
    );
    assert!(
        a.last_synced("src", &p(P)).unwrap().is_none(),
        "diverged dir must not commit last_synced"
    );
    assert!(
        reply.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis: None, .. }
                if path == &p(P) && new.is_dir() && (new.mode() & 0o777) == 0o700
        )),
        "expected FileAnnounce for 0o700 dir: {reply:?}"
    );
    assert!(
        !a.local("src").join(".arborsync-tmp/displaced").exists(),
        ".arborsync-tmp/displaced must be clean"
    );

    let conflicts_dir = a.local("src").join(".arborsync-conflicts/src");
    let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        conflict_entries.len(),
        1,
        "expected 1 conflict sidecar: {conflict_entries:?}"
    );
    assert_eq!(
        fs::metadata(&conflict_entries[0]).unwrap().len(),
        16 * 1024 * 1024
    );
}

#[test]
fn same_stat_during_sidecar() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let incoming = b"incoming-master-file";
    let user_bytes = vec![65u8; incoming.len()];
    assert_ne!(user_bytes.as_slice(), incoming);

    let sig_req = a.send(announce("src", P, file_meta(incoming), None));
    let [ProtocolMessage::SignatureRequest { transfer_id: id, .. }] = sig_req.as_slice() else {
        panic!("expected SignatureRequest for incoming file, got {sig_req:?}");
    };
    let id = *id;

    let h = host.clone();
    let r = root.clone();
    let u = user_bytes.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let orig_md = fs::symlink_metadata(&h).unwrap();
        let orig_mtime = filetime::FileTime::from_last_modification_time(&orig_md);
        fs::write(&h, &u).unwrap();
        filetime::set_file_mtime(&h, orig_mtime).unwrap();
    });
    let _reply = a
        .apply_bulk(whole_header_id(id, "src", P, incoming), incoming)
        .unwrap();
    t.join().unwrap();

    assert_eq!(fs::read(&host).unwrap(), user_bytes);
    assert_eq!(
        a.meta("src", &p(P)).unwrap(),
        None,
        "index must not commit incoming hash after same-stat in-place overwrite"
    );
    assert!(
        a.last_synced("src", &p(P)).unwrap().is_none(),
        "last_synced must stay None after same-stat divergence"
    );
    assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());

    let conflicts_dir = a.local("src").join(".arborsync-conflicts/src");
    let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        conflict_entries.len(),
        1,
        "expected 1 conflict sidecar: {conflict_entries:?}"
    );
    assert_eq!(
        fs::metadata(&conflict_entries[0]).unwrap().len(),
        16 * 1024 * 1024
    );

    let announced = a.drain_hashes().unwrap();
    assert!(
        announced.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis: None, .. }
                if path == &p(P) && new.content_hash() == hash_bytes(&user_bytes)
        )),
        "drain_hashes must announce user's new bytes: {announced:?}"
    );
    let indexed = a.meta("src", &p(P)).unwrap().expect("user bytes indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(&user_bytes));
    assert_ne!(indexed.content_hash(), hash_bytes(incoming));

    // A subsequent rescan must NOT retain incoming's hash either.
    let _ = a.rescan("src").unwrap();
    let rescanned = a.meta("src", &p(P)).unwrap().expect("rescanned meta");
    assert_eq!(rescanned.content_hash(), hash_bytes(&user_bytes));
    assert_ne!(rescanned.content_hash(), hash_bytes(incoming));
    assert!(a.last_synced("src", &p(P)).unwrap().is_none());
}

#[test]
fn recreate_during_delete() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let h = host.clone();
    let r = root.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::write(&h, b"recreated during delete").unwrap();
    });
    let mut emitted = a.send(delete_msg("src", P, file_node(&old)));
    t.join().unwrap();

    assert_eq!(fs::read(&host).unwrap(), b"recreated during delete");
    assert_eq!(a.meta("src", &p(P)).unwrap(), None);
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), None);
    assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());

    let conflicts_dir = a.local("src").join(".arborsync-conflicts/src");
    let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        conflict_entries.len(),
        1,
        "expected 1 conflict sidecar: {conflict_entries:?}"
    );
    assert_eq!(
        fs::metadata(&conflict_entries[0]).unwrap().len(),
        16 * 1024 * 1024
    );

    emitted.extend(a.drain_hashes().unwrap());
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis: None, .. }
                if path == &p(P) && new.content_hash() == hash_bytes(b"recreated during delete")
        )),
        "expected FileAnnounce for recreated /src/x: {emitted:?}"
    );
    let indexed = a.meta("src", &p(P)).unwrap().expect("recreated file indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(b"recreated during delete"));
}

#[test]
fn diverged_back_to_old_stat() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old_bytes = b"old user file";
    let new_bytes = b"new user file";
    assert_eq!(old_bytes.len(), new_bytes.len());

    let old = a.seed_remote_file("src", P, old_bytes);
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    let old_md = fs::symlink_metadata(&host).unwrap();
    let old_mtime = filetime::FileTime::from_last_modification_time(&old_md);
    let old_mode = old_md.mode() & 0o777;

    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let incoming = b"incoming-remote-version";
    let sig_req = a.send(announce(
        "src",
        P,
        file_meta(incoming),
        Some(file_node(&old)),
    ));
    let [ProtocolMessage::SignatureRequest { transfer_id: id, .. }] = sig_req.as_slice() else {
        panic!("expected SignatureRequest, got {sig_req:?}");
    };
    let id = *id;

    let h = host.clone();
    let r = root.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::remove_file(&h).unwrap();
        fs::write(&h, new_bytes).unwrap();
        fs::set_permissions(&h, fs::Permissions::from_mode(old_mode)).unwrap();
        filetime::set_file_mtime(&h, old_mtime).unwrap();
    });
    let _reply = a
        .apply_bulk(whole_header_id(id, "src", P, incoming), incoming)
        .unwrap();
    t.join().unwrap();

    assert_eq!(fs::read(&host).unwrap(), new_bytes);
    assert_eq!(
        a.meta("src", &p(P)).unwrap(),
        Some(old.clone()),
        "diverged apply must leave prior indexed row untouched until forced rehash runs"
    );
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(file_node(&old)));
    assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());

    let expected_new = file_meta(new_bytes);
    let announced = a.drain_hashes().unwrap();
    assert!(
        announced.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P) && new == &expected_new && *basis == Some(file_node(&old))
        )),
        "drain_hashes must force-rehash even when stat matches old row: {announced:?}"
    );
    assert_eq!(a.meta("src", &p(P)).unwrap(), Some(expected_new));
}

#[test]
fn recreate_same_bytes_during_delete_of_synced_file() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    let old_md = fs::symlink_metadata(&host).unwrap();
    let old_mtime = filetime::FileTime::from_last_modification_time(&old_md);
    let old_mode = old_md.mode() & 0o777;

    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let h = host.clone();
    let r = root.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::write(&h, b"old").unwrap();
        fs::set_permissions(&h, fs::Permissions::from_mode(old_mode)).unwrap();
        filetime::set_file_mtime(&h, old_mtime).unwrap();
    });
    let mut emitted = a.send(delete_msg("src", P, file_node(&old)));
    t.join().unwrap();

    assert_eq!(fs::read(&host).unwrap(), b"old");
    assert_eq!(
        a.meta("src", &p(P)).unwrap(),
        None,
        "on_delete divergence must clear stale indexed row"
    );
    assert_eq!(
        a.last_synced("src", &p(P)).unwrap(),
        None,
        "on_delete divergence must clear stale last_synced row"
    );
    assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());

    let conflicts_dir = a.local("src").join(".arborsync-conflicts/src");
    let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        conflict_entries.len(),
        1,
        "expected 1 conflict sidecar: {conflict_entries:?}"
    );
    assert_eq!(
        fs::metadata(&conflict_entries[0]).unwrap().len(),
        16 * 1024 * 1024
    );

    emitted.extend(a.drain_hashes().unwrap());
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis: None, .. }
                if path == &p(P) && new == &old
        )),
        "recreated file with identical bytes & mtime must still announce with basis=None: {emitted:?}"
    );
    assert_eq!(a.meta("src", &p(P)).unwrap(), Some(old));
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), None);
}

#[test]
fn rename_source_recreated_and_dest_chmod_during_sidecar() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use arborsync_core::protocol::TransferId;

    // Part A: incoming FileRename (from -> to) displaces a 16MB file at `to`;
    // during sidecar copy, concurrent thread recreates `from` (even with the
    // exact same size, mode, and mtime as original `from`).
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let orig_bytes = b"orig-from-123";
        let recreated_bytes = b"new--from-999";
        assert_eq!(orig_bytes.len(), recreated_bytes.len());

        let from_meta = a.seed_remote_file("src", "/src/from", orig_bytes);
        let root = a.local("src").to_path_buf();
        let from_host = root.join("from");
        let to_host = root.join("to");
        let orig_md = fs::symlink_metadata(&from_host).unwrap();
        let orig_mtime = filetime::FileTime::from_last_modification_time(&orig_md);
        let orig_mode = orig_md.mode() & 0o777;

        fs::File::create(&to_host)
            .unwrap()
            .set_len(16 * 1024 * 1024)
            .unwrap();

        let from_h = from_host.clone();
        let r = root.clone();
        let t = std::thread::spawn(move || {
            let start = std::time::Instant::now();
            while !r.join(".arborsync-conflicts/src").exists() {
                assert!(start.elapsed().as_secs() < 10);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            fs::write(&from_h, recreated_bytes).unwrap();
            fs::set_permissions(&from_h, fs::Permissions::from_mode(orig_mode)).unwrap();
            filetime::set_file_mtime(&from_h, orig_mtime).unwrap();
        });
        let mut emitted = a.send(ProtocolMessage::Rename {
            transfer_id: TransferId::NONE,
            op_id: None,
            checkout_id: "src".into(),
            from: p("/src/from"),
            to: p("/src/to"),
            from_basis: file_node(&from_meta),
            to_new: from_meta.clone(),
        });
        t.join().unwrap();

        assert_eq!(
            fs::read(&from_host).unwrap(),
            recreated_bytes,
            "recreated source file must not be clobbered"
        );
        assert_eq!(
            fs::read(&to_host).unwrap(),
            orig_bytes,
            "moved destination file must not be clobbered"
        );
        assert_eq!(
            a.meta("src", &p("/src/from")).unwrap(),
            Some(from_meta.clone()),
            "index must not commit diverged rename on from"
        );
        assert_eq!(
            a.meta("src", &p("/src/to")).unwrap(),
            None,
            "index must not commit diverged rename on to"
        );
        assert_eq!(a.last_synced("src", &p("/src/to")).unwrap(), None);
        assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());

        let conflicts_dir = a.local("src").join(".arborsync-conflicts/src");
        let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(
            conflict_entries.len(),
            1,
            "expected 1 conflict sidecar for Part A: {conflict_entries:?}"
        );
        assert_eq!(
            fs::metadata(&conflict_entries[0]).unwrap().len(),
            16 * 1024 * 1024
        );

        emitted.extend(a.drain_hashes().unwrap());
        let expected_from = file_meta(recreated_bytes);
        assert!(
            emitted.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p("/src/from")
                        && new == &expected_from
                        && *basis == Some(file_node(&from_meta))
            )),
            "forced rehash must announce recreated /src/from even with matching stat: {emitted:?}"
        );
        assert!(
            emitted.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, basis: None, .. }
                    if path == &p("/src/to") && new.content_hash() == hash_bytes(orig_bytes)
            )),
            "forced rehash must announce /src/to: {emitted:?}"
        );
        assert_eq!(a.meta("src", &p("/src/from")).unwrap(), Some(expected_from));
        assert_eq!(
            a.meta("src", &p("/src/to"))
                .unwrap()
                .expect("/src/to indexed")
                .content_hash(),
            hash_bytes(orig_bytes)
        );
    }

    // Part B: incoming FileRename of a directory (from_dir -> to_dir) displaces
    // a 16MB file at `to_dir`; during sidecar copy, concurrent thread chmods
    // `to_dir` to 0o700.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let from_dir_meta = a.seed_remote_dir("src", "/src/from_dir");
        let root = a.local("src").to_path_buf();
        let from_dir_host = root.join("from_dir");
        let to_dir_host = root.join("to_dir");

        fs::File::create(&to_dir_host)
            .unwrap()
            .set_len(16 * 1024 * 1024)
            .unwrap();

        let to_dir_h = to_dir_host.clone();
        let r = root.clone();
        let t = std::thread::spawn(move || {
            let start = std::time::Instant::now();
            while !r.join(".arborsync-conflicts/src").exists() {
                assert!(start.elapsed().as_secs() < 10);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            fs::set_permissions(&to_dir_h, fs::Permissions::from_mode(0o700)).unwrap();
        });
        let reply = a.send(ProtocolMessage::Rename {
            transfer_id: TransferId::NONE,
            op_id: None,
            checkout_id: "src".into(),
            from: p("/src/from_dir"),
            to: p("/src/to_dir"),
            from_basis: file_node(&from_dir_meta),
            to_new: from_dir_meta.clone(),
        });
        t.join().unwrap();

        assert!(!from_dir_host.exists());
        let md = fs::symlink_metadata(&to_dir_host).unwrap();
        assert!(md.file_type().is_dir(), "to_dir must remain a directory");
        assert_eq!(
            md.mode() & 0o777,
            0o700,
            "concurrent 0o700 chmod on renamed dir must survive"
        );

        let to_indexed = a.meta("src", &p("/src/to_dir")).unwrap();
        assert!(
            to_indexed
                .as_ref()
                .is_none_or(|m| (m.mode() & 0o777) != 0o755),
            "index must not commit stale 0o755 mode for renamed dir: {to_indexed:?}"
        );
        assert_eq!(
            to_indexed.as_ref().map(|m| m.mode() & 0o777),
            Some(0o700),
            "reconciled index should reflect live 0o700 mode: {to_indexed:?}"
        );
        assert_eq!(a.last_synced("src", &p("/src/to_dir")).unwrap(), None);
        assert!(
            reply.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, basis: None, .. }
                    if path == &p("/src/to_dir") && new.is_dir() && (new.mode() & 0o777) == 0o700
            )),
            "expected FileAnnounce for 0o700 /src/to_dir: {reply:?}"
        );
        assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());

        let conflicts_dir = a.local("src").join(".arborsync-conflicts/src");
        let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(
            conflict_entries.len(),
            1,
            "expected 1 conflict sidecar for Part B: {conflict_entries:?}"
        );
        assert_eq!(
            fs::metadata(&conflict_entries[0]).unwrap().len(),
            16 * 1024 * 1024
        );
    }
}

#[test]
fn recreate_during_walk_drop_local() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use arborsync_core::hash::SubtreeRoot;
    use arborsync_core::merkle::empty_dir_node;
    use arborsync_core::recovery::{EpochId, RecoveryEntry, WireRecoveryKind};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let _ = a.send(subscribe_ack_empty("src", "/src"));
    let _ = a.finish_crawl().unwrap();
    let old = a.seed_remote_file("src", P, b"old");

    let empty_root = SubtreeRoot::from_bytes(*empty_dir_node().as_bytes());
    let epoch_id = EpochId::from_bytes([0x42; 16]);
    let _ = a.send(ProtocolMessage::RecoveryState {
        entries: vec![RecoveryEntry {
            prefix: p("/src"),
            epoch_id,
            seq: 1,
            kind: WireRecoveryKind::Sealed {
                sealed_root: Some(empty_root),
            },
        }],
    });

    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    let old_md = fs::symlink_metadata(&host).unwrap();
    let old_mtime = filetime::FileTime::from_last_modification_time(&old_md);
    let old_mode = old_md.mode() & 0o777;

    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let h = host.clone();
    let r = root.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::write(&h, b"old").unwrap();
        fs::set_permissions(&h, fs::Permissions::from_mode(old_mode)).unwrap();
        filetime::set_file_mtime(&h, old_mtime).unwrap();
    });
    // Under sealed recovery (`TreeAuthority::Restore`), an empty master DirListResponse
    // for `/src` triggers `WalkAction::DropLocal` on `/src/x`.
    let reply = a.send(dir_list_resp("src", "/src", None, vec![], false));
    t.join().unwrap();

    assert_eq!(fs::read(&host).unwrap(), b"old");
    assert_eq!(a.meta("src", &p(P)).unwrap(), None);
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), None);
    assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());
    // Must NOT falsely report convergence to `empty_root` while the recreated
    // file is pending forced rehash!
    assert!(
        !reply.iter().any(|m| matches!(
            m,
            ProtocolMessage::RecoveryRootReport { root: Some(r), .. } if *r == empty_root
        )),
        "must not falsely report empty convergence while recreated file awaits hash: {reply:?}"
    );

    // `WalkAction::DropLocal` must have pumped outbound immediately so `drain_hashes`
    // re-indexes the recreated file and emits a non-empty RecoveryRootReport.
    let drained = a.drain_hashes().unwrap();
    assert_eq!(a.meta("src", &p(P)).unwrap(), Some(old));
    assert!(
        drained.iter().any(|m| matches!(
            m,
            ProtocolMessage::RecoveryRootReport { path, root: Some(r), .. }
                if path == &p("/src") && *r != empty_root
        )),
        "drain_hashes after WalkAction::DropLocal divergence must report real non-empty root: {drained:?}"
    );
}

#[test]
fn true_pre_v3_db_migrates_on_open_and_reopens_without_scanning() {
    use arborsync_core::hash::{ContentHash, FileNode};
    use arborsync_core::merkle::{DirChild, dir_node};
    use arborsync_core::meta::{EntryKind, FileMetadata};
    use arborsync_core::path::EntryName;
    use arborsync_core::storage::{CheckoutId, RedbStorage};
    use redb::{Database, TableDefinition};
    use serde::Serialize;

    const SCHEMA_META_T: TableDefinition<&[u8], &[u8]> = TableDefinition::new("schema_meta");
    const META_T: TableDefinition<&[u8], &[u8]> = TableDefinition::new("meta");
    const DIR_NODES_T: TableDefinition<&[u8], &[u8]> = TableDefinition::new("dir_nodes");
    const CHILDREN_T: TableDefinition<&[u8], &[u8]> = TableDefinition::new("children");
    const LAST_SYNCED_T: TableDefinition<&[u8], &[u8]> = TableDefinition::new("last_synced");

    #[derive(Serialize)]
    #[serde(rename = "FileMetadata")]
    enum LegacyWireMeta {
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
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("index.redb");
    drop(RedbStorage::open(&db_path).unwrap());

    let ck = CheckoutId::master();
    let content_hash = hash_bytes(b"true-pre-v3-payload");
    let x_canon = FileMetadata::file(19, 1_700_000_000_000_000_000, 0o100644, content_hash);
    let src_canon = FileMetadata::directory(1_700_000_000_000_000_000, 0o040755);

    let mut legacy_buf = [0u8; 53];
    legacy_buf[0] = u8::from(EntryKind::File);
    legacy_buf[1..33].copy_from_slice(x_canon.content_hash().as_bytes());
    legacy_buf[33..41].copy_from_slice(&x_canon.size().to_be_bytes());
    legacy_buf[41..49].copy_from_slice(&x_canon.mtime_ns().to_be_bytes());
    legacy_buf[49..53].copy_from_slice(&0o644u32.to_be_bytes());
    let legacy_x_node = FileNode::from_bytes(*blake3::hash(&legacy_buf).as_bytes());
    assert_ne!(legacy_x_node, file_node(&x_canon));

    let stale_src = dir_node(&[DirChild::File {
        name: EntryName::parse("x").unwrap(),
        node: legacy_x_node,
    }]);
    let stale_root = dir_node(&[dir_child_dir("src", stale_src)]);

    // Construct a genuine pre-v3 DB with NO `schema_meta` table.
    {
        let db = Database::open(&db_path).unwrap();
        let txn = db.begin_write().unwrap();
        let _ = txn.delete_table(SCHEMA_META_T).unwrap();
        {
            let mut meta_t = txn.open_table(META_T).unwrap();
            let mut dir_t = txn.open_table(DIR_NODES_T).unwrap();
            let mut child_t = txn.open_table(CHILDREN_T).unwrap();
            let mut ls_t = txn.open_table(LAST_SYNCED_T).unwrap();

            let mut src_val = 2u16.to_le_bytes().to_vec();
            src_val.extend(
                bincode::serde::encode_to_vec(
                    &LegacyWireMeta::Dir {
                        mtime_ns: src_canon.mtime_ns(),
                        mode: 0o755,
                    },
                    bincode::config::standard(),
                )
                .unwrap(),
            );
            meta_t.insert(b"\0/src".as_slice(), src_val.as_slice()).unwrap();

            let mut x_val = 2u16.to_le_bytes().to_vec();
            x_val.extend(
                bincode::serde::encode_to_vec(
                    &LegacyWireMeta::File {
                        size: x_canon.size(),
                        mtime_ns: x_canon.mtime_ns(),
                        mode: 0o644,
                        content_hash,
                    },
                    bincode::config::standard(),
                )
                .unwrap(),
            );
            meta_t.insert(b"\0/src/x".as_slice(), x_val.as_slice()).unwrap();

            let mut x_child = [0u8; 33];
            x_child[0] = u8::from(EntryKind::File);
            x_child[1..33].copy_from_slice(legacy_x_node.as_bytes());
            child_t
                .insert(b"\0/src\0x".as_slice(), x_child.as_slice())
                .unwrap();

            let mut src_child = [0u8; 33];
            src_child[0] = u8::from(EntryKind::Dir);
            src_child[1..33].copy_from_slice(stale_src.as_bytes());
            child_t
                .insert(b"\0/\0src".as_slice(), src_child.as_slice())
                .unwrap();

            dir_t
                .insert(b"\0/src".as_slice(), stale_src.as_bytes().as_slice())
                .unwrap();
            dir_t
                .insert(b"\0/".as_slice(), stale_root.as_bytes().as_slice())
                .unwrap();

            let mut ls_val = [0u8; 64];
            ls_val[..32].copy_from_slice(legacy_x_node.as_bytes());
            ls_val[32..64].copy_from_slice(content_hash.as_bytes());
            ls_t.insert(b"\0/src/x".as_slice(), ls_val.as_slice()).unwrap();
        }
        txn.commit().unwrap();
    }

    let expected_src = dir_node(&[dir_file("x", &x_canon)]);
    let expected_root = dir_node(&[dir_child_dir("src", expected_src)]);

    // 1. Opening via `RedbStorage::open` immediately migrates BEFORE any `rescan()`.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        assert_eq!(store.last_open_migration_rows_scanned(), 2);
        assert_eq!(store.get_meta(&ck, &p("/src")).unwrap(), Some(src_canon));
        assert_eq!(store.get_meta(&ck, &p(P)).unwrap(), Some(x_canon.clone()));
        assert_eq!(store.get_dir_node(&ck, &p("/src")).unwrap(), Some(expected_src));
        assert_eq!(store.get_dir_node(&ck, &p("/")).unwrap(), Some(expected_root));
        assert_eq!(
            store.get_last_synced(&ck, &p(P)).unwrap(),
            Some(file_node(&x_canon))
        );
    }

    // 2. Reopening a second time is O(1): 0 META rows scanned, all Merkle roots intact.
    {
        let reopened = RedbStorage::open(&db_path).unwrap();
        assert_eq!(
            reopened.last_open_migration_rows_scanned(),
            0,
            "second open must skip META scan in O(1)"
        );
        assert_eq!(reopened.get_dir_node(&ck, &p("/src")).unwrap(), Some(expected_src));
        assert_eq!(reopened.get_dir_node(&ck, &p("/")).unwrap(), Some(expected_root));
    }

    // 3. Slave rescan self-heals an externally patched v2 row in an already-v3 DB
    //    and emits a canonical `RootReport`.
    {
        use arborsync_core::config::LoadedSlave;
        use arborsync_core::slave::Slave;
        use std::os::unix::fs::PermissionsExt;

        let s = SyncSandbox::new();
        let slave_local = s.slave_root("dev-alice").join("src");
        fs::create_dir_all(&slave_local).unwrap();
        let host_x = slave_local.join("x");
        fs::write(&host_x, b"slave-self-heal-body").unwrap();
        fs::set_permissions(&host_x, fs::Permissions::from_mode(0o644)).unwrap();

        let slave_db = s.slave_db("dev-alice");
        let slave_cfg_path = s.write_slave_checkouts("dev-alice", &[("src", "/src", &slave_local)]);
        let (slave_src_meta, slave_x_meta) = {
            let store = RedbStorage::open(&slave_db).unwrap();
            let mut slave = Slave::open(LoadedSlave::load(&slave_cfg_path).unwrap(), store.clone()).unwrap();
            let _ = slave.rescan("src").unwrap();
            (
                store.get_meta(&CheckoutId::new("src"), &p("/src")).unwrap().unwrap(),
                store.get_meta(&CheckoutId::new("src"), &p(P)).unwrap().unwrap(),
            )
        };

        // Externally patch `/src/x` back to legacy v2 (0o644) while leaving `schema_meta = 3`.
        let mut s_legacy_buf = [0u8; 53];
        s_legacy_buf[0] = u8::from(EntryKind::File);
        s_legacy_buf[1..33].copy_from_slice(slave_x_meta.content_hash().as_bytes());
        s_legacy_buf[33..41].copy_from_slice(&slave_x_meta.size().to_be_bytes());
        s_legacy_buf[41..49].copy_from_slice(&slave_x_meta.mtime_ns().to_be_bytes());
        s_legacy_buf[49..53].copy_from_slice(&0o644u32.to_be_bytes());
        let s_legacy_node = FileNode::from_bytes(*blake3::hash(&s_legacy_buf).as_bytes());
        let s_stale_src = dir_node(&[DirChild::File {
            name: EntryName::parse("x").unwrap(),
            node: s_legacy_node,
        }]);
        let s_stale_root = dir_node(&[dir_child_dir("src", s_stale_src)]);

        {
            let db = Database::open(&slave_db).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut meta_t = txn.open_table(META_T).unwrap();
                let mut dir_t = txn.open_table(DIR_NODES_T).unwrap();
                let mut child_t = txn.open_table(CHILDREN_T).unwrap();
                let mut x_val = 2u16.to_le_bytes().to_vec();
                x_val.extend(
                    bincode::serde::encode_to_vec(
                        &LegacyWireMeta::File {
                            size: slave_x_meta.size(),
                            mtime_ns: slave_x_meta.mtime_ns(),
                            mode: 0o644,
                            content_hash: slave_x_meta.content_hash(),
                        },
                        bincode::config::standard(),
                    )
                    .unwrap(),
                );
                meta_t.insert(b"src\0/src/x".as_slice(), x_val.as_slice()).unwrap();
                let mut x_child = [0u8; 33];
                x_child[0] = u8::from(EntryKind::File);
                x_child[1..33].copy_from_slice(s_legacy_node.as_bytes());
                child_t.insert(b"src\0/src\0x".as_slice(), x_child.as_slice()).unwrap();
                let mut src_child = [0u8; 33];
                src_child[0] = u8::from(EntryKind::Dir);
                src_child[1..33].copy_from_slice(s_stale_src.as_bytes());
                child_t.insert(b"src\0/\0src".as_slice(), src_child.as_slice()).unwrap();
                dir_t.insert(b"src\0/src".as_slice(), s_stale_src.as_bytes().as_slice()).unwrap();
                dir_t.insert(b"src\0/".as_slice(), s_stale_root.as_bytes().as_slice()).unwrap();
            }
            txn.commit().unwrap();
        }
        let _ = slave_src_meta;

        // Open skips scan in O(1), then `rescan("src")` self-heals and emits canonical RootReport!
        let store = RedbStorage::open(&slave_db).unwrap();
        assert_eq!(store.last_open_migration_rows_scanned(), 0);
        let mut slave = Slave::open(LoadedSlave::load(&slave_cfg_path).unwrap(), store.clone()).unwrap();
        let msgs = slave.rescan("src").unwrap();

        let expected_slave_src = dir_node(&[dir_file("x", &slave_x_meta)]);
        assert_eq!(
            store.get_dir_node(&CheckoutId::new("src"), &p("/src")).unwrap(),
            Some(expected_slave_src)
        );
        assert!(
            msgs.iter().any(|m| matches!(
                m,
                ProtocolMessage::RootReport { checkout_id, path, root }
                    if checkout_id == "src"
                        && path == &p("/src")
                        && root.as_bytes() == expected_slave_src.as_bytes()
            )),
            "slave rescan must self-heal legacy row BEFORE emitting RootReport: {msgs:?}"
        );
    }
}

#[test]
fn diverged_dir_rehashes_same_stat_descendants_and_detects_vanished_children() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());

    let old_x = a.seed_remote_dir("src", "/src/x");
    let old_y = a.seed_remote_file("src", "/src/x/y", b"old");
    let _old_gone = a.seed_remote_file("src", "/src/x/gone", b"vanished");
    let old_sub = a.seed_remote_dir("src", "/src/x/sub");
    let old_deep = a.seed_remote_file("src", "/src/x/sub/deep", b"old-deep");
    let _old_deep_gone = a.seed_remote_file("src", "/src/x/sub/deep_gone", b"deep-vanished");
    let _old_sub_vanished = a.seed_remote_dir("src", "/src/x/old_sub");
    let _old_leaf = a.seed_remote_file("src", "/src/x/old_sub/leaf", b"leaf-gone");

    let root = a.local("src").to_path_buf();
    let x_host = root.join("x");
    let y_md = fs::symlink_metadata(x_host.join("y")).unwrap();
    let y_mtime = filetime::FileTime::from_last_modification_time(&y_md);
    let y_mode = y_md.mode() & 0o777;
    let deep_md = fs::symlink_metadata(x_host.join("sub/deep")).unwrap();
    let deep_mtime = filetime::FileTime::from_last_modification_time(&deep_md);
    let deep_mode = deep_md.mode() & 0o777;

    let to_file_time = |ns: i64| {
        filetime::FileTime::from_unix_time(
            ns.div_euclid(1_000_000_000),
            ns.rem_euclid(1_000_000_000) as u32,
        )
    };

    // Pre-build replacement directory outside the checkout on the same filesystem so the
    // concurrent swap during sidecar copy is two instant renames and guarantees a distinct inode.
    let sibling_base = root.parent().unwrap();
    let replacement = sibling_base.join("x_replacement");
    let displaced_x = sibling_base.join("x_installed_removed");
    fs::create_dir_all(replacement.join("sub")).unwrap();

    // Same-length, same-mtime, same-mode content replacements at depth 1 and depth 2.
    assert_eq!(b"old".len(), b"new".len());
    assert_eq!(b"old-deep".len(), b"new-deep".len());
    fs::write(replacement.join("y"), b"new").unwrap();
    fs::set_permissions(replacement.join("y"), fs::Permissions::from_mode(y_mode)).unwrap();
    filetime::set_file_mtime(replacement.join("y"), y_mtime).unwrap();

    fs::write(replacement.join("sub/deep"), b"new-deep").unwrap();
    fs::set_permissions(
        replacement.join("sub/deep"),
        fs::Permissions::from_mode(deep_mode),
    )
    .unwrap();
    filetime::set_file_mtime(replacement.join("sub/deep"), deep_mtime).unwrap();

    // Match indexed directory metadata on both `sub` and `x` so FORCED_SUBTREE propagation
    // is verified even when the directory rows themselves match `last_synced`.
    fs::set_permissions(
        replacement.join("sub"),
        fs::Permissions::from_mode(old_sub.mode() & 0o777),
    )
    .unwrap();
    filetime::set_file_mtime(replacement.join("sub"), to_file_time(old_sub.mtime_ns())).unwrap();
    fs::set_permissions(
        &replacement,
        fs::Permissions::from_mode(old_x.mode() & 0o777),
    )
    .unwrap();
    filetime::set_file_mtime(&replacement, to_file_time(old_x.mtime_ns())).unwrap();

    // Replace local `/src/x` with a 16MB regular file so incoming dir announce triggers sidecar copy.
    fs::remove_dir_all(&x_host).unwrap();
    fs::File::create(&x_host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let h = x_host.clone();
    let r = root.clone();
    let repl = replacement.clone();
    let disp = displaced_x.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::rename(&h, &disp).unwrap();
        fs::rename(&repl, &h).unwrap();
    });
    let mut emitted = a.send(announce("src", P, dir_meta(), None));
    t.join().unwrap();

    assert_eq!(fs::read(x_host.join("y")).unwrap(), b"new");
    assert_eq!(fs::read(x_host.join("sub/deep")).unwrap(), b"new-deep");
    assert!(!x_host.join("gone").exists());
    assert!(!x_host.join("sub/deep_gone").exists());
    assert!(!x_host.join("old_sub").exists());
    assert!(!a.local("src").join(".arborsync-tmp/displaced").exists());

    // Confirm the displaced 16MB regular file was preserved as a conflict sidecar.
    let conflicts_dir = a.local("src").join(".arborsync-conflicts/src");
    let conflict_entries: Vec<_> = fs::read_dir(&conflicts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        conflict_entries.len(),
        1,
        "expected 1 conflict sidecar: {conflict_entries:?}"
    );
    assert_eq!(
        fs::metadata(&conflict_entries[0]).unwrap().len(),
        16 * 1024 * 1024
    );

    // Before draining hashes, both same-stat files are awaiting forced uncached rehashing.
    assert_eq!(
        a.meta("src", &p("/src/x/y"))
            .unwrap()
            .expect("/src/x/y still indexed prior to hash drain")
            .content_hash(),
        hash_bytes(b"old")
    );
    assert_eq!(
        a.meta("src", &p("/src/x/sub/deep"))
            .unwrap()
            .expect("/src/x/sub/deep still indexed prior to hash drain")
            .content_hash(),
        hash_bytes(b"old-deep")
    );

    emitted.extend(a.drain_hashes().unwrap());

    // 1. Direct child `/src/x/y` with same size & mtime WAS rehashed and announced.
    assert_eq!(
        a.meta("src", &p("/src/x/y"))
            .unwrap()
            .expect("/src/x/y indexed")
            .content_hash(),
        hash_bytes(b"new")
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/x/y")
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old_y))
        )),
        "expected forced-rehash FileAnnounce for /src/x/y: {emitted:?}"
    );

    // 2. Nested child `/src/x/sub/deep` (2 levels deep!) with same size & mtime WAS rehashed and announced.
    assert_eq!(
        a.meta("src", &p("/src/x/sub/deep"))
            .unwrap()
            .expect("/src/x/sub/deep indexed")
            .content_hash(),
        hash_bytes(b"new-deep")
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/x/sub/deep")
                    && new.content_hash() == hash_bytes(b"new-deep")
                    && *basis == Some(file_node(&old_deep))
        )),
        "expected forced-rehash FileAnnounce for /src/x/sub/deep: {emitted:?}"
    );

    // 3. Vanished direct child `/src/x/gone` and nested vanished child `/src/x/sub/deep_gone`
    //    were removed from the index and announced as Delete.
    assert_eq!(a.meta("src", &p("/src/x/gone")).unwrap(), None);
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/x/gone")
        )),
        "expected Delete for vanished /src/x/gone: {emitted:?}"
    );
    assert_eq!(a.meta("src", &p("/src/x/sub/deep_gone")).unwrap(), None);
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/x/sub/deep_gone")
        )),
        "expected Delete for vanished /src/x/sub/deep_gone: {emitted:?}"
    );

    // 4. Vanished indexed subdirectory `/src/x/old_sub` and its child `/src/x/old_sub/leaf`
    //    were both removed from the index and emitted Delete (leaf before parent directory).
    assert_eq!(a.meta("src", &p("/src/x/old_sub")).unwrap(), None);
    assert_eq!(a.meta("src", &p("/src/x/old_sub/leaf")).unwrap(), None);
    let leaf_del_pos = emitted.iter().position(|m| {
        matches!(m, ProtocolMessage::Delete { path, .. } if path == &p("/src/x/old_sub/leaf"))
    });
    let dir_del_pos = emitted.iter().position(|m| {
        matches!(m, ProtocolMessage::Delete { path, .. } if path == &p("/src/x/old_sub"))
    });
    assert!(
        matches!((leaf_del_pos, dir_del_pos), (Some(l), Some(d)) if l < d),
        "expected Delete for /src/x/old_sub/leaf before /src/x/old_sub: {emitted:?}"
    );
}

#[test]
fn rename_fallback_dir_rehashes_same_stat_and_detects_vanished_children() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());

    a.seed_remote_dir("src", "/src/a");
    let old_y = a.seed_remote_file("src", "/src/a/y", b"old");
    a.seed_remote_file("src", "/src/a/gone", b"vanished");

    let local = a.local("src").to_path_buf();
    let y_md = fs::symlink_metadata(local.join("a/y")).unwrap();
    let y_mtime = filetime::FileTime::from_last_modification_time(&y_md);
    let y_mode = y_md.mode() & 0o777;

    // Move `a` -> `b` and modify `b/y` so `dispatch_rename` cannot take the atomic
    // rename fast path and falls back to `schedule_rename_rediscovery`.
    fs::rename(local.join("a"), local.join("b")).unwrap();
    fs::write(local.join("b/y"), b"moved-and-edited").unwrap();

    // Recreate `a` with same-stat replacement `a/y` and without `a/gone`.
    fs::create_dir(local.join("a")).unwrap();
    fs::write(local.join("a/y"), b"new").unwrap();
    fs::set_permissions(local.join("a/y"), fs::Permissions::from_mode(y_mode)).unwrap();
    filetime::set_file_mtime(local.join("a/y"), y_mtime).unwrap();

    let emitted = a
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/a"),
                to: p("/src/b"),
            },
        )
        .unwrap();

    assert_eq!(
        a.meta("src", &p("/src/a/y"))
            .unwrap()
            .expect("/src/a/y indexed")
            .content_hash(),
        hash_bytes(b"new")
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/a/y")
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old_y))
        )),
        "expected forced-rehash FileAnnounce for /src/a/y: {emitted:?}"
    );
    assert_eq!(a.meta("src", &p("/src/a/gone")).unwrap(), None);
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/a/gone")
        )),
        "expected Delete for vanished /src/a/gone: {emitted:?}"
    );
    assert_eq!(
        a.meta("src", &p("/src/b/y"))
            .unwrap()
            .expect("/src/b/y indexed")
            .content_hash(),
        hash_bytes(b"moved-and-edited")
    );
    assert_eq!(
        a.meta("src", &p("/src/b/gone"))
            .unwrap()
            .expect("/src/b/gone indexed")
            .content_hash(),
        hash_bytes(b"vanished")
    );
}

#[test]
fn same_stat_during_sidecar_immediate_rescan_does_not_hang() {
    use arborsync_core::merkle::dir_node;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let incoming = b"incoming-master-file";
    let user_bytes = vec![65u8; incoming.len()];
    assert_ne!(user_bytes.as_slice(), incoming);

    let sig_req = a.send(announce("src", P, file_meta(incoming), None));
    let [ProtocolMessage::SignatureRequest { transfer_id: id, .. }] = sig_req.as_slice() else {
        panic!("expected SignatureRequest for incoming file, got {sig_req:?}");
    };
    let id = *id;

    let h = host.clone();
    let r = root.clone();
    let u = user_bytes.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let orig_md = fs::symlink_metadata(&h).unwrap();
        let orig_mtime = filetime::FileTime::from_last_modification_time(&orig_md);
        fs::write(&h, &u).unwrap();
        filetime::set_file_mtime(&h, orig_mtime).unwrap();
    });
    let _reply = a
        .apply_bulk(whole_header_id(id, "src", P, incoming), incoming)
        .unwrap();
    t.join().unwrap();

    // Immediately call `rescan("src")` WITHOUT calling `drain_hashes()` first.
    let rescanned = a.rescan("src").unwrap();

    assert_eq!(fs::read(&host).unwrap(), user_bytes);
    assert_eq!(
        a.last_synced("src", &p(P)).unwrap(),
        None,
        "last_synced must stay None after same-stat divergence"
    );
    let indexed = a.meta("src", &p(P)).unwrap().expect("user bytes indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(&user_bytes));
    assert_ne!(indexed.content_hash(), hash_bytes(incoming));
    assert!(!a.crawl_pending());

    assert!(
        rescanned.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis: None, .. }
                if path == &p(P) && new.content_hash() == hash_bytes(&user_bytes)
        )),
        "immediate rescan must drain forced hash and emit FileAnnounce for user's new bytes: {rescanned:?}"
    );
    let expected_root = dir_node(&[dir_file("x", &indexed)]);
    assert!(
        rescanned.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == expected_root.as_bytes()
        )),
        "immediate rescan must emit RootReport reflecting user's new bytes: {rescanned:?}"
    );
}

#[test]
fn diverged_back_to_old_stat_immediate_rescan_updates_stale_index() {
    use arborsync_core::merkle::dir_node;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old_bytes = b"old user file";
    let new_bytes = b"new user file";
    assert_eq!(old_bytes.len(), new_bytes.len());

    let old = a.seed_remote_file("src", P, old_bytes);
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    let old_md = fs::symlink_metadata(&host).unwrap();
    let old_mtime = filetime::FileTime::from_last_modification_time(&old_md);
    let old_mode = old_md.mode() & 0o777;

    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let incoming = b"incoming-remote-version";
    let sig_req = a.send(announce(
        "src",
        P,
        file_meta(incoming),
        Some(file_node(&old)),
    ));
    let [ProtocolMessage::SignatureRequest { transfer_id: id, .. }] = sig_req.as_slice() else {
        panic!("expected SignatureRequest, got {sig_req:?}");
    };
    let id = *id;

    let h = host.clone();
    let r = root.clone();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::remove_file(&h).unwrap();
        fs::write(&h, new_bytes).unwrap();
        fs::set_permissions(&h, fs::Permissions::from_mode(old_mode)).unwrap();
        filetime::set_file_mtime(&h, old_mtime).unwrap();
    });
    let _reply = a
        .apply_bulk(whole_header_id(id, "src", P, incoming), incoming)
        .unwrap();
    t.join().unwrap();

    assert_eq!(fs::read(&host).unwrap(), new_bytes);
    assert_eq!(
        a.meta("src", &p(P)).unwrap(),
        Some(old.clone()),
        "diverged apply must leave prior indexed row untouched until forced rehash runs"
    );

    // Immediately call `rescan("src")` WITHOUT calling `drain_hashes()` first:
    // `rescan` must drain the forced-rehash job BEFORE walking `/src/x` so the
    // same-stat row is NOT cached as stale `old_bytes`.
    let rescanned = a.rescan("src").unwrap();
    assert!(!a.crawl_pending());

    let expected_new = file_meta(new_bytes);
    assert_eq!(
        a.meta("src", &p(P)).unwrap(),
        Some(expected_new.clone()),
        "immediate rescan must update stale index row to new user file"
    );
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(file_node(&old)));
    assert!(
        rescanned.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P) && new == &expected_new && *basis == Some(file_node(&old))
        )),
        "immediate rescan must emit FileAnnounce for forced rehash: {rescanned:?}"
    );
    let expected_root = dir_node(&[dir_file("x", &expected_new)]);
    assert!(
        rescanned.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == expected_root.as_bytes()
        )),
        "immediate rescan must emit RootReport with updated new user file hash: {rescanned:?}"
    );
}

#[test]
fn rescan_breaks_cleanly_when_external_hash_job_is_in_flight() {
    use arborsync_core::hashing::HashKey;
    use arborsync_core::merkle::dir_node;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let host = a.local("src").join("x");
    fs::write(&host, b"v1").unwrap();
    let announced = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let [ProtocolMessage::FileAnnounce { transfer_id: tid, .. }] = announced.as_slice() else {
        panic!("expected FileAnnounce for /src/x, got {announced:?}");
    };
    let tid = *tid;

    // Modify `/src/x` and abort the outbound fulfill so `pending_hash` queues a
    // forced-rehash job for `/src/x`, then remove it via `take_hash_jobs()` to
    // simulate an external async hash worker holding the `Hashing` claim.
    fs::write(&host, b"v2-external-hash").unwrap();
    let _ = a
        .on_outbound_fulfill_aborted(tid, "src", &p(P), hash_bytes(b"v1"))
        .unwrap();
    let in_flight = a.take_hash_jobs();
    assert_eq!(in_flight.len(), 1);
    assert_eq!(
        in_flight[0].key,
        HashKey::Checkout {
            id: "src".into(),
            path: p(P),
        }
    );
    assert!(!a.crawl_pending());

    // Calling `rescan("src")` while `in_flight` is held externally must break
    // cleanly instead of spinning forever on `walk.awaiting_hash`.
    let partial = a.rescan("src").unwrap();
    assert!(
        a.crawl_pending(),
        "rescan must remain pending while external hash worker still owns /src/x"
    );
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. })),
        "rescan must not emit RootReport while /src/x hash is still in flight: {partial:?}"
    );

    // Deliver the external worker's hash result and finish the crawl.
    let dones: Vec<_> = in_flight
        .into_iter()
        .map(|need| {
            a.start_hashed(&need.key);
            need.run()
        })
        .collect();
    let hashed = a.commit_hashed_batch(dones).unwrap();
    assert!(
        hashed.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && new.content_hash() == hash_bytes(b"v2-external-hash")
        )),
        "delivering external hash must emit FileAnnounce: {hashed:?}"
    );

    let finished = a.finish_crawl().unwrap();
    assert!(!a.crawl_pending());
    let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(b"v2-external-hash"));
    let expected_root = dir_node(&[dir_file("x", &indexed)]);
    assert!(
        finished.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == expected_root.as_bytes()
        )),
        "finish_crawl must complete rescan and emit RootReport: {finished:?}"
    );

    // Also verify `rescan` breaks cleanly when an external stat batch is in flight.
    a.request_rescan("src").unwrap();
    let stats = a.take_rescan_stats().unwrap();
    assert!(!stats.is_empty());
    let stat_partial = a.rescan("src").unwrap();
    assert!(stat_partial.is_empty());
    assert!(a.crawl_pending());
    let stated = stats.into_iter().map(|st| st.inspect()).collect();
    let mut stat_done = a.apply_rescan_stats(stated).unwrap();
    stat_done.extend(a.finish_crawl().unwrap());
    assert!(!a.crawl_pending());
    assert!(
        stat_done.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == expected_root.as_bytes()
        )),
        "completing in-flight stats + finish_crawl must emit RootReport: {stat_done:?}"
    );
}

#[test]
fn reverted_forced_hash_updates_stale_index_before_rescan() {
    use arborsync_core::merkle::dir_node;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());

    // 1. Sync `/src/x` at `b"old"` and capture its original stat and synced RootReport.
    assert_eq!(b"old".len(), b"new".len());
    let old_meta = a.seed_remote_file("src", P, b"old");
    let host = a.local("src").join("x");
    let old_md = fs::symlink_metadata(&host).unwrap();
    let old_mtime = filetime::FileTime::from_last_modification_time(&old_md);
    let old_mode = old_md.mode() & 0o777;
    let old_root = dir_node(&[dir_file("x", &old_meta)]);

    // 2. Edit `/src/x` to `b"new"` preserving size, mode, and mtime `t`, then announce.
    fs::write(&host, b"new").unwrap();
    fs::set_permissions(&host, fs::Permissions::from_mode(old_mode)).unwrap();
    filetime::set_file_mtime(&host, old_mtime).unwrap();
    let announced = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let (tid, new_meta) = match announced.as_slice() {
        [ProtocolMessage::FileAnnounce {
            transfer_id,
            path,
            new,
            basis,
            ..
        }] => {
            assert_eq!(path, &p(P));
            assert_eq!(new.content_hash(), hash_bytes(b"new"));
            assert_eq!(*basis, Some(file_node(&old_meta)));
            (*transfer_id, new.clone())
        }
        other => panic!("expected single FileAnnounce for b\"new\", got {other:?}"),
    };
    let new_root = dir_node(&[dir_file("x", &new_meta)]);
    assert_ne!(old_root, new_root);
    assert_eq!(
        a.meta("src", &p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"new")
    );
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(file_node(&old_meta)));

    // 3. Restore `/src/x` back to `b"old"` preserving size, mode, and mtime `t`.
    fs::write(&host, b"old").unwrap();
    fs::set_permissions(&host, fs::Permissions::from_mode(old_mode)).unwrap();
    filetime::set_file_mtime(&host, old_mtime).unwrap();

    // 4. Abort outbound fulfillment of `b"new"`, queuing a forced rehash for `/src/x`.
    let aborted = a
        .on_outbound_fulfill_aborted(tid, "src", &p(P), hash_bytes(b"new"))
        .unwrap();
    assert!(aborted.is_empty(), "aborted fulfill should only queue forced hash: {aborted:?}");

    // 5. Immediately rescan `/src` without calling `drain_hashes()` first.
    let rescan_msgs = a.rescan("src").unwrap();
    assert!(!a.crawl_pending());

    // 6. Local index must be repaired back to `old`, `last_synced` preserved,
    //    NO redundant `FileAnnounce` emitted, and `RootReport` must match `old_root`.
    let repaired = a.meta("src", &p(P)).unwrap().expect("/src/x indexed after rescan");
    assert_eq!(repaired.content_hash(), hash_bytes(b"old"));
    assert_eq!(repaired, old_meta);
    assert_eq!(a.last_synced("src", &p(P)).unwrap(), Some(file_node(&old_meta)));
    assert!(
        !rescan_msgs
            .iter()
            .any(|m| matches!(m, ProtocolMessage::FileAnnounce { .. })),
        "reverted forced hash must not emit redundant FileAnnounce: {rescan_msgs:?}"
    );
    assert!(
        rescan_msgs.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == old_root.as_bytes()
        )),
        "rescan must emit RootReport matching old (not stale new): {rescan_msgs:?}"
    );
}

#[test]
fn reverted_dir_mode_updates_stale_index_without_redundant_announce() {
    use std::os::unix::fs::PermissionsExt;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());

    // 1. Sync `/src/d` at `0o755`.
    let dir_path = "/src/d";
    let old_dir = a.seed_remote_dir("src", dir_path);
    assert_eq!(old_dir.mode() & 0o7777, 0o755);
    let host = a.local("src").join("d");

    // 2. Chmod to `0o700` and announce (unacked: `meta` becomes `0o700`, `last_synced` stays `0o755`).
    fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();
    let announced = a
        .note_local("src", LocalEvent::Metadata(p(dir_path)))
        .unwrap();
    let id1 = match announced.as_slice() {
        [ProtocolMessage::FileAnnounce {
            transfer_id,
            path,
            new,
            basis,
            ..
        }] => {
            assert_eq!(path, &p(dir_path));
            assert!(new.is_dir());
            assert_eq!(new.mode() & 0o7777, 0o700);
            assert_eq!(*basis, Some(file_node(&old_dir)));
            *transfer_id
        }
        other => panic!("expected FileAnnounce for chmod 0o700, got {other:?}"),
    };
    assert_eq!(
        a.meta("src", &p(dir_path)).unwrap().unwrap().mode() & 0o7777,
        0o700
    );
    assert_eq!(
        a.last_synced("src", &p(dir_path)).unwrap(),
        Some(file_node(&old_dir))
    );

    // 3. Abort/fail the unacked announce, revert mode back to `0o755`, and deliver `LocalEvent::Metadata`.
    let settled = a.send(transfer_failed(id1, "src", dir_path, TransferFailure::KeepLive));
    assert!(settled.is_empty());
    fs::set_permissions(&host, fs::Permissions::from_mode(0o755)).unwrap();
    let revert_meta_msgs = a
        .note_local("src", LocalEvent::Metadata(p(dir_path)))
        .unwrap();
    assert!(
        revert_meta_msgs.is_empty(),
        "reverting dir mode to last_synced via Metadata must not emit redundant announce: {revert_meta_msgs:?}"
    );
    assert_eq!(a.meta("src", &p(dir_path)).unwrap(), Some(old_dir.clone()));
    assert_eq!(
        a.last_synced("src", &p(dir_path)).unwrap(),
        Some(file_node(&old_dir))
    );

    // 4. Repeat via `LocalEvent::Changed`: chmod `0o700` -> announce -> revert while blocked -> fail -> pump.
    fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();
    let announced2 = a
        .note_local("src", LocalEvent::Changed(p(dir_path)))
        .unwrap();
    let id2 = match announced2.as_slice() {
        [ProtocolMessage::FileAnnounce { transfer_id, new, .. }]
            if new.mode() & 0o7777 == 0o700 =>
        {
            *transfer_id
        }
        other => panic!("expected FileAnnounce for second chmod 0o700, got {other:?}"),
    };
    fs::set_permissions(&host, fs::Permissions::from_mode(0o755)).unwrap();
    let while_blocked = a
        .note_local("src", LocalEvent::Changed(p(dir_path)))
        .unwrap();
    assert!(while_blocked.is_empty());
    let pumped = a.send(transfer_failed(id2, "src", dir_path, TransferFailure::KeepLive));
    assert!(
        pumped.is_empty(),
        "pumping reverted dir mode after KeepLive must not emit redundant announce: {pumped:?}"
    );
    assert_eq!(a.meta("src", &p(dir_path)).unwrap(), Some(old_dir.clone()));
    assert_eq!(
        a.last_synced("src", &p(dir_path)).unwrap(),
        Some(file_node(&old_dir))
    );

    // 5. Repeat via `rescan("src")` (`absorb_walked` -> `announce_new_to_index`):
    fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();
    let announced3 = a
        .note_local("src", LocalEvent::Metadata(p(dir_path)))
        .unwrap();
    let id3 = match announced3.as_slice() {
        [ProtocolMessage::FileAnnounce { transfer_id, new, .. }]
            if new.mode() & 0o7777 == 0o700 =>
        {
            *transfer_id
        }
        other => panic!("expected FileAnnounce for third chmod 0o700, got {other:?}"),
    };
    assert!(
        a.send(transfer_failed(id3, "src", dir_path, TransferFailure::KeepLive))
            .is_empty()
    );
    fs::set_permissions(&host, fs::Permissions::from_mode(0o755)).unwrap();
    let rescan_msgs = a.rescan("src").unwrap();
    assert!(
        !rescan_msgs
            .iter()
            .any(|m| matches!(m, ProtocolMessage::FileAnnounce { .. })),
        "rescan seeing reverted dir mode must not emit redundant announce: {rescan_msgs:?}"
    );
    assert_eq!(a.meta("src", &p(dir_path)).unwrap(), Some(old_dir.clone()));
    assert_eq!(
        a.last_synced("src", &p(dir_path)).unwrap(),
        Some(file_node(&old_dir))
    );
}

fn setup_same_stat_diverged_dir_replace(
    a: &mut TestSlave,
    old_bytes: &[u8],
    new_bytes: &[u8],
) -> arborsync_core::meta::FileMetadata {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    assert_eq!(old_bytes.len(), new_bytes.len());
    let old = a.seed_remote_file("src", P, old_bytes);
    let root = a.local("src").to_path_buf();
    let host = root.join("x");
    let old_md = fs::symlink_metadata(&host).unwrap();
    let old_mtime = filetime::FileTime::from_last_modification_time(&old_md);
    let old_mode = old_md.mode() & 0o777;

    fs::File::create(&host)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();

    let h = host.clone();
    let r = root.clone();
    let new_vec = new_bytes.to_vec();
    let t = std::thread::spawn(move || {
        let start = std::time::Instant::now();
        while !r.join(".arborsync-conflicts/src").exists() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        fs::remove_dir(&h).unwrap();
        fs::write(&h, &new_vec).unwrap();
        fs::set_permissions(&h, fs::Permissions::from_mode(old_mode)).unwrap();
        filetime::set_file_mtime(&h, old_mtime).unwrap();
    });
    let _reply = a.send(announce("src", P, dir_meta(), Some(file_node(&old))));
    t.join().unwrap();

    assert_eq!(fs::read(&host).unwrap(), new_bytes);
    assert_eq!(
        a.meta("src", &p(P)).unwrap(),
        Some(old.clone()),
        "diverged dir replace must leave prior indexed row untouched until forced rehash runs"
    );
    old
}

#[test]
fn external_forced_hash_prevents_premature_root_report() {
    use arborsync_core::hashing::HashNeed;
    use arborsync_core::merkle::dir_node;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old_bytes = b"old user file";
    let new_bytes = b"new user file";
    let old = setup_same_stat_diverged_dir_replace(&mut a, old_bytes, new_bytes);
    let old_root = dir_node(&[dir_file("x", &old)]);

    // Transfer pending forced-hash job to an external worker.
    let jobs = a.take_hash_jobs();
    assert_eq!(jobs.len(), 1);

    // Rescanning while the external worker holds the forced-hash claim must NOT
    // trust the same-stat cached old row or emit a premature RootReport.
    let partial = a.rescan("src").unwrap();
    assert!(
        a.crawl_pending(),
        "rescan must stay pending while external forced hash is in flight"
    );
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. })),
        "rescan must not emit premature RootReport while forced hash is in flight: {partial:?}"
    );

    // Complete the external hash job and finish the crawl.
    let dones: Vec<_> = jobs.into_iter().map(HashNeed::run).collect();
    let mut combined = a.commit_hashed_batch(dones).unwrap();
    let finished = a.finish_crawl().unwrap();
    combined.extend(finished);

    assert!(!a.crawl_pending());
    let indexed = a
        .meta("src", &p(P))
        .unwrap()
        .expect("/src/x indexed after forced hash");
    assert_eq!(indexed.content_hash(), hash_bytes(new_bytes));

    let new_root = dir_node(&[dir_file("x", &indexed)]);
    assert_ne!(old_root, new_root);
    let reports: Vec<_> = combined
        .iter()
        .filter_map(|m| match m {
            ProtocolMessage::RootReport {
                checkout_id,
                path,
                root,
            } if checkout_id == "src" && path == &p("/src") => Some(*root),
            _ => None,
        })
        .collect();
    assert!(
        !reports.is_empty(),
        "expected RootReport after forced hash and finish_crawl: {combined:?}"
    );
    assert!(
        reports
            .iter()
            .all(|root| root.as_bytes() == new_root.as_bytes()),
        "RootReport must carry new user file root (not stale old root): {reports:?}"
    );
}

#[test]
fn mid_rescan_forced_hash_evicts_cached_entry_and_defers_root_report() {
    use arborsync_core::hashing::HashNeed;
    use arborsync_core::merkle::dir_node;
    use arborsync_core::slave::RescanStat;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old_a = a.seed_remote_file("src", "/src/a", b"old-a");
    let old_b = a.seed_remote_file("src", "/src/b", b"old-b");
    let old_c = a.seed_remote_file("src", "/src/c", b"old-c");
    let old_root = dir_node(&[
        dir_file("a", &old_a),
        dir_file("b", &old_b),
        dir_file("c", &old_c),
    ]);

    let host_a = a.local("src").join("a");
    let md_a = fs::symlink_metadata(&host_a).unwrap();
    let mtime_a = filetime::FileTime::from_last_modification_time(&md_a);
    let mode_a = md_a.mode() & 0o777;

    // Start rescan and apply ONLY `/src/a`'s stat so `/src/a` is cached in `walk.found`
    // while `/src/b` and `/src/c` remain in flight.
    a.request_rescan("src").unwrap();
    let mut stats = a.take_rescan_stats().unwrap();
    assert_eq!(stats.len(), 3);
    let idx_a = stats
        .iter()
        .position(|st| st.host() == host_a)
        .expect("rescan stat batch must contain /src/a");
    let stat_a = stats.remove(idx_a);
    let first = a.apply_rescan_stats(vec![stat_a.inspect()]).unwrap();
    assert!(first.is_empty());
    assert!(a.crawl_pending());

    // Overwrite `/src/a` with same-length bytes preserving mode and mtime, then
    // plan the local event and hold its forced hash job externally.
    fs::write(&host_a, b"new-a").unwrap();
    fs::set_permissions(&host_a, fs::Permissions::from_mode(mode_a)).unwrap();
    filetime::set_file_mtime(&host_a, mtime_a).unwrap();
    let plan = a.plan_local("src", LocalEvent::Changed(p("/src/a"))).unwrap();
    assert!(plan.send.is_empty());
    let jobs = plan.hash;
    assert_eq!(jobs.len(), 1);

    // Finish the remaining stat batch and crawl: `/src/a` must have been evicted
    // from `walk.found` and moved to `awaiting_hash`, preventing a premature RootReport.
    let rest: Vec<_> = stats.into_iter().map(RescanStat::inspect).collect();
    let mut partial = a.apply_rescan_stats(rest).unwrap();
    partial.extend(a.finish_crawl().unwrap());
    assert!(
        a.crawl_pending(),
        "mid-rescan forced hash must keep rescan pending until external hash completes"
    );
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. })),
        "mid-rescan forced hash must prevent premature RootReport: {partial:?}"
    );

    // Deliver the external hash completion and finish the crawl.
    let dones: Vec<_> = jobs.into_iter().map(HashNeed::run).collect();
    let mut combined = a.commit_hashed_batch(dones).unwrap();
    combined.extend(a.finish_crawl().unwrap());
    assert!(!a.crawl_pending());

    let new_a = a
        .meta("src", &p("/src/a"))
        .unwrap()
        .expect("/src/a indexed");
    assert_eq!(new_a.content_hash(), hash_bytes(b"new-a"));
    let updated_root = dir_node(&[
        dir_file("a", &new_a),
        dir_file("b", &old_b),
        dir_file("c", &old_c),
    ]);
    assert_ne!(old_root, updated_root);
    assert!(
        combined.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == updated_root.as_bytes()
        )),
        "expected updated RootReport after external forced hash: {combined:?}"
    );
}

#[test]
fn async_stat_rescan_defers_to_external_forced_hash() {
    use arborsync_core::hashing::HashNeed;
    use arborsync_core::merkle::dir_node;
    use arborsync_core::slave::RescanStat;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old_bytes = b"old user file";
    let new_bytes = b"new user file";
    let old = setup_same_stat_diverged_dir_replace(&mut a, old_bytes, new_bytes);
    let old_root = dir_node(&[dir_file("x", &old)]);

    let jobs = a.take_hash_jobs();
    assert_eq!(jobs.len(), 1);

    // Drive the async daemon rescan stat loop while the external forced hash is held.
    a.request_rescan("src").unwrap();
    let mut partial = Vec::new();
    loop {
        let stats = a.take_rescan_stats().unwrap();
        if stats.is_empty() {
            break;
        }
        let stated = stats.into_iter().map(RescanStat::inspect).collect();
        partial.extend(a.apply_rescan_stats(stated).unwrap());
    }
    partial.extend(a.crawl_step().unwrap());

    assert!(
        a.crawl_pending(),
        "async stat rescan must remain pending while external forced hash is active"
    );
    assert!(!a.rescan_wants_stat());
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. })),
        "async stat rescan must not emit premature RootReport: {partial:?}"
    );

    // Complete external hash and finish crawl.
    let dones: Vec<_> = jobs.into_iter().map(HashNeed::run).collect();
    let mut combined = a.commit_hashed_batch(dones).unwrap();
    combined.extend(a.finish_crawl().unwrap());
    assert!(!a.crawl_pending());

    let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(new_bytes));
    let new_root = dir_node(&[dir_file("x", &indexed)]);
    assert_ne!(old_root, new_root);
    assert!(
        combined.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == new_root.as_bytes()
        )),
        "expected RootReport with updated root after external hash: {combined:?}"
    );
}

#[test]
fn external_forced_hash_on_vanished_file_holds_rescan_until_done() {
    use arborsync_core::hashing::{HashNeed, HashOutcome};
    use arborsync_core::merkle::dir_node;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let _old = a.seed_remote_file("src", P, b"old");

    // Take a forced hash externally for `/src/x`, then unlink `/src/x` from disk
    // before starting the rescan so stat never sees `/src/x`.
    let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
    let jobs = plan.hash;
    assert_eq!(jobs.len(), 1);
    fs::remove_file(a.local("src").join("x")).unwrap();

    let partial = a.rescan("src").unwrap();
    assert!(
        a.crawl_pending(),
        "start_rescan must seed awaiting_hash so vanished file still holds rescan"
    );
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. })),
        "rescan must not emit RootReport while vanished file hash is in flight: {partial:?}"
    );

    let dones: Vec<_> = jobs.into_iter().map(HashNeed::run).collect();
    assert!(
        matches!(dones.as_slice(), [d] if matches!(d.outcome, HashOutcome::Absent)),
        "expected HashOutcome::Absent for unlinked file, got {dones:?}"
    );
    let mut combined = a.commit_hashed_batch(dones).unwrap();
    combined.extend(a.finish_crawl().unwrap());

    assert!(!a.crawl_pending());
    assert_eq!(a.meta("src", &p(P)).unwrap(), None);
    assert!(
        combined
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p(P))),
        "expected Delete after absent hash completes: {combined:?}"
    );
    let empty_root = dir_node(&[]);
    assert!(
        combined.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == empty_root.as_bytes()
        )),
        "expected empty RootReport after vanished file hash completes: {combined:?}"
    );
}

#[test]
fn multi_checkout_queued_rescan_tracks_hash_completion_and_subscribe_ack_clears() {
    use arborsync_core::hashing::HashNeed;
    use arborsync_core::merkle::dir_node;

    let s = SyncSandbox::new();
    let mut a = backup_slave(&s, MemoryContent::new());
    a.seed_remote_file("src", "/src/x", b"old-x");
    a.seed_remote_file("bak", "/y", b"old-y");

    fs::write(a.local("src").join("x"), b"new-x").unwrap();
    fs::write(a.local("bak").join("y"), b"new-y").unwrap();
    let src_jobs = a
        .plan_local("src", LocalEvent::Changed(p("/src/x")))
        .unwrap()
        .hash;
    let bak_jobs = a
        .plan_local("bak", LocalEvent::Changed(p("/y")))
        .unwrap()
        .hash;
    assert_eq!(src_jobs.len(), 1);
    assert_eq!(bak_jobs.len(), 1);

    // Queue rescans for both checkouts: "src" is front, "bak" is queued behind it.
    a.request_rescan("src").unwrap();
    a.request_rescan("bak").unwrap();
    let partial = a.finish_crawl().unwrap();
    assert!(a.crawl_pending());
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. })),
        "no RootReport while front checkout hash is still in flight: {partial:?}"
    );

    // Complete non-front checkout "bak"'s hash while "src" is still at the front.
    let bak_dones: Vec<_> = bak_jobs.into_iter().map(HashNeed::run).collect();
    let mut combined = a.commit_hashed_batch(bak_dones).unwrap();
    assert!(a.crawl_pending());

    // Now complete "src"'s hash and finish both rescans: "bak" must NOT stay wedged.
    let src_dones: Vec<_> = src_jobs.into_iter().map(HashNeed::run).collect();
    combined.extend(a.commit_hashed_batch(src_dones).unwrap());
    combined.extend(a.finish_crawl().unwrap());
    assert!(
        !a.crawl_pending(),
        "non-front queued rescan must observe hash completion via rescan_for_mut"
    );

    let new_x = a.meta("src", &p("/src/x")).unwrap().expect("/src/x indexed");
    let new_y = a.meta("bak", &p("/y")).unwrap().expect("/y indexed");
    assert_eq!(new_x.content_hash(), hash_bytes(b"new-x"));
    assert_eq!(new_y.content_hash(), hash_bytes(b"new-y"));
    let src_root = dir_node(&[dir_file("x", &new_x)]);
    let bak_root = dir_node(&[dir_file("y", &new_y)]);
    assert!(combined.iter().any(|m| matches!(
        m,
        ProtocolMessage::RootReport { checkout_id, path, root }
            if checkout_id == "src" && path == &p("/src") && root.as_bytes() == src_root.as_bytes()
    )));
    assert!(combined.iter().any(|m| matches!(
        m,
        ProtocolMessage::RootReport { checkout_id, path, root }
            if checkout_id == "bak" && path == &p("/") && root.as_bytes() == bak_root.as_bytes()
    )));

    // Verify `SubscribeAck` (`outbound.clear_all` + `invalidate_all_hashes`) clears
    // `awaiting_hash` on an already-queued rescan so it cannot wedge.
    fs::write(a.local("src").join("z"), b"held-z").unwrap();
    let held = a
        .plan_local("src", LocalEvent::Changed(p("/src/z")))
        .unwrap()
        .hash;
    assert_eq!(held.len(), 1);
    a.request_rescan("src").unwrap();
    let _ = a.send(ProtocolMessage::SubscribeAck { checkouts: vec![] });
    let _ = a.finish_crawl().unwrap();
    assert!(
        !a.crawl_pending(),
        "SubscribeAck invalidate_all_hashes must clear awaiting_hash on existing rescans"
    );
}

#[test]
fn rename_from_unindexed_dir_rehashes_same_stat_and_deletes_vanished_children() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());

    a.seed_remote_dir("src", "/src/a");
    let old_y = a.seed_remote_file("src", "/src/a/y", b"old");
    a.seed_remote_file("src", "/src/a/gone", b"gone");
    a.seed_remote_dir("src", "/src/a/sub");
    let old_deep = a.seed_remote_file("src", "/src/a/sub/deep", b"old-deep");

    let local = a.local("src").to_path_buf();
    let y_md = fs::symlink_metadata(local.join("a/y")).unwrap();
    let y_mtime = filetime::FileTime::from_last_modification_time(&y_md);
    let y_mode = y_md.mode() & 0o777;
    let deep_md = fs::symlink_metadata(local.join("a/sub/deep")).unwrap();
    let deep_mtime = filetime::FileTime::from_last_modification_time(&deep_md);
    let deep_mode = deep_md.mode() & 0o777;

    // Build unindexed replacement dir `tmp` with same-stat files and without `gone`.
    fs::create_dir_all(local.join("tmp/sub")).unwrap();
    fs::write(local.join("tmp/y"), b"new").unwrap();
    fs::set_permissions(local.join("tmp/y"), fs::Permissions::from_mode(y_mode)).unwrap();
    filetime::set_file_mtime(local.join("tmp/y"), y_mtime).unwrap();
    fs::write(local.join("tmp/sub/deep"), b"new-deep").unwrap();
    fs::set_permissions(
        local.join("tmp/sub/deep"),
        fs::Permissions::from_mode(deep_mode),
    )
    .unwrap();
    filetime::set_file_mtime(local.join("tmp/sub/deep"), deep_mtime).unwrap();

    fs::remove_dir_all(local.join("a")).unwrap();
    fs::rename(local.join("tmp"), local.join("a")).unwrap();

    let mut emitted = a
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/tmp"),
                to: p("/src/a"),
            },
        )
        .unwrap();
    emitted.extend(a.drain_hashes().unwrap());

    assert_eq!(
        a.meta("src", &p("/src/a/y"))
            .unwrap()
            .expect("/src/a/y indexed")
            .content_hash(),
        hash_bytes(b"new")
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/a/y")
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old_y))
        )),
        "expected FileAnnounce for /src/a/y: {emitted:?}"
    );
    assert_eq!(
        a.meta("src", &p("/src/a/sub/deep"))
            .unwrap()
            .expect("/src/a/sub/deep indexed")
            .content_hash(),
        hash_bytes(b"new-deep")
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/a/sub/deep")
                    && new.content_hash() == hash_bytes(b"new-deep")
                    && *basis == Some(file_node(&old_deep))
        )),
        "expected FileAnnounce for /src/a/sub/deep: {emitted:?}"
    );
    assert_eq!(a.meta("src", &p("/src/a/gone")).unwrap(), None);
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/a/gone")
        )),
        "expected Delete for /src/a/gone: {emitted:?}"
    );
}

#[test]
fn rename_from_reserved_dir_rehashes_same_stat_and_deletes_vanished_children() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());

    a.seed_remote_dir("src", "/src/a");
    let old_y = a.seed_remote_file("src", "/src/a/y", b"old");
    a.seed_remote_file("src", "/src/a/gone", b"gone");
    a.seed_remote_dir("src", "/src/a/sub");
    let old_deep = a.seed_remote_file("src", "/src/a/sub/deep", b"old-deep");

    let local = a.local("src").to_path_buf();
    let y_md = fs::symlink_metadata(local.join("a/y")).unwrap();
    let y_mtime = filetime::FileTime::from_last_modification_time(&y_md);
    let y_mode = y_md.mode() & 0o777;
    let deep_md = fs::symlink_metadata(local.join("a/sub/deep")).unwrap();
    let deep_mtime = filetime::FileTime::from_last_modification_time(&deep_md);
    let deep_mode = deep_md.mode() & 0o777;

    // Stage replacement inside reserved `.arborsync-tmp/stage`.
    fs::create_dir_all(local.join(".arborsync-tmp/stage/sub")).unwrap();
    fs::write(local.join(".arborsync-tmp/stage/y"), b"new").unwrap();
    fs::set_permissions(
        local.join(".arborsync-tmp/stage/y"),
        fs::Permissions::from_mode(y_mode),
    )
    .unwrap();
    filetime::set_file_mtime(local.join(".arborsync-tmp/stage/y"), y_mtime).unwrap();
    fs::write(local.join(".arborsync-tmp/stage/sub/deep"), b"new-deep").unwrap();
    fs::set_permissions(
        local.join(".arborsync-tmp/stage/sub/deep"),
        fs::Permissions::from_mode(deep_mode),
    )
    .unwrap();
    filetime::set_file_mtime(local.join(".arborsync-tmp/stage/sub/deep"), deep_mtime).unwrap();

    fs::remove_dir_all(local.join("a")).unwrap();
    fs::rename(local.join(".arborsync-tmp/stage"), local.join("a")).unwrap();

    let mut emitted = a
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/.arborsync-tmp/stage"),
                to: p("/src/a"),
            },
        )
        .unwrap();
    emitted.extend(a.drain_hashes().unwrap());

    assert_eq!(
        a.meta("src", &p("/src/a/y"))
            .unwrap()
            .expect("/src/a/y indexed")
            .content_hash(),
        hash_bytes(b"new")
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/a/y")
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old_y))
        )),
        "expected FileAnnounce for /src/a/y: {emitted:?}"
    );
    assert_eq!(
        a.meta("src", &p("/src/a/sub/deep"))
            .unwrap()
            .expect("/src/a/sub/deep indexed")
            .content_hash(),
        hash_bytes(b"new-deep")
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/a/sub/deep")
                    && new.content_hash() == hash_bytes(b"new-deep")
                    && *basis == Some(file_node(&old_deep))
        )),
        "expected FileAnnounce for /src/a/sub/deep: {emitted:?}"
    );
    assert_eq!(a.meta("src", &p("/src/a/gone")).unwrap(), None);
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/a/gone")
        )),
        "expected Delete for /src/a/gone: {emitted:?}"
    );
}

#[test]
fn rename_unindexed_source_to_vanished_indexed_dest_deletes_dest() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());

    a.seed_remote_dir("src", "/src/a");
    a.seed_remote_file("src", "/src/a/y", b"old");
    a.seed_remote_dir("src", "/src/a/sub");
    a.seed_remote_file("src", "/src/a/sub/deep", b"old-deep");

    // Simulate unindexed `tmp` renamed onto indexed `a` and then `a` removed
    // before `LocalEvent::Renamed` is delivered.
    let local = a.local("src").to_path_buf();
    fs::remove_dir_all(local.join("a")).unwrap();

    let mut emitted = a
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/tmp"),
                to: p("/src/a"),
            },
        )
        .unwrap();
    emitted.extend(a.drain_hashes().unwrap());

    for gone in ["/src/a", "/src/a/y", "/src/a/sub", "/src/a/sub/deep"] {
        assert_eq!(
            a.meta("src", &p(gone)).unwrap(),
            None,
            "{gone} must be removed from index"
        );
        assert!(
            emitted
                .iter()
                .any(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p(gone))),
            "expected Delete for {gone}: {emitted:?}"
        );
    }
}

#[test]
fn master_rename_from_unindexed_dir_rehashes_same_stat_and_deletes_vanished_children() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let _ = m.poll(ALICE);

    m.seed_dir(ALICE, "src", "/src/a");
    m.seed_file(ALICE, "src", "/src/a/y", b"old");
    m.seed_file(ALICE, "src", "/src/a/gone", b"gone");
    m.seed_dir(ALICE, "src", "/src/a/sub");
    m.seed_file(ALICE, "src", "/src/a/sub/deep", b"old-deep");
    m.seed_file(ALICE, "src", "/src/a/sub/gone_deep", b"gone-deep");
    let _ = m.poll(ALICE);

    let root = s.central_root();
    let y_md = fs::symlink_metadata(root.join("src/a/y")).unwrap();
    let y_mtime = filetime::FileTime::from_last_modification_time(&y_md);
    let y_mode = y_md.mode() & 0o777;
    let deep_md = fs::symlink_metadata(root.join("src/a/sub/deep")).unwrap();
    let deep_mtime = filetime::FileTime::from_last_modification_time(&deep_md);
    let deep_mode = deep_md.mode() & 0o777;

    // Build unindexed replacement dir `tmp` with same-stat files and omitting `gone` + `sub/gone_deep`.
    fs::create_dir_all(root.join("src/tmp/sub")).unwrap();
    fs::write(root.join("src/tmp/y"), b"new").unwrap();
    fs::set_permissions(root.join("src/tmp/y"), fs::Permissions::from_mode(y_mode)).unwrap();
    filetime::set_file_mtime(root.join("src/tmp/y"), y_mtime).unwrap();
    fs::write(root.join("src/tmp/sub/deep"), b"new-deep").unwrap();
    fs::set_permissions(
        root.join("src/tmp/sub/deep"),
        fs::Permissions::from_mode(deep_mode),
    )
    .unwrap();
    filetime::set_file_mtime(root.join("src/tmp/sub/deep"), deep_mtime).unwrap();

    fs::remove_dir_all(root.join("src/a")).unwrap();
    fs::rename(root.join("src/tmp"), root.join("src/a")).unwrap();

    m.note_local(LocalEvent::Renamed {
        from: p("/src/tmp"),
        to: p("/src/a"),
    })
    .unwrap();

    assert_eq!(
        m.meta(&p("/src/a/y"))
            .unwrap()
            .expect("/src/a/y indexed on master")
            .content_hash(),
        hash_bytes(b"new")
    );
    assert_eq!(
        m.meta(&p("/src/a/sub/deep"))
            .unwrap()
            .expect("/src/a/sub/deep indexed on master")
            .content_hash(),
        hash_bytes(b"new-deep")
    );
    assert_eq!(m.meta(&p("/src/a/gone")).unwrap(), None);
    assert_eq!(m.meta(&p("/src/a/sub/gone_deep")).unwrap(), None);

    let alice_msgs = m.poll(ALICE);
    assert!(
        alice_msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/a/y") && new.content_hash() == hash_bytes(b"new")
        )),
        "Alice must receive updated FileAnnounce for /src/a/y: {alice_msgs:?}"
    );
    assert!(
        alice_msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/a/sub/deep") && new.content_hash() == hash_bytes(b"new-deep")
        )),
        "Alice must receive updated FileAnnounce for /src/a/sub/deep: {alice_msgs:?}"
    );
    assert!(
        alice_msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/a/gone")
        )),
        "Alice must receive Delete for /src/a/gone: {alice_msgs:?}"
    );
    assert!(
        alice_msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/a/sub/gone_deep")
        )),
        "Alice must receive Delete for /src/a/sub/gone_deep: {alice_msgs:?}"
    );

    // Also verify rename from reserved `/.arborsync-tmp/stage` onto `/src/a`:
    // same-stat `/src/a/y` rehashes to `fin` and omitted `/src/a/sub` subtree deletes.
    fs::create_dir_all(root.join(".arborsync-tmp/stage")).unwrap();
    fs::write(root.join(".arborsync-tmp/stage/y"), b"fin").unwrap();
    fs::set_permissions(
        root.join(".arborsync-tmp/stage/y"),
        fs::Permissions::from_mode(y_mode),
    )
    .unwrap();
    filetime::set_file_mtime(root.join(".arborsync-tmp/stage/y"), y_mtime).unwrap();
    fs::remove_dir_all(root.join("src/a")).unwrap();
    fs::rename(root.join(".arborsync-tmp/stage"), root.join("src/a")).unwrap();

    m.note_local(LocalEvent::Renamed {
        from: p("/.arborsync-tmp/stage"),
        to: p("/src/a"),
    })
    .unwrap();

    assert_eq!(
        m.meta(&p("/src/a/y"))
            .unwrap()
            .expect("/src/a/y indexed after reserved rename")
            .content_hash(),
        hash_bytes(b"fin")
    );
    assert_eq!(m.meta(&p("/src/a/sub")).unwrap(), None);
    assert_eq!(m.meta(&p("/src/a/sub/deep")).unwrap(), None);

    let reserved_msgs = m.poll(ALICE);
    assert!(
        reserved_msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/a/y") && new.content_hash() == hash_bytes(b"fin")
        )),
        "Alice must receive FileAnnounce for /src/a/y after reserved rename: {reserved_msgs:?}"
    );
    assert!(
        reserved_msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/a/sub")
        )),
        "Alice must receive Delete for /src/a/sub after reserved rename: {reserved_msgs:?}"
    );

    // Also verify unindexed source renamed onto vanished indexed destination deletes dest.
    fs::remove_dir_all(root.join("src/a")).unwrap();
    m.note_local(LocalEvent::Renamed {
        from: p("/src/tmp2"),
        to: p("/src/a"),
    })
    .unwrap();
    assert_eq!(m.meta(&p("/src/a")).unwrap(), None);
    assert_eq!(m.meta(&p("/src/a/y")).unwrap(), None);
    let vanished_msgs = m.poll(ALICE);
    assert!(
        vanished_msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/a")
        )),
        "Alice must receive Delete for /src/a after vanished dest rename: {vanished_msgs:?}"
    );
}

#[test]
fn held_done_vanished() {
    use arborsync_core::merkle::empty_dir_node;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");

    let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    let job = plan.hash.into_iter().next().unwrap();
    a.start_hashed(&job.key);
    let done = job.run();

    // Delete `/src/x` AFTER the worker hashed it but BEFORE commit_hashed_batch.
    fs::remove_file(a.local("src").join("x")).unwrap();

    let partial = a.rescan("src").unwrap();
    assert!(
        a.crawl_pending(),
        "rescan must stay pending while held hash owns /src/x"
    );
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. })),
        "rescan must not emit RootReport while held hash is pending: {partial:?}"
    );

    let mut emitted = a.commit_hashed_batch([done]).unwrap();
    emitted.extend(a.finish_crawl().unwrap());
    assert!(!a.crawl_pending());

    assert_eq!(
        a.meta("src", &p(P)).unwrap(),
        None,
        "stale HashDone must not retain or restore vanished /src/x in index"
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::Delete { path, basis, .. }
                if path == &p(P) && *basis == file_node(&old)
        )),
        "vanished /src/x must emit Delete: {emitted:?}"
    );
    assert!(
        !emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p(P)
        )),
        "vanished /src/x must not emit FileAnnounce: {emitted:?}"
    );
    let empty_root = empty_dir_node();
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == empty_root.as_bytes()
        )),
        "emitted RootReport must match empty_dir_node(): {emitted:?}"
    );
}

#[test]
fn held_done_newer() {
    use arborsync_core::merkle::dir_node;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");

    let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    let job = plan.hash.into_iter().next().unwrap();
    a.start_hashed(&job.key);
    let done = job.run();

    // Overwrite `/src/x` AFTER the worker hashed `old`.
    fs::write(a.local("src").join("x"), b"newer").unwrap();

    let partial = a.rescan("src").unwrap();
    assert!(
        a.crawl_pending(),
        "rescan must stay pending while held hash owns /src/x"
    );
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. })),
        "rescan must not emit RootReport while held hash is pending: {partial:?}"
    );

    let committed = a.commit_hashed_batch([done]).unwrap();
    assert!(
        a.crawl_pending(),
        "stale HashDone must enqueue fresh forced hash and keep rescan pending"
    );
    assert!(
        !committed
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. })),
        "stale HashDone must not prematurely finish rescan: {committed:?}"
    );

    let mut emitted = committed;
    emitted.extend(a.finish_crawl().unwrap());
    assert!(!a.crawl_pending());

    let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(b"newer"));
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"newer")
                    && *basis == Some(file_node(&old))
        )),
        "fresh forced hash must announce newer bytes: {emitted:?}"
    );
    let expected_root = dir_node(&[dir_file("x", &indexed)]);
    let stale_root = dir_node(&[dir_file("x", &old)]);
    assert_ne!(expected_root, stale_root);
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == expected_root.as_bytes()
        )),
        "RootReport must reflect newer bytes (not old): {emitted:?}"
    );
}

#[test]
fn held_done_same_stat_overwrite_rehashes_during_rescan() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use arborsync_core::merkle::dir_node;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let host = a.local("src").join("x");
    let orig_md = fs::symlink_metadata(&host).unwrap();
    let orig_mtime = filetime::FileTime::from_last_modification_time(&orig_md);
    let orig_mode = orig_md.mode() & 0o7777;

    let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    let job = plan.hash.into_iter().next().unwrap();
    a.start_hashed(&job.key);
    let done = job.run();

    // Immediately overwrite with same size (3 bytes), same mode, and same mtime.
    fs::write(&host, b"new").unwrap();
    fs::set_permissions(&host, fs::Permissions::from_mode(orig_mode)).unwrap();
    filetime::set_file_mtime(&host, orig_mtime).unwrap();

    let partial = a.rescan("src").unwrap();
    assert!(a.crawl_pending());
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. }))
    );

    let committed = a.commit_hashed_batch([done]).unwrap();
    assert!(
        a.crawl_pending(),
        "same-stat overwrite must be detected as stale and keep rescan pending"
    );
    assert!(
        !committed
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. }))
    );

    let mut emitted = committed;
    emitted.extend(a.finish_crawl().unwrap());
    assert!(!a.crawl_pending());

    let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(b"new"));
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old))
        )),
        "expected FileAnnounce for same-stat overwrite: {emitted:?}"
    );
    let expected_root = dir_node(&[dir_file("x", &indexed)]);
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == expected_root.as_bytes()
        )),
        "expected fresh RootReport reflecting same-stat overwrite: {emitted:?}"
    );
}

#[test]
fn held_done_replaced_by_dir_with_children_reconciles_subtree() {
    use arborsync_core::merkle::dir_node;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    a.seed_remote_file("src", P, b"old");

    // (a) File replaced by dir `/src/x/child` AFTER `job.run()`.
    let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    let job = plan.hash.into_iter().next().unwrap();
    a.start_hashed(&job.key);
    let done = job.run();

    let host_x = a.local("src").join("x");
    fs::remove_file(&host_x).unwrap();
    fs::create_dir(&host_x).unwrap();
    fs::write(host_x.join("child"), b"child-body").unwrap();

    let partial = a.rescan("src").unwrap();
    assert!(a.crawl_pending());
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. }))
    );

    let committed = a.commit_hashed_batch([done]).unwrap();
    assert!(
        a.crawl_pending(),
        "replacing file with dir containing child must keep rescan pending until child hashes"
    );
    let mut emitted = committed;
    emitted.extend(a.finish_crawl().unwrap());
    assert!(!a.crawl_pending());

    let x_meta = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
    assert!(x_meta.is_dir(), "expected /src/x to be indexed as Dir, got {x_meta:?}");
    let child_meta = a
        .meta("src", &p("/src/x/child"))
        .unwrap()
        .expect("/src/x/child indexed");
    assert_eq!(child_meta.content_hash(), hash_bytes(b"child-body"));
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && new.is_dir()
        )),
        "expected Dir FileAnnounce for /src/x: {emitted:?}"
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/x/child") && new.content_hash() == hash_bytes(b"child-body")
        )),
        "expected child FileAnnounce for /src/x/child: {emitted:?}"
    );
    let expected_root = dir_node(&[dir_child_dir(
        "x",
        dir_node(&[dir_file("child", &child_meta)]),
    )]);
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == expected_root.as_bytes()
        )),
        "expected fresh RootReport with /src/x/child: {emitted:?}"
    );

    // (b) File replaced by dir `/src/y/leaf` BEFORE `job.run()` so `HashDone`
    // itself observes `Dir` — commit_hashed_batch must still scan its children.
    a.seed_remote_file("src", "/src/y", b"old-y");
    let plan_y = a
        .plan_local("src", LocalEvent::Changed(p("/src/y")))
        .unwrap();
    assert_eq!(plan_y.hash.len(), 1);
    let job_y = plan_y.hash.into_iter().next().unwrap();
    a.start_hashed(&job_y.key);

    let host_y = a.local("src").join("y");
    fs::remove_file(&host_y).unwrap();
    fs::create_dir(&host_y).unwrap();
    fs::write(host_y.join("leaf"), b"leaf-body").unwrap();

    let done_y = job_y.run();
    let mut out_y = a.commit_hashed_batch([done_y]).unwrap();
    out_y.extend(a.finish_crawl().unwrap());

    assert!(
        a.meta("src", &p("/src/y"))
            .unwrap()
            .expect("/src/y indexed")
            .is_dir()
    );
    assert_eq!(
        a.meta("src", &p("/src/y/leaf"))
            .unwrap()
            .expect("/src/y/leaf indexed")
            .content_hash(),
        hash_bytes(b"leaf-body")
    );
    assert!(
        out_y.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/y/leaf") && new.content_hash() == hash_bytes(b"leaf-body")
        )),
        "expected FileAnnounce for /src/y/leaf: {out_y:?}"
    );
}

#[test]
fn master_held_done_vanished_and_newer_do_not_commit_stale_hash() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let _ = m.poll(ALICE);
    let root = s.central_root();

    // (a) Vanished after `job.run()`: Master rejects stale HashDone, removes row, fans out Delete.
    m.seed_file(ALICE, "src", "/src/vanish", b"old");
    let _ = m.poll(ALICE);
    let vanish_job = m
        .plan_local(LocalEvent::Changed(p("/src/vanish")))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    m.start_hashed(&vanish_job.key);
    let vanish_done = vanish_job.run();

    fs::remove_file(root.join("src/vanish")).unwrap();
    let follow = m.commit_hashed_batch([vanish_done]).unwrap();
    assert!(follow.hash.is_empty());
    assert_eq!(m.meta(&p("/src/vanish")).unwrap(), None);
    let out = m.poll(ALICE);
    assert!(
        out.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::Delete { path, .. } if path == &p("/src/vanish")
        )),
        "expected Delete fan-out for vanished /src/vanish: {out:?}"
    );
    assert!(
        !out.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/vanish")
        )),
        "must not announce stale vanished /src/vanish: {out:?}"
    );

    // (b) Overwritten with newer bytes after `job.run()`: Master rejects stale HashDone and rehashes.
    m.seed_file(ALICE, "src", "/src/mod", b"old");
    let _ = m.poll(ALICE);
    let mod_job = m
        .plan_local(LocalEvent::Changed(p("/src/mod")))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    m.start_hashed(&mod_job.key);
    let mod_done = mod_job.run();

    fs::write(root.join("src/mod"), b"newer").unwrap();
    let follow = m.commit_hashed_batch([mod_done]).unwrap();
    assert_eq!(
        follow.hash.len(),
        1,
        "stale HashDone on Master must enqueue fresh forced hash"
    );
    assert!(m.poll(ALICE).is_empty(), "stale HashDone must not fan out");

    let dones: Vec<_> = follow
        .hash
        .into_iter()
        .map(|n| {
            m.start_hashed(&n.key);
            n.run()
        })
        .collect();
    assert!(m.commit_hashed_batch(dones).unwrap().hash.is_empty());
    assert_eq!(
        m.meta(&p("/src/mod")).unwrap().unwrap().content_hash(),
        hash_bytes(b"newer")
    );
    let out = m.poll(ALICE);
    assert!(
        out.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/mod") && new.content_hash() == hash_bytes(b"newer")
        )),
        "expected FileAnnounce with newer bytes on Master: {out:?}"
    );

    // (c) Same-stat overwrite (same size, mode, mtime) after `job.run()` within coarse window.
    m.seed_file(ALICE, "src", "/src/samestat", b"old");
    let _ = m.poll(ALICE);
    let ss_host = root.join("src/samestat");
    let orig_md = fs::symlink_metadata(&ss_host).unwrap();
    let orig_mtime = filetime::FileTime::from_last_modification_time(&orig_md);
    let orig_mode = orig_md.mode() & 0o7777;

    let ss_job = m
        .plan_local(LocalEvent::Changed(p("/src/samestat")))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    m.start_hashed(&ss_job.key);
    let ss_done = ss_job.run();

    fs::write(&ss_host, b"new").unwrap();
    fs::set_permissions(&ss_host, fs::Permissions::from_mode(orig_mode)).unwrap();
    filetime::set_file_mtime(&ss_host, orig_mtime).unwrap();

    let follow = m.commit_hashed_batch([ss_done]).unwrap();
    assert_eq!(
        follow.hash.len(),
        1,
        "same-stat overwrite on Master must enqueue fresh forced hash"
    );
    let dones: Vec<_> = follow
        .hash
        .into_iter()
        .map(|n| {
            m.start_hashed(&n.key);
            n.run()
        })
        .collect();
    assert!(m.commit_hashed_batch(dones).unwrap().hash.is_empty());
    assert_eq!(
        m.meta(&p("/src/samestat")).unwrap().unwrap().content_hash(),
        hash_bytes(b"new")
    );
    let out = m.poll(ALICE);
    assert!(
        out.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/samestat") && new.content_hash() == hash_bytes(b"new")
        )),
        "expected FileAnnounce for same-stat overwrite on Master: {out:?}"
    );

    // (d) Newly created file overwritten before `commit_hashed_batch` must never commit stale `old`.
    fs::write(root.join("src/fresh"), b"old").unwrap();
    let fresh_job = m
        .plan_local(LocalEvent::Changed(p("/src/fresh")))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    m.start_hashed(&fresh_job.key);
    let fresh_done = fresh_job.run();
    fs::write(root.join("src/fresh"), b"fresh-newer").unwrap();

    let follow = m.commit_hashed_batch([fresh_done]).unwrap();
    assert_eq!(follow.hash.len(), 1);
    assert_eq!(
        m.meta(&p("/src/fresh")).unwrap(),
        None,
        "stale HashDone must never commit stale `old` row for new file"
    );
    let dones: Vec<_> = follow
        .hash
        .into_iter()
        .map(|n| {
            m.start_hashed(&n.key);
            n.run()
        })
        .collect();
    assert!(m.commit_hashed_batch(dones).unwrap().hash.is_empty());
    assert_eq!(
        m.meta(&p("/src/fresh")).unwrap().unwrap().content_hash(),
        hash_bytes(b"fresh-newer")
    );
    let out = m.poll(ALICE);
    assert!(
        out.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/fresh") && new.content_hash() == hash_bytes(b"fresh-newer")
        )),
        "expected fresh-newer announce on Master: {out:?}"
    );
    assert!(
        !out.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/fresh") && new.content_hash() == hash_bytes(b"old")
        )),
        "stale `old` must never be announced on Master: {out:?}"
    );

    // (e) File replaced by dir with child BEFORE `job.run()` must scan children on Master too.
    m.seed_file(ALICE, "src", "/src/todir", b"old-file");
    let _ = m.poll(ALICE);
    let todir_job = m
        .plan_local(LocalEvent::Changed(p("/src/todir")))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    m.start_hashed(&todir_job.key);
    let todir_host = root.join("src/todir");
    fs::remove_file(&todir_host).unwrap();
    fs::create_dir(&todir_host).unwrap();
    fs::write(todir_host.join("child"), b"dir-child").unwrap();
    let todir_done = todir_job.run();

    let follow = m.commit_hashed_batch([todir_done]).unwrap();
    assert_eq!(follow.hash.len(), 1);
    let dones: Vec<_> = follow
        .hash
        .into_iter()
        .map(|n| {
            m.start_hashed(&n.key);
            n.run()
        })
        .collect();
    assert!(m.commit_hashed_batch(dones).unwrap().hash.is_empty());
    assert!(m.meta(&p("/src/todir")).unwrap().unwrap().is_dir());
    assert_eq!(
        m.meta(&p("/src/todir/child"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"dir-child")
    );
}

#[test]
fn indexed_slave() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    a.seed_remote_dir("src", "/src/a");
    let old_y = a.seed_remote_file("src", "/src/a/y", b"old");
    let old_gone = a.seed_remote_file("src", "/src/a/gone", b"gone");

    let local = a.local("src");
    let y_md = fs::symlink_metadata(local.join("a/y")).unwrap();
    let y_mtime = filetime::FileTime::from_last_modification_time(&y_md);
    let y_mode = y_md.mode() & 0o7777;

    fs::rename(local.join("a"), local.join("b")).unwrap();
    fs::write(local.join("b/y"), b"new").unwrap();
    fs::set_permissions(local.join("b/y"), fs::Permissions::from_mode(y_mode)).unwrap();
    filetime::set_file_mtime(local.join("b/y"), y_mtime).unwrap();
    fs::remove_file(local.join("b/gone")).unwrap();

    let out = a
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/a"),
                to: p("/src/b"),
            },
        )
        .unwrap();
    let (id, to_node) = match &out[..] {
        [ProtocolMessage::Rename {
            transfer_id,
            checkout_id,
            from,
            to,
            to_new,
            ..
        }] if checkout_id == "src" && from == &p("/src/a") && to == &p("/src/b") => {
            (*transfer_id, file_node(to_new))
        }
        other => panic!("expected atomic Rename fast path, got {other:?}"),
    };

    let follow = a.send_and_drain(cas_accept(id, "src", "/src/b", Some(to_node)));
    assert_eq!(
        a.meta("src", &p("/src/b/gone")).unwrap(),
        None,
        "vanished /src/b/gone must be removed from index after Rename settles"
    );
    assert_eq!(
        a.meta("src", &p("/src/b/y"))
            .unwrap()
            .expect("/src/b/y indexed")
            .content_hash(),
        hash_bytes(b"new"),
        "same-stat edited /src/b/y must be rehashed and updated after Rename settles"
    );
    assert!(
        follow.iter().any(|m| matches!(
            m,
            ProtocolMessage::Delete { path, basis, .. }
                if path == &p("/src/b/gone") && *basis == file_node(&old_gone)
        )),
        "expected corrective Delete for /src/b/gone: {follow:?}"
    );
    assert!(
        follow.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/b/y")
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old_y))
        )),
        "expected corrective FileAnnounce for /src/b/y: {follow:?}"
    );
}

#[test]
fn indexed_master() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let _ = m.poll(ALICE);

    m.seed_dir(ALICE, "src", "/src/a");
    let old_y = m.seed_file(ALICE, "src", "/src/a/y", b"old");
    let old_gone = m.seed_file(ALICE, "src", "/src/a/gone", b"gone");
    let _ = m.poll(ALICE);

    let root = s.central_root();
    let y_md = fs::symlink_metadata(root.join("src/a/y")).unwrap();
    let y_mtime = filetime::FileTime::from_last_modification_time(&y_md);
    let y_mode = y_md.mode() & 0o7777;

    fs::rename(root.join("src/a"), root.join("src/b")).unwrap();
    fs::write(root.join("src/b/y"), b"new").unwrap();
    fs::set_permissions(root.join("src/b/y"), fs::Permissions::from_mode(y_mode)).unwrap();
    filetime::set_file_mtime(root.join("src/b/y"), y_mtime).unwrap();
    fs::remove_file(root.join("src/b/gone")).unwrap();

    m.note_local(LocalEvent::Renamed {
        from: p("/src/a"),
        to: p("/src/b"),
    })
    .unwrap();

    assert_eq!(
        m.meta(&p("/src/b/gone")).unwrap(),
        None,
        "vanished /src/b/gone must be removed from master index"
    );
    assert_eq!(
        m.meta(&p("/src/b/y"))
            .unwrap()
            .expect("/src/b/y indexed on master")
            .content_hash(),
        hash_bytes(b"new"),
        "same-stat edited /src/b/y must be updated on master"
    );

    let msgs = m.poll(ALICE);
    assert!(
        msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::Rename { from, to, .. }
                if from == &p("/src/a") && to == &p("/src/b")
        )),
        "expected atomic Rename fanout on master: {msgs:?}"
    );
    assert!(
        msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::Delete { path, basis, .. }
                if path == &p("/src/b/gone") && *basis == file_node(&old_gone)
        )),
        "expected corrective Delete fanout for /src/b/gone: {msgs:?}"
    );
    assert!(
        msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/b/y")
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old_y))
        )),
        "expected corrective FileAnnounce fanout for /src/b/y: {msgs:?}"
    );
}

#[test]
fn indexed_dir_rename_unchanged_descendants_emit_no_extra_messages() {
    // 1. Slave clean directory rename: emits only Rename; post-accept verification emits 0 messages.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let a_dir = a.seed_remote_dir("src", "/src/a");
        a.seed_remote_file("src", "/src/a/y", b"old");
        let sub_dir = a.seed_remote_dir("src", "/src/a/sub");
        a.seed_remote_file("src", "/src/a/sub/deep", b"deep-bytes");

        let local = a.local("src");
        // Align parent dir mtimes with their synced index rows after seeding children.
        s.tree(&local).set_mtime_ns("a/sub", sub_dir.mtime_ns());
        s.tree(&local).set_mtime_ns("a", a_dir.mtime_ns());
        fs::rename(local.join("a"), local.join("b")).unwrap();
        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/a"),
                    to: p("/src/b"),
                },
            )
            .unwrap();
        let (id, to_node) = match &out[..] {
            [ProtocolMessage::Rename {
                transfer_id,
                from,
                to,
                to_new,
                ..
            }] if from == &p("/src/a") && to == &p("/src/b") => (*transfer_id, file_node(to_new)),
            other => panic!("expected single Rename on slave, got {other:?}"),
        };

        let after_accept = a.send_and_drain(cas_accept(id, "src", "/src/b", Some(to_node)));
        assert!(
            after_accept.is_empty(),
            "clean directory rename on slave must emit zero extra messages after accept: {after_accept:?}"
        );
        assert_eq!(
            a.meta("src", &p("/src/b/y")).unwrap().unwrap().content_hash(),
            hash_bytes(b"old")
        );
        assert_eq!(
            a.meta("src", &p("/src/b/sub/deep"))
                .unwrap()
                .unwrap()
                .content_hash(),
            hash_bytes(b"deep-bytes")
        );
    }

    // 2. Master clean directory rename: fanout contains only Rename and zero extra messages.
    {
        let s = SyncSandbox::new();
        let mut m = two_slave_master(&s, MemoryContent::new());
        m.sub_alice();
        let _ = m.poll(ALICE);

        let a_dir = m.seed_dir(ALICE, "src", "/src/a");
        m.seed_file(ALICE, "src", "/src/a/y", b"old");
        let sub_dir = m.seed_dir(ALICE, "src", "/src/a/sub");
        m.seed_file(ALICE, "src", "/src/a/sub/deep", b"deep-bytes");
        let _ = m.poll(ALICE);

        let root = s.central_root();
        // Align parent dir mtimes with their synced index rows after seeding children.
        s.tree(&root).set_mtime_ns("src/a/sub", sub_dir.mtime_ns());
        s.tree(&root).set_mtime_ns("src/a", a_dir.mtime_ns());
        fs::rename(root.join("src/a"), root.join("src/b")).unwrap();
        m.note_local(LocalEvent::Renamed {
            from: p("/src/a"),
            to: p("/src/b"),
        })
        .unwrap();

        let msgs = m.poll(ALICE);
        assert!(
            matches!(
                &msgs[..],
                [ProtocolMessage::Rename { from, to, .. }]
                    if from == &p("/src/a") && to == &p("/src/b")
            ),
            "clean directory rename on master must emit only Rename: {msgs:?}"
        );
        assert_eq!(
            m.meta(&p("/src/b/y")).unwrap().unwrap().content_hash(),
            hash_bytes(b"old")
        );
        assert_eq!(
            m.meta(&p("/src/b/sub/deep")).unwrap().unwrap().content_hash(),
            hash_bytes(b"deep-bytes")
        );
    }
}

#[test]
fn indexed_file_rename_same_stat_edit_is_detected_on_slave_and_master() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    // 1. Slave: regular file renamed and overwritten with same size, mode, and mtime.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        a.seed_remote_file("src", "/src/a", b"old");

        let local = a.local("src");
        let md = fs::symlink_metadata(local.join("a")).unwrap();
        let orig_mtime = filetime::FileTime::from_last_modification_time(&md);
        let orig_mode = md.mode() & 0o7777;

        fs::rename(local.join("a"), local.join("b")).unwrap();
        fs::write(local.join("b"), b"new").unwrap();
        fs::set_permissions(local.join("b"), fs::Permissions::from_mode(orig_mode)).unwrap();
        filetime::set_file_mtime(local.join("b"), orig_mtime).unwrap();

        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/a"),
                    to: p("/src/b"),
                },
            )
            .unwrap();
        let (id, to_node) = match &out[..] {
            [ProtocolMessage::Rename {
                transfer_id,
                from,
                to,
                to_new,
                ..
            }] if from == &p("/src/a") && to == &p("/src/b") => (*transfer_id, file_node(to_new)),
            other => panic!("expected Rename on slave file rename, got {other:?}"),
        };

        let follow = a.send_and_drain(cas_accept(id, "src", "/src/b", Some(to_node)));
        assert_eq!(
            a.meta("src", &p("/src/b")).unwrap().unwrap().content_hash(),
            hash_bytes(b"new"),
            "same-stat edit on renamed regular file must update slave index"
        );
        assert!(
            matches!(
                &follow[..],
                [ProtocolMessage::FileAnnounce { path, new, basis, .. }]
                    if path == &p("/src/b")
                        && new.content_hash() == hash_bytes(b"new")
                        && *basis == Some(to_node)
            ),
            "expected corrective FileAnnounce for renamed regular file on slave: {follow:?}"
        );

        // Clean regular-file rename emits zero extra messages after accept.
        a.seed_remote_file("src", "/src/clean_a", b"same");
        fs::rename(local.join("clean_a"), local.join("clean_b")).unwrap();
        let clean_out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/clean_a"),
                    to: p("/src/clean_b"),
                },
            )
            .unwrap();
        let (clean_id, clean_node) = match &clean_out[..] {
            [ProtocolMessage::Rename {
                transfer_id,
                to_new,
                ..
            }] => (*transfer_id, file_node(to_new)),
            other => panic!("expected Rename for clean file, got {other:?}"),
        };
        assert!(
            a.send_and_drain(cas_accept(clean_id, "src", "/src/clean_b", Some(clean_node)))
                .is_empty(),
            "unchanged renamed regular file must emit zero extra messages on slave"
        );
    }

    // 2. Master: regular file renamed and overwritten with same size, mode, and mtime.
    {
        let s = SyncSandbox::new();
        let mut m = two_slave_master(&s, MemoryContent::new());
        m.sub_alice();
        let _ = m.poll(ALICE);

        m.seed_file(ALICE, "src", "/src/a", b"old");
        let _ = m.poll(ALICE);

        let root = s.central_root();
        let md = fs::symlink_metadata(root.join("src/a")).unwrap();
        let orig_mtime = filetime::FileTime::from_last_modification_time(&md);
        let orig_mode = md.mode() & 0o7777;

        fs::rename(root.join("src/a"), root.join("src/b")).unwrap();
        fs::write(root.join("src/b"), b"new").unwrap();
        fs::set_permissions(root.join("src/b"), fs::Permissions::from_mode(orig_mode)).unwrap();
        filetime::set_file_mtime(root.join("src/b"), orig_mtime).unwrap();

        m.note_local(LocalEvent::Renamed {
            from: p("/src/a"),
            to: p("/src/b"),
        })
        .unwrap();

        assert_eq!(
            m.meta(&p("/src/b")).unwrap().unwrap().content_hash(),
            hash_bytes(b"new"),
            "same-stat edit on renamed regular file must update master index"
        );
        let msgs = m.poll(ALICE);
        assert!(
            msgs.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::Rename { from, to, .. }
                    if from == &p("/src/a") && to == &p("/src/b")
            )),
            "expected Rename fanout on master: {msgs:?}"
        );
        assert!(
            msgs.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/b") && new.content_hash() == hash_bytes(b"new")
            )),
            "expected corrective FileAnnounce for renamed regular file on master: {msgs:?}"
        );

        // Clean regular-file rename on master emits only Rename.
        m.seed_file(ALICE, "src", "/src/clean_a", b"same");
        let _ = m.poll(ALICE);
        fs::rename(root.join("src/clean_a"), root.join("src/clean_b")).unwrap();
        m.note_local(LocalEvent::Renamed {
            from: p("/src/clean_a"),
            to: p("/src/clean_b"),
        })
        .unwrap();
        let clean_msgs = m.poll(ALICE);
        assert!(
            matches!(
                &clean_msgs[..],
                [ProtocolMessage::Rename { from, to, .. }]
                    if from == &p("/src/clean_a") && to == &p("/src/clean_b")
            ),
            "unchanged renamed regular file must emit only Rename on master: {clean_msgs:?}"
        );
    }
}

#[test]
fn indexed_dir_rename_rejected_at_to_undoes_and_reconciles_descendants_at_from() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    // 1. CasReject at `to` with master winner dir restores `a`, adopts winner at `b`,
    //    and reconciles modified & vanished descendants moved back under `a`.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        a.seed_remote_dir("src", "/src/a");
        let old_y = a.seed_remote_file("src", "/src/a/y", b"old");
        let old_gone = a.seed_remote_file("src", "/src/a/gone", b"gone");

        let local = a.local("src");
        let y_md = fs::symlink_metadata(local.join("a/y")).unwrap();
        let y_mtime = filetime::FileTime::from_last_modification_time(&y_md);
        let y_mode = y_md.mode() & 0o7777;

        fs::rename(local.join("a"), local.join("b")).unwrap();
        fs::write(local.join("b/y"), b"new").unwrap();
        fs::set_permissions(local.join("b/y"), fs::Permissions::from_mode(y_mode)).unwrap();
        filetime::set_file_mtime(local.join("b/y"), y_mtime).unwrap();
        fs::remove_file(local.join("b/gone")).unwrap();

        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/a"),
                    to: p("/src/b"),
                },
            )
            .unwrap();
        let id = match &out[..] {
            [ProtocolMessage::Rename { transfer_id, .. }] => *transfer_id,
            other => panic!("expected Rename, got {other:?}"),
        };

        let winner_dir = dir_meta_at(MTIME + 1, 0o040755);
        let follow = a.send_and_drain(cas_reject(id, "src", "/src/b", Some(winner_dir.clone())));

        assert!(local.join("a").is_dir(), "rename undo must restore /src/a");
        assert!(local.join("b").is_dir(), "winner dir must be installed at /src/b");
        assert_eq!(fs::read(local.join("a/y")).unwrap(), b"new");
        assert!(!local.join("a/gone").exists());
        assert_eq!(a.meta("src", &p("/src/b")).unwrap(), Some(winner_dir));
        assert_eq!(
            a.meta("src", &p("/src/a/gone")).unwrap(),
            None,
            "vanished /src/a/gone must be removed after rename undo"
        );
        assert_eq!(
            a.meta("src", &p("/src/a/y"))
                .unwrap()
                .expect("/src/a/y indexed")
                .content_hash(),
            hash_bytes(b"new"),
            "same-stat edited /src/a/y must be updated after rename undo"
        );
        assert!(
            follow.iter().any(|m| matches!(
                m,
                ProtocolMessage::Delete { path, basis, .. }
                    if path == &p("/src/a/gone") && *basis == file_node(&old_gone)
            )),
            "expected corrective Delete for restored /src/a/gone: {follow:?}"
        );
        assert!(
            follow.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p("/src/a/y")
                        && new.content_hash() == hash_bytes(b"new")
                        && *basis == Some(file_node(&old_y))
            )),
            "expected corrective FileAnnounce for restored /src/a/y: {follow:?}"
        );
    }

    // 2. CasReject at `from` with a winner dir (different mode so dir-mtime retry does not fire)
    //    also restores `a` and reconciles modified & vanished descendants under `a`.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        a.seed_remote_dir("src", "/src/a");
        let old_y = a.seed_remote_file("src", "/src/a/y", b"old");
        let old_gone = a.seed_remote_file("src", "/src/a/gone", b"gone");

        let local = a.local("src");
        let y_md = fs::symlink_metadata(local.join("a/y")).unwrap();
        let y_mtime = filetime::FileTime::from_last_modification_time(&y_md);
        let y_mode = y_md.mode() & 0o7777;

        fs::rename(local.join("a"), local.join("b")).unwrap();
        fs::write(local.join("b/y"), b"new").unwrap();
        fs::set_permissions(local.join("b/y"), fs::Permissions::from_mode(y_mode)).unwrap();
        filetime::set_file_mtime(local.join("b/y"), y_mtime).unwrap();
        fs::remove_file(local.join("b/gone")).unwrap();

        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/a"),
                    to: p("/src/b"),
                },
            )
            .unwrap();
        let id = match &out[..] {
            [ProtocolMessage::Rename { transfer_id, .. }] => *transfer_id,
            other => panic!("expected Rename, got {other:?}"),
        };

        let winner_from_dir = dir_meta_at(MTIME + 2, 0o040700);
        let follow =
            a.send_and_drain(cas_reject(id, "src", "/src/a", Some(winner_from_dir.clone())));

        assert!(local.join("a").is_dir());
        assert!(!local.join("b").exists());
        assert_eq!(a.meta("src", &p("/src/a")).unwrap(), Some(winner_from_dir));
        assert_eq!(a.meta("src", &p("/src/a/gone")).unwrap(), None);
        assert_eq!(
            a.meta("src", &p("/src/a/y"))
                .unwrap()
                .expect("/src/a/y indexed")
                .content_hash(),
            hash_bytes(b"new")
        );
        assert!(
            follow.iter().any(|m| matches!(
                m,
                ProtocolMessage::Delete { path, basis, .. }
                    if path == &p("/src/a/gone") && *basis == file_node(&old_gone)
            )),
            "expected corrective Delete for /src/a/gone on from-dir reject: {follow:?}"
        );
        assert!(
            follow.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p("/src/a/y")
                        && new.content_hash() == hash_bytes(b"new")
                        && *basis == Some(file_node(&old_y))
            )),
            "expected corrective FileAnnounce for /src/a/y on from-dir reject: {follow:?}"
        );
    }
}

#[test]
fn skipped_then_replaced() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use arborsync_core::hashing::HashOutcome;
    use arborsync_core::merkle::dir_node;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let host_x = a.local("src").join("x");

    let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    let job = plan.hash.into_iter().next().unwrap();
    a.start_hashed(&job.key);

    // Replace with a FIFO before the worker inspects the path -> HashOutcome::Skipped.
    fs::remove_file(&host_x).unwrap();
    let c_fifo = CString::new(host_x.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);
    let done = job.run();
    assert!(matches!(done.outcome, HashOutcome::Skipped));

    // Replace the FIFO with a regular file containing `newer` before rescan/commit.
    fs::remove_file(&host_x).unwrap();
    fs::write(&host_x, b"newer").unwrap();

    let partial = a.rescan("src").unwrap();
    assert!(
        a.crawl_pending(),
        "rescan must remain pending while held hash owns /src/x"
    );
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. })),
        "rescan must not emit RootReport while held hash is pending: {partial:?}"
    );

    let committed = a.commit_hashed_batch([done]).unwrap();
    assert!(
        a.crawl_pending(),
        "Skipped HashDone replaced by regular file must rediscover and keep rescan pending"
    );
    assert!(
        !committed
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. })),
        "rediscovered Skipped HashDone must not prematurely finish rescan: {committed:?}"
    );

    let mut emitted = committed;
    emitted.extend(a.finish_crawl().unwrap());
    assert!(!a.crawl_pending());

    let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(b"newer"));
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"newer")
                    && *basis == Some(file_node(&old))
        )),
        "expected FileAnnounce for newer regular file: {emitted:?}"
    );
    let expected_root = dir_node(&[dir_file("x", &indexed)]);
    let stale_root = dir_node(&[dir_file("x", &old)]);
    assert_ne!(expected_root, stale_root);
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == expected_root.as_bytes()
        )),
        "emitted RootReport must reflect newer content: {emitted:?}"
    );
}

#[test]
fn master_same_dir() {
    use std::os::unix::fs::PermissionsExt;
    use arborsync_core::hashing::HashOutcome;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let _ = m.poll(ALICE);

    m.seed_dir(ALICE, "src", P);
    let old_gone = m.seed_file(ALICE, "src", "/src/x/gone", b"gone");
    let _ = m.poll(ALICE);

    let md = m.meta(&p(P)).unwrap().expect("/src/x dir indexed");
    assert!(md.is_dir());

    let root = s.central_root();
    let host_x = root.join("src/x");
    fs::rename(&host_x, root.join("src/x-aside")).unwrap();
    fs::write(&host_x, b"tmp").unwrap();

    let plan = m.plan_local(LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    let job = plan.hash.into_iter().next().unwrap();
    m.start_hashed(&job.key);

    // Replace tmp file with a new directory containing `/src/x/new` and exact
    // same mode + mtime as the indexed directory `md`.
    fs::remove_file(&host_x).unwrap();
    fs::create_dir(&host_x).unwrap();
    fs::write(host_x.join("new"), b"new").unwrap();
    fs::set_permissions(&host_x, fs::Permissions::from_mode(md.mode() & 0o7777)).unwrap();
    set_mtime_ns(&host_x, md.mtime_ns());

    let done = job.run();
    assert!(
        matches!(&done.outcome, HashOutcome::File(found) if found == &md),
        "expected worker to observe directory matching indexed md, got {:?}",
        done.outcome
    );

    let follow = m.commit_hashed(done).unwrap();
    assert_eq!(
        follow.hash.len(),
        1,
        "matching directory outcome must still schedule descendant scan for /src/x/new"
    );
    let mut jobs = follow.hash;
    while !jobs.is_empty() {
        let dones: Vec<_> = jobs
            .into_iter()
            .map(|n| {
                m.start_hashed(&n.key);
                n.run()
            })
            .collect();
        jobs = m.commit_hashed_batch(dones).unwrap().hash;
    }

    assert_eq!(
        m.meta(&p("/src/x/gone")).unwrap(),
        None,
        "vanished /src/x/gone must be removed from master index"
    );
    assert_eq!(
        m.meta(&p("/src/x/new"))
            .unwrap()
            .expect("/src/x/new indexed")
            .content_hash(),
        hash_bytes(b"new")
    );
    let msgs = m.poll(ALICE);
    assert!(
        msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::Delete { path, basis, .. }
                if path == &p("/src/x/gone") && *basis == file_node(&old_gone)
        )),
        "expected Delete fanout for /src/x/gone: {msgs:?}"
    );
    assert!(
        msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/x/new") && new.content_hash() == hash_bytes(b"new")
        )),
        "expected FileAnnounce fanout for /src/x/new: {msgs:?}"
    );
}

#[test]
fn dir_mtime() {
    use arborsync_core::hashing::HashOutcome;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let host_x = a.local("src").join("x");

    let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    let job = plan.hash.into_iter().next().unwrap();
    a.start_hashed(&job.key);

    fs::remove_file(&host_x).unwrap();
    fs::create_dir(&host_x).unwrap();
    let done = job.run();
    assert!(matches!(&done.outcome, HashOutcome::File(f) if f.is_dir()));

    filetime::set_file_mtime(&host_x, filetime::FileTime::from_unix_time(123456, 0)).unwrap();

    let partial = a.rescan("src").unwrap();
    assert!(a.crawl_pending());
    assert!(
        !partial
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. }))
    );

    let mut emitted = a.commit_hashed_batch([done]).unwrap();
    emitted.extend(a.finish_crawl().unwrap());
    assert!(!a.crawl_pending());

    let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
    assert!(indexed.is_dir());
    assert_eq!(indexed.mtime_ns(), 123_456_000_000_000);
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.is_dir()
                    && new.mtime_ns() == 123_456_000_000_000
                    && *basis == Some(file_node(&old))
        )),
        "expected FileAnnounce with updated dir mtime 123456s: {emitted:?}"
    );
    assert!(
        !emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && new.mtime_ns() != 123_456_000_000_000
        )),
        "stale dir mtime must never be announced: {emitted:?}"
    );
}

#[test]
fn slave_same_dir_reconciles_descendants_even_when_dir_meta_matches() {
    use std::os::unix::fs::PermissionsExt;
    use arborsync_core::hashing::HashOutcome;
    use arborsync_core::merkle::dir_node;

    // 1. Steady-state (no active rescan): replaced dir matching indexed mode &
    // mtime still removes vanished `/src/x/gone` and indexes/announces `/src/x/new`.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        a.seed_remote_dir("src", P);
        let old_gone = a.seed_remote_file("src", "/src/x/gone", b"gone");

        let md = a.meta("src", &p(P)).unwrap().expect("/src/x dir indexed");
        assert!(md.is_dir());

        let local = a.local("src");
        let host_x = local.join("x");
        fs::rename(&host_x, local.join("x-aside")).unwrap();
        fs::write(&host_x, b"tmp").unwrap();

        let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
        assert_eq!(plan.hash.len(), 1);
        let job = plan.hash.into_iter().next().unwrap();
        a.start_hashed(&job.key);

        fs::remove_file(&host_x).unwrap();
        fs::create_dir(&host_x).unwrap();
        fs::write(host_x.join("new"), b"new").unwrap();
        fs::set_permissions(&host_x, fs::Permissions::from_mode(md.mode() & 0o7777)).unwrap();
        set_mtime_ns(&host_x, md.mtime_ns());

        let done = job.run();
        assert!(matches!(&done.outcome, HashOutcome::File(found) if found == &md));

        let mut out = a.commit_hashed_batch([done]).unwrap();
        out.extend(a.drain_hashes().unwrap());

        assert_eq!(a.meta("src", &p("/src/x/gone")).unwrap(), None);
        assert_eq!(
            a.meta("src", &p("/src/x/new"))
                .unwrap()
                .expect("/src/x/new indexed")
                .content_hash(),
            hash_bytes(b"new")
        );
        assert!(
            out.iter().any(|m| matches!(
                m,
                ProtocolMessage::Delete { path, basis, .. }
                    if path == &p("/src/x/gone") && *basis == file_node(&old_gone)
            )),
            "expected Delete for /src/x/gone: {out:?}"
        );
        assert!(
            out.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/x/new") && new.content_hash() == hash_bytes(b"new")
            )),
            "expected FileAnnounce for /src/x/new: {out:?}"
        );
    }

    // 2. During an active rescan: replaced dir matching indexed mode & mtime
    // still reconciles `/src/x/gone` and `/src/x/new` before emitting RootReport.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        a.seed_remote_dir("src", P);
        let old_gone = a.seed_remote_file("src", "/src/x/gone", b"gone");

        let md = a.meta("src", &p(P)).unwrap().expect("/src/x dir indexed");
        assert!(md.is_dir());

        let local = a.local("src");
        let host_x = local.join("x");
        fs::rename(&host_x, local.join("x-aside")).unwrap();
        fs::write(&host_x, b"tmp").unwrap();

        let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
        assert_eq!(plan.hash.len(), 1);
        let job = plan.hash.into_iter().next().unwrap();
        a.start_hashed(&job.key);

        fs::remove_file(&host_x).unwrap();
        fs::create_dir(&host_x).unwrap();
        fs::write(host_x.join("new"), b"new").unwrap();
        fs::set_permissions(&host_x, fs::Permissions::from_mode(md.mode() & 0o7777)).unwrap();
        set_mtime_ns(&host_x, md.mtime_ns());

        // Clean up the renamed-aside directory so only `/src/x` exists under `/src`.
        fs::remove_dir_all(local.join("x-aside")).unwrap();

        let done = job.run();
        assert!(matches!(&done.outcome, HashOutcome::File(found) if found == &md));

        let partial = a.rescan("src").unwrap();
        assert!(a.crawl_pending());
        assert!(
            !partial
                .iter()
                .any(|m| matches!(m, ProtocolMessage::RootReport { .. }))
        );

        let mut out = a.commit_hashed_batch([done]).unwrap();
        out.extend(a.finish_crawl().unwrap());
        assert!(!a.crawl_pending());

        assert_eq!(a.meta("src", &p("/src/x/gone")).unwrap(), None);
        let new_meta = a
            .meta("src", &p("/src/x/new"))
            .unwrap()
            .expect("/src/x/new indexed");
        assert_eq!(new_meta.content_hash(), hash_bytes(b"new"));
        assert!(
            out.iter().any(|m| matches!(
                m,
                ProtocolMessage::Delete { path, basis, .. }
                    if path == &p("/src/x/gone") && *basis == file_node(&old_gone)
            )),
            "expected Delete for /src/x/gone during rescan: {out:?}"
        );
        assert!(
            out.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/x/new") && new.content_hash() == hash_bytes(b"new")
            )),
            "expected FileAnnounce for /src/x/new during rescan: {out:?}"
        );
        let expected_root = dir_node(&[dir_child_dir("x", dir_node(&[dir_file("new", &new_meta)]))]);
        assert!(
            out.iter().any(|m| matches!(
                m,
                ProtocolMessage::RootReport { checkout_id, path, root }
                    if checkout_id == "src"
                        && path == &p("/src")
                        && root.as_bytes() == expected_root.as_bytes()
            )),
            "RootReport must reflect /src/x/new without /src/x/gone: {out:?}"
        );
    }
}

#[test]
fn master_skipped_then_replaced_and_master_dir_mtime() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use arborsync_core::hashing::HashOutcome;

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let _ = m.poll(ALICE);
    let root = s.central_root();

    // (a) Master skipped_then_replaced: FIFO -> regular file `newer`.
    let old = m.seed_file(ALICE, "src", P, b"old");
    let _ = m.poll(ALICE);
    let host_x = root.join("src/x");

    let job = m
        .plan_local(LocalEvent::Changed(p(P)))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    m.start_hashed(&job.key);

    fs::remove_file(&host_x).unwrap();
    let c_fifo = CString::new(host_x.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);
    let done = job.run();
    assert!(matches!(done.outcome, HashOutcome::Skipped));

    fs::remove_file(&host_x).unwrap();
    fs::write(&host_x, b"newer").unwrap();

    let follow = m.commit_hashed(done).unwrap();
    assert_eq!(follow.hash.len(), 1);
    let dones: Vec<_> = follow
        .hash
        .into_iter()
        .map(|n| {
            m.start_hashed(&n.key);
            n.run()
        })
        .collect();
    assert!(m.commit_hashed_batch(dones).unwrap().hash.is_empty());

    assert_eq!(
        m.meta(&p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"newer")
    );
    let msgs_x = m.poll(ALICE);
    assert!(
        msgs_x.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"newer")
                    && *basis == Some(file_node(&old))
        )),
        "expected FileAnnounce for newer file on Master: {msgs_x:?}"
    );

    // (b) Master dir_mtime: dir mtime changed after `job.run()` -> commits 123456s.
    let old_y = m.seed_file(ALICE, "src", "/src/y", b"old2");
    let _ = m.poll(ALICE);
    let host_y = root.join("src/y");

    let job_y = m
        .plan_local(LocalEvent::Changed(p("/src/y")))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    m.start_hashed(&job_y.key);

    fs::remove_file(&host_y).unwrap();
    fs::create_dir(&host_y).unwrap();
    let done_y = job_y.run();
    assert!(matches!(&done_y.outcome, HashOutcome::File(f) if f.is_dir()));

    filetime::set_file_mtime(&host_y, filetime::FileTime::from_unix_time(123456, 0)).unwrap();

    let follow_y = m.commit_hashed(done_y).unwrap();
    assert!(follow_y.hash.is_empty());

    let y_meta = m.meta(&p("/src/y")).unwrap().expect("/src/y indexed");
    assert!(y_meta.is_dir());
    assert_eq!(y_meta.mtime_ns(), 123_456_000_000_000);
    let msgs_y = m.poll(ALICE);
    assert!(
        msgs_y.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/y")
                    && new.is_dir()
                    && new.mtime_ns() == 123_456_000_000_000
                    && *basis == Some(file_node(&old_y))
        )),
        "expected Dir FileAnnounce with 123456s mtime on Master: {msgs_y:?}"
    );
    assert!(
        !msgs_y.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/y") && new.mtime_ns() != 123_456_000_000_000
        )),
        "stale dir mtime must never be fanned out on Master: {msgs_y:?}"
    );
}

#[test]
fn chmod_000_skipped_terminates_rescan_without_loop_then_recovers_on_chmod_644() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use arborsync_core::hashing::HashOutcome;
    use arborsync_core::merkle::dir_node;

    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let host_x = a.local("src").join("x");
    let _guard = RestoreMode(host_x.clone());

    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o000)).unwrap();

    // 1. Persistently unreadable regular file -> Unresolved -> rescan finishes without looping.
    let job1 = a
        .plan_local("src", LocalEvent::Changed(p(P)))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    a.start_hashed(&job1.key);
    let done1 = job1.run();
    assert!(matches!(done1.outcome, HashOutcome::Skipped));
    assert!(done1.snapshot.is_some());

    let _partial1 = a.rescan("src").unwrap();
    assert!(a.crawl_pending());

    let mut emitted1 = a.commit_hashed_batch([done1]).unwrap();
    assert!(
        a.take_hash_jobs().is_empty(),
        "persistently chmod 000 file must not enqueue a retry loop"
    );
    emitted1.extend(a.finish_crawl().unwrap());
    assert!(
        !a.crawl_pending(),
        "rescan must terminate cleanly on persistently unreadable file"
    );
    assert!(
        emitted1.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, .. }
                if checkout_id == "src" && path == &p("/src")
        )),
        "expected RootReport after rescan termination: {emitted1:?}"
    );

    // 2. chmod 644 + edit to `newer` before delivering Skipped HashDone -> Rediscover -> commits `newer`.
    let job2 = a
        .plan_local("src", LocalEvent::Changed(p(P)))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    a.start_hashed(&job2.key);
    let done2 = job2.run();
    assert!(matches!(done2.outcome, HashOutcome::Skipped));
    assert!(done2.snapshot.is_some());

    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&host_x, b"newer").unwrap();

    let partial2 = a.rescan("src").unwrap();
    assert!(a.crawl_pending());
    assert!(
        !partial2
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { .. }))
    );

    let committed2 = a.commit_hashed_batch([done2]).unwrap();
    assert!(
        a.crawl_pending(),
        "chmod 644 + edit before Skipped delivery must rediscover and keep rescan pending"
    );
    let mut emitted2 = committed2;
    emitted2.extend(a.finish_crawl().unwrap());
    assert!(!a.crawl_pending());

    let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(b"newer"));
    assert!(
        emitted2.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"newer")
                    && *basis == Some(file_node(&old))
        )),
        "expected FileAnnounce for newer content after chmod 644 recovery: {emitted2:?}"
    );
    let expected_root = dir_node(&[dir_file("x", &indexed)]);
    assert!(
        emitted2.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == expected_root.as_bytes()
        )),
        "expected RootReport reflecting newer content: {emitted2:?}"
    );
}

#[test]
fn delayed_racy_ctime_large_file_triggers_single_rehash_and_commits_fresh() {
    use arborsync_core::hashing::HashOutcome;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let body = vec![b'a'; 70 * 1024];

    // 1. Inspect explicit pending_hash queue count == 1 after delayed delivery
    //    past the 20ms coarse-ctime guard, then verify single rehash commits cleanly.
    let host1 = a.local("src").join("big1");
    fs::write(&host1, &body).unwrap();
    let job1 = a
        .plan_local("src", LocalEvent::Changed(p("/src/big1")))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    a.start_hashed(&job1.key);
    let done1 = job1.run();
    assert!(matches!(done1.outcome, HashOutcome::File(_)));

    std::thread::sleep(std::time::Duration::from_millis(25));

    let out1 = a.commit_hashed_batch([done1]).unwrap();
    assert!(
        out1.is_empty(),
        "delayed racy-ctime large file must rediscover rather than commit immediately: {out1:?}"
    );
    assert_eq!(a.meta("src", &p("/src/big1")).unwrap(), None);

    let follow_jobs = a.take_hash_jobs();
    assert_eq!(
        follow_jobs.len(),
        1,
        "delayed racy-ctime large file must enqueue exactly one follow-up forced rehash"
    );
    let job1_retry = follow_jobs.into_iter().next().unwrap();
    a.start_hashed(&job1_retry.key);
    let done1_retry = job1_retry.run();
    let out1_retry = a.commit_hashed_batch([done1_retry]).unwrap();
    assert!(
        a.take_hash_jobs().is_empty(),
        "follow-up rehash past coarse tick must commit cleanly with zero further rehashes"
    );
    assert_eq!(
        a.meta("src", &p("/src/big1"))
            .unwrap()
            .expect("/src/big1 indexed")
            .content_hash(),
        hash_bytes(&body)
    );
    assert!(
        matches!(
            &out1_retry[..],
            [ProtocolMessage::FileAnnounce { path, new, .. }]
                if path == &p("/src/big1") && new.content_hash() == hash_bytes(&body)
        ),
        "expected single FileAnnounce after follow-up rehash: {out1_retry:?}"
    );

    // 2. Verify `drain_hashes()` end-to-end commits cleanly on a second 70 KiB file.
    let host2 = a.local("src").join("big2");
    fs::write(&host2, &body).unwrap();
    let job2 = a
        .plan_local("src", LocalEvent::Changed(p("/src/big2")))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    a.start_hashed(&job2.key);
    let done2 = job2.run();
    assert!(matches!(done2.outcome, HashOutcome::File(_)));

    std::thread::sleep(std::time::Duration::from_millis(25));

    let out2 = a.commit_hashed_batch([done2]).unwrap();
    assert!(out2.is_empty());
    let drained = a.drain_hashes().unwrap();
    assert!(a.take_hash_jobs().is_empty());
    assert_eq!(
        a.meta("src", &p("/src/big2"))
            .unwrap()
            .expect("/src/big2 indexed")
            .content_hash(),
        hash_bytes(&body)
    );
    assert!(
        matches!(
            &drained[..],
            [ProtocolMessage::FileAnnounce { path, new, .. }]
                if path == &p("/src/big2") && new.content_hash() == hash_bytes(&body)
        ),
        "expected drain_hashes() to commit cleanly in one pass: {drained:?}"
    );
}

#[test]
fn restored_after_skip() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use arborsync_core::hashing::HashOutcome;
    use arborsync_core::merkle::dir_node;

    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let host_x = a.local("src").join("x");
    let _guard = RestoreMode(host_x.clone());

    let orig_mtime = filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());
    let orig_mode = old.mode() & 0o777;

    fs::write(&host_x, b"new").unwrap();
    filetime::set_file_mtime(&host_x, orig_mtime).unwrap();
    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o000)).unwrap();

    let job = a
        .plan_local("src", LocalEvent::Changed(p(P)))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    a.start_hashed(&job.key);
    let done = job.run();
    assert!(matches!(done.outcome, HashOutcome::Skipped));
    assert!(done.snapshot.is_some());

    let _partial = a.rescan("src").unwrap();
    assert!(a.crawl_pending());

    let _ = a.commit_hashed(done).unwrap();
    let _ = a.finish_crawl().unwrap();
    assert!(
        !a.crawl_pending(),
        "rescan must terminate cleanly after Unresolved Skipped completion"
    );
    assert_eq!(
        a.meta("src", &p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"old")
    );

    fs::set_permissions(&host_x, fs::Permissions::from_mode(orig_mode)).unwrap();

    let mut emitted = a.note_local("src", LocalEvent::Metadata(p(P))).unwrap();
    emitted.extend(a.rescan("src").unwrap());
    assert!(!a.crawl_pending());

    let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(b"new"));
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { checkout_id, path, new, basis, .. }
                if checkout_id == "src"
                    && path == &p(P)
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old))
        )),
        "expected FileAnnounce for same-stat `new` after restoring permissions: {emitted:?}"
    );
    let expected_root = dir_node(&[dir_file("x", &indexed)]);
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, path, root }
                if checkout_id == "src"
                    && path == &p("/src")
                    && root.as_bytes() == expected_root.as_bytes()
        )),
        "expected RootReport reflecting `new` after restoring permissions: {emitted:?}"
    );
}

#[test]
fn batch_error() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use arborsync_core::hashing::{HashKey, HashOutcome};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let _old_dir = a.seed_remote_dir("src", "/src/dir");
    let _old_y = a.seed_remote_file("src", "/src/dir/y", b"y");
    let _old_x = a.seed_remote_file("src", P, b"old");

    let host_dir = a.local("src").join("dir");
    let host_y = host_dir.join("y");
    let host_x = a.local("src").join("x");
    let mtime_y = filetime::FileTime::from_last_modification_time(&fs::metadata(&host_y).unwrap());

    fs::write(&host_x, b"newer").unwrap();
    let plan = a
        .plan_local_batch(
            "src",
            [
                LocalEvent::Changed(p("/src/dir/y")),
                LocalEvent::Changed(p(P)),
            ],
        )
        .unwrap();
    assert_eq!(plan.hash.len(), 2);
    let mut job_y = None;
    let mut job_x = None;
    for job in plan.hash {
        match &job.key {
            HashKey::Checkout { path, .. } if path == &p("/src/dir/y") => job_y = Some(job),
            HashKey::Checkout { path, .. } if path == &p(P) => job_x = Some(job),
            other => panic!("unexpected hash job {other:?}"),
        }
    }
    let job_y = job_y.expect("job for /src/dir/y");
    let job_x = job_x.expect("job for /src/x");

    fs::remove_file(&host_y).unwrap();
    let c_fifo = CString::new(host_y.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);

    a.start_hashed(&job_y.key);
    let done_y = job_y.run();
    assert!(matches!(done_y.outcome, HashOutcome::Skipped));

    a.start_hashed(&job_x.key);
    let done_x = job_x.run();
    assert!(matches!(
        &done_x.outcome,
        HashOutcome::File(m) if m.content_hash() == hash_bytes(b"newer")
    ));

    // Replace `dir` with a self-referential symlink loop (`dir -> dir`) so verifying `/src/dir/y`
    // hits ELOOP while `/src/x` is a sibling in the same batch.
    fs::remove_dir_all(&host_dir).unwrap();
    std::os::unix::fs::symlink("dir", &host_dir).unwrap();

    let _partial = a.rescan("src").unwrap();
    assert!(a.crawl_pending());

    let committed = a.commit_hashed_batch([done_y, done_x]).unwrap();
    assert_eq!(
        a.meta("src", &p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"newer"),
        "ELOOP on /src/dir/y must not abandon sibling /src/x in the same batch"
    );
    assert!(
        committed.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { checkout_id, path, new, .. }
                if checkout_id == "src" && path == &p(P) && new.content_hash() == hash_bytes(b"newer")
        )),
        "expected sibling /src/x FileAnnounce: {committed:?}"
    );
    // Settle the in-flight `/src/dir` symlink announce emitted once `Hashing(/src/dir/y)`
    // released so subsequent restoration of `/src/dir` back to a directory is unblocked.
    if let Some((dir_tid, dir_node)) = committed.iter().find_map(|m| match m {
        ProtocolMessage::FileAnnounce {
            transfer_id,
            checkout_id,
            path,
            new,
            ..
        } if checkout_id == "src" && path == &p("/src/dir") => Some((*transfer_id, file_node(new))),
        _ => None,
    }) {
        let _ = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
            id: dir_tid,
            checkout_id: "src".into(),
            path: p("/src/dir"),
            outcome: TransferOutcome::Accepted(Some(dir_node)),
        }));
    }

    // Restore `dir` with a same-stat modified `y` (`z`) and confirm rescan terminates cleanly
    // AND recovers `/src/dir/y` via unresolved_hashes while keeping `/src/x == newer`.
    fs::remove_file(&host_dir).unwrap();
    fs::create_dir(&host_dir).unwrap();
    fs::write(&host_y, b"z").unwrap();
    filetime::set_file_mtime(&host_y, mtime_y).unwrap();

    let _ = a.finish_crawl().unwrap();
    let _ = a.rescan("src").unwrap();
    assert!(!a.crawl_pending());
    assert_eq!(
        a.meta("src", &p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"newer")
    );
    assert_eq!(
        a.meta("src", &p("/src/dir/y"))
            .unwrap()
            .expect("/src/dir/y indexed")
            .content_hash(),
        hash_bytes(b"z")
    );
}

#[test]
fn restored_after_skip_rescan_only_without_metadata_event() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use arborsync_core::hashing::HashOutcome;
    use arborsync_core::merkle::dir_node;

    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }

    // 1. Sync rescan (`a.rescan("src")`) without any `LocalEvent::Metadata`.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let old = a.seed_remote_file("src", P, b"old");
        let host_x = a.local("src").join("x");
        let _guard = RestoreMode(host_x.clone());

        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());
        let orig_mode = old.mode() & 0o777;

        fs::write(&host_x, b"new").unwrap();
        filetime::set_file_mtime(&host_x, orig_mtime).unwrap();
        fs::set_permissions(&host_x, fs::Permissions::from_mode(0o000)).unwrap();

        let job = a
            .plan_local("src", LocalEvent::Changed(p(P)))
            .unwrap()
            .hash
            .into_iter()
            .next()
            .unwrap();
        a.start_hashed(&job.key);
        let done = job.run();
        assert!(matches!(done.outcome, HashOutcome::Skipped));
        let _ = a.commit_hashed(done).unwrap();
        assert!(!a.crawl_pending());

        fs::set_permissions(&host_x, fs::Permissions::from_mode(orig_mode)).unwrap();

        let emitted = a.rescan("src").unwrap();
        assert!(!a.crawl_pending());
        let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
        assert_eq!(indexed.content_hash(), hash_bytes(b"new"));
        assert!(
            emitted.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { checkout_id, path, new, basis, .. }
                    if checkout_id == "src"
                        && path == &p(P)
                        && new.content_hash() == hash_bytes(b"new")
                        && *basis == Some(file_node(&old))
            )),
            "periodic rescan alone must announce recovered same-stat file: {emitted:?}"
        );
        let expected_root = dir_node(&[dir_file("x", &indexed)]);
        assert!(
            emitted.iter().any(|m| matches!(
                m,
                ProtocolMessage::RootReport { checkout_id, path, root }
                    if checkout_id == "src"
                        && path == &p("/src")
                        && root.as_bytes() == expected_root.as_bytes()
            )),
            "expected RootReport reflecting `new`: {emitted:?}"
        );
    }

    // 2. Async daemon rescan (`take_rescan_stats` / `apply_rescan_stats`) without `Metadata`.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let old = a.seed_remote_file("src", P, b"old");
        let host_x = a.local("src").join("x");
        let _guard = RestoreMode(host_x.clone());

        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());
        let orig_mode = old.mode() & 0o777;

        fs::write(&host_x, b"new").unwrap();
        filetime::set_file_mtime(&host_x, orig_mtime).unwrap();
        fs::set_permissions(&host_x, fs::Permissions::from_mode(0o000)).unwrap();

        let job = a
            .plan_local("src", LocalEvent::Changed(p(P)))
            .unwrap()
            .hash
            .into_iter()
            .next()
            .unwrap();
        a.start_hashed(&job.key);
        let done = job.run();
        assert!(matches!(done.outcome, HashOutcome::Skipped));
        let _ = a.commit_hashed(done).unwrap();

        fs::set_permissions(&host_x, fs::Permissions::from_mode(orig_mode)).unwrap();

        a.request_rescan("src").unwrap();
        let mut emitted = Vec::new();
        while a.crawl_pending() {
            if a.rescan_wants_stat() {
                let stats = a.take_rescan_stats().unwrap();
                let stated: Vec<_> = stats.into_iter().map(|st| st.inspect()).collect();
                emitted.extend(a.apply_rescan_stats(stated).unwrap());
            } else {
                emitted.extend(a.drain_hashes().unwrap());
                if a.crawl_pending() && !a.rescan_wants_stat() {
                    emitted.extend(a.crawl_step().unwrap());
                }
            }
        }
        let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
        assert_eq!(indexed.content_hash(), hash_bytes(b"new"));
        assert!(
            emitted.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p(P) && new.content_hash() == hash_bytes(b"new")
            )),
            "async rescan must announce recovered same-stat file: {emitted:?}"
        );
    }
}

#[test]
fn still_unreadable_unresolved_rescan_terminates_without_loop() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use arborsync_core::hashing::HashOutcome;

    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let host_x = a.local("src").join("x");
    let _guard = RestoreMode(host_x.clone());

    let orig_mtime = filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());
    let orig_mode = old.mode() & 0o777;

    fs::write(&host_x, b"new").unwrap();
    filetime::set_file_mtime(&host_x, orig_mtime).unwrap();
    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o000)).unwrap();

    let job = a
        .plan_local("src", LocalEvent::Changed(p(P)))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    a.start_hashed(&job.key);
    let done = job.run();
    assert!(matches!(done.outcome, HashOutcome::Skipped));
    let _ = a.commit_hashed(done).unwrap();

    // Two consecutive rescans while still `chmod 000` must both terminate cleanly without looping.
    for pass in 1..=2 {
        let emitted = a.rescan("src").unwrap();
        assert!(
            !a.crawl_pending(),
            "rescan pass {pass} must terminate cleanly on persistently chmod 000 file"
        );
        assert!(
            a.take_hash_jobs().is_empty(),
            "rescan pass {pass} must leave no retry loop jobs"
        );
        assert!(
            !emitted
                .iter()
                .any(|m| matches!(m, ProtocolMessage::FileAnnounce { .. })),
            "rescan pass {pass} must not emit FileAnnounce for unreadable file: {emitted:?}"
        );
        assert_eq!(
            a.meta("src", &p(P)).unwrap().expect("/src/x indexed").content_hash(),
            hash_bytes(b"old")
        );
    }

    // Restoring permissions allows the next rescan to recover `new`.
    fs::set_permissions(&host_x, fs::Permissions::from_mode(orig_mode)).unwrap();
    let recovered = a.rescan("src").unwrap();
    assert!(!a.crawl_pending());
    assert_eq!(
        a.meta("src", &p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"new")
    );
    assert!(
        recovered.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && new.content_hash() == hash_bytes(b"new")
        )),
        "expected FileAnnounce once permissions restored: {recovered:?}"
    );
}

#[test]
fn master_restored_after_skip_recovers_on_metadata_and_rescan() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use arborsync_core::hashing::HashOutcome;

    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();

    // (a) Recovery via `LocalEvent::Metadata`.
    let old_x = m.seed_file(ALICE, "src", P, b"old");
    let _ = m.poll(ALICE);
    let host_x = s.central_root().join("src/x");
    let _guard_x = RestoreMode(host_x.clone());
    let mtime_x = filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());
    let mode_x = old_x.mode() & 0o777;

    fs::write(&host_x, b"new").unwrap();
    filetime::set_file_mtime(&host_x, mtime_x).unwrap();
    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o000)).unwrap();

    let job_x = m
        .plan_local(LocalEvent::Changed(p(P)))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    m.start_hashed(&job_x.key);
    let done_x = job_x.run();
    assert!(matches!(done_x.outcome, HashOutcome::Skipped));
    assert!(m.commit_hashed(done_x).unwrap().hash.is_empty());

    // Rescan while still `chmod 000` terminates cleanly without looping or announcing stale bytes.
    m.rescan().unwrap();
    let skip_msgs_x = m.poll(ALICE);
    assert!(
        !skip_msgs_x.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, .. } | ProtocolMessage::Delete { path, .. }
                if path == &p(P)
        )),
        "unreadable /src/x must not announce or delete during rescan: {skip_msgs_x:?}"
    );
    assert_eq!(
        m.meta(&p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"old")
    );

    fs::set_permissions(&host_x, fs::Permissions::from_mode(mode_x)).unwrap();
    m.note_local(LocalEvent::Metadata(p(P))).unwrap();
    assert_eq!(
        m.meta(&p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"new")
    );
    let msgs_x = m.poll(ALICE);
    assert!(
        msgs_x.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old_x))
        )),
        "master Metadata after Unresolved must rehash and fan out `new`: {msgs_x:?}"
    );

    // (b) Recovery via `m.rescan()` alone (no `Metadata` event), after terminating cleanly while chmod 000.
    let old_y = m.seed_file(ALICE, "src", "/src/y", b"old");
    let _ = m.poll(ALICE);
    let host_y = s.central_root().join("src/y");
    let _guard_y = RestoreMode(host_y.clone());
    let mtime_y = filetime::FileTime::from_last_modification_time(&fs::metadata(&host_y).unwrap());
    let mode_y = old_y.mode() & 0o777;

    fs::write(&host_y, b"new").unwrap();
    filetime::set_file_mtime(&host_y, mtime_y).unwrap();
    fs::set_permissions(&host_y, fs::Permissions::from_mode(0o000)).unwrap();

    let job_y = m
        .plan_local(LocalEvent::Changed(p("/src/y")))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    m.start_hashed(&job_y.key);
    let done_y = job_y.run();
    assert!(matches!(done_y.outcome, HashOutcome::Skipped));
    assert!(m.commit_hashed(done_y).unwrap().hash.is_empty());

    for pass in 1..=2 {
        m.rescan().unwrap();
        let skip_msgs_y = m.poll(ALICE);
        assert!(
            !skip_msgs_y.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, .. } | ProtocolMessage::Delete { path, .. }
                    if path == &p("/src/y")
            )),
            "pass {pass}: unreadable /src/y must not announce or delete during rescan: {skip_msgs_y:?}"
        );
        assert_eq!(
            m.meta(&p("/src/y"))
                .unwrap()
                .expect("/src/y indexed")
                .content_hash(),
            hash_bytes(b"old")
        );
    }

    fs::set_permissions(&host_y, fs::Permissions::from_mode(mode_y)).unwrap();
    m.rescan().unwrap();
    assert_eq!(
        m.meta(&p("/src/y"))
            .unwrap()
            .expect("/src/y indexed")
            .content_hash(),
        hash_bytes(b"new")
    );
    let msgs_y = m.poll(ALICE);
    assert!(
        msgs_y.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/y")
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old_y))
        )),
        "master rescan alone after Unresolved must rehash and fan out `new`: {msgs_y:?}"
    );
}

#[test]
fn master_batch_error_symlink_loop_does_not_abandon_sibling_hash() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use arborsync_core::hashing::{HashKey, HashOutcome};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();

    let _old_dir = m.seed_dir(ALICE, "src", "/src/dir");
    let _old_y = m.seed_file(ALICE, "src", "/src/dir/y", b"y");
    let _old_x = m.seed_file(ALICE, "src", P, b"old");
    let _ = m.poll(ALICE);

    let host_dir = s.central_root().join("src/dir");
    let host_y = host_dir.join("y");
    let host_x = s.central_root().join("src/x");
    let mtime_y = filetime::FileTime::from_last_modification_time(&fs::metadata(&host_y).unwrap());

    fs::write(&host_x, b"newer").unwrap();
    let plan = m
        .plan_local_batch([
            LocalEvent::Changed(p("/src/dir/y")),
            LocalEvent::Changed(p(P)),
        ])
        .unwrap();
    assert_eq!(plan.hash.len(), 2);
    let mut job_y = None;
    let mut job_x = None;
    for job in plan.hash {
        match &job.key {
            HashKey::Central(path) if path == &p("/src/dir/y") => job_y = Some(job),
            HashKey::Central(path) if path == &p(P) => job_x = Some(job),
            other => panic!("unexpected hash job {other:?}"),
        }
    }
    let job_y = job_y.expect("job for /src/dir/y");
    let job_x = job_x.expect("job for /src/x");

    fs::remove_file(&host_y).unwrap();
    let c_fifo = CString::new(host_y.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);

    m.start_hashed(&job_y.key);
    let done_y = job_y.run();
    assert!(matches!(done_y.outcome, HashOutcome::Skipped));

    m.start_hashed(&job_x.key);
    let done_x = job_x.run();
    assert!(matches!(
        &done_x.outcome,
        HashOutcome::File(meta) if meta.content_hash() == hash_bytes(b"newer")
    ));

    fs::remove_dir_all(&host_dir).unwrap();
    std::os::unix::fs::symlink("dir", &host_dir).unwrap();

    let follow = m.commit_hashed_batch([done_y, done_x]).unwrap();
    assert!(follow.hash.is_empty());
    assert_eq!(
        m.meta(&p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"newer"),
        "ELOOP on /src/dir/y must not abandon sibling /src/x on Master"
    );
    let msgs = m.poll(ALICE);
    assert!(
        msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && new.content_hash() == hash_bytes(b"newer")
        )),
        "expected Master FileAnnounce for sibling /src/x: {msgs:?}"
    );

    // Restoring `dir` with same-stat modified `y` (`z`) recovers via `rescan()`.
    fs::remove_file(&host_dir).unwrap();
    fs::create_dir(&host_dir).unwrap();
    fs::write(&host_y, b"z").unwrap();
    filetime::set_file_mtime(&host_y, mtime_y).unwrap();

    m.rescan().unwrap();
    assert_eq!(
        m.meta(&p("/src/dir/y"))
            .unwrap()
            .expect("/src/dir/y indexed")
            .content_hash(),
        hash_bytes(b"z")
    );
}

#[test]
fn skipped_fifo_before_hash_job_marks_unresolved_and_recovers_same_stat_file() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use arborsync_core::merkle::dir_node;

    // 1. Slave: Inspected::Skipped via note_local(Changed) AND Walked::Skipped via rescan().
    for via_rescan_only in [false, true] {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let old = a.seed_remote_file("src", P, b"old");
        let host_x = a.local("src").join("x");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());

        fs::remove_file(&host_x).unwrap();
        let c_fifo = CString::new(host_x.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);

        if via_rescan_only {
            let _ = a.rescan("src").unwrap();
            assert!(!a.crawl_pending());
        } else {
            let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
            assert!(
                plan.hash.is_empty(),
                "FIFO must hit Inspected::Skipped directly without creating a HashNeed"
            );
            assert!(plan.send.is_empty());
        }

        fs::remove_file(&host_x).unwrap();
        fs::write(&host_x, b"new").unwrap();
        filetime::set_file_mtime(&host_x, orig_mtime).unwrap();

        let emitted = a.rescan("src").unwrap();
        assert!(!a.crawl_pending());
        let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
        assert_eq!(
            indexed.content_hash(),
            hash_bytes(b"new"),
            "slave (via_rescan_only={via_rescan_only}) must bypass cached hash after direct FIFO skip"
        );
        assert!(
            emitted.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p(P)
                        && new.content_hash() == hash_bytes(b"new")
                        && *basis == Some(file_node(&old))
            )),
            "expected FileAnnounce for recovered file: {emitted:?}"
        );
        let expected_root = dir_node(&[dir_file("x", &indexed)]);
        assert!(
            emitted.iter().any(|m| matches!(
                m,
                ProtocolMessage::RootReport { checkout_id, path, root }
                    if checkout_id == "src"
                        && path == &p("/src")
                        && root.as_bytes() == expected_root.as_bytes()
            )),
            "expected RootReport reflecting `new`: {emitted:?}"
        );
    }

    // 2. Master: Inspected::Skipped via note_local(Changed) AND walk.skipped via rescan().
    for via_rescan_only in [false, true] {
        let s = SyncSandbox::new();
        let mut m = two_slave_master(&s, MemoryContent::new());
        m.sub_alice();
        let old = m.seed_file(ALICE, "src", P, b"old");
        let _ = m.poll(ALICE);
        let host_x = s.central_root().join("src/x");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());

        fs::remove_file(&host_x).unwrap();
        let c_fifo = CString::new(host_x.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o644) }, 0);

        if via_rescan_only {
            m.rescan().unwrap();
        } else {
            let plan = m.plan_local(LocalEvent::Changed(p(P))).unwrap();
            assert!(
                plan.hash.is_empty(),
                "FIFO must hit Inspected::Skipped directly on Master without creating a HashNeed"
            );
        }
        let skip_msgs = m.poll(ALICE);
        assert!(
            !skip_msgs.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, .. } | ProtocolMessage::Delete { path, .. }
                    if path == &p(P)
            )),
            "FIFO skip (via_rescan_only={via_rescan_only}) must not announce or delete /src/x: {skip_msgs:?}"
        );

        fs::remove_file(&host_x).unwrap();
        fs::write(&host_x, b"new").unwrap();
        filetime::set_file_mtime(&host_x, orig_mtime).unwrap();

        m.rescan().unwrap();
        assert_eq!(
            m.meta(&p(P)).unwrap().expect("/src/x indexed").content_hash(),
            hash_bytes(b"new"),
            "master (via_rescan_only={via_rescan_only}) must bypass cached hash after direct FIFO skip"
        );
        let msgs = m.poll(ALICE);
        assert!(
            msgs.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p(P)
                        && new.content_hash() == hash_bytes(b"new")
                        && *basis == Some(file_node(&old))
            )),
            "expected Master FileAnnounce for recovered file: {msgs:?}"
        );
    }
}

#[test]
fn slave_fatal_batch_error_retires_remaining_hashes_and_marks_unresolved() {
    use arborsync_core::hashing::{HashDone, HashKey, HashOutcome};
    use arborsync_core::slave::SlaveError;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let host_x = a.local("src").join("x");
    let orig_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());

    fs::write(&host_x, b"new").unwrap();
    filetime::set_file_mtime(&host_x, orig_mtime).unwrap();

    let job_x = a
        .plan_local("src", LocalEvent::Changed(p(P)))
        .unwrap()
        .hash
        .into_iter()
        .next()
        .unwrap();
    a.start_hashed(&job_x.key);
    let done_x = job_x.run();

    // Start a rescan while `/src/x` holds an active Hashing claim and awaiting_hash slot.
    let _partial = a.rescan("src").unwrap();
    assert!(a.crawl_pending());

    // Prepend a HashDone whose path is outside checkout `src` (`/src`), triggering a fatal
    // `SlaveError::Path(OutsidePrefix)` before `done_x` is processed.
    let bad_done = HashDone {
        key: HashKey::Checkout {
            id: "src".into(),
            path: p("/outside/bad"),
        },
        previous: None,
        generation: 0,
        outcome: HashOutcome::Absent,
        snapshot: None,
        root_identity: None,
    };
    let err = a.commit_hashed_batch([bad_done, done_x]).unwrap_err();
    assert!(
        matches!(err, SlaveError::Path(_)),
        "expected PathError from out-of-prefix HashDone, got {err:?}"
    );

    // Fatal cleanup must have retired `done_x`'s Hashing claim and awaiting_hash so crawl finishes.
    let _ = a.finish_crawl().unwrap();
    assert!(
        !a.crawl_pending(),
        "fatal batch error must retire remaining unprocessed hashes without wedging crawl"
    );

    // Fatal cleanup must also have marked `/src/x` unresolved so the next rescan rehashes
    // same-stat `new` instead of trusting the stale cached `old` hash.
    let emitted = a.rescan("src").unwrap();
    assert!(!a.crawl_pending());
    assert_eq!(
        a.meta("src", &p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"new")
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old))
        )),
        "expected FileAnnounce for same-stat `new` after fatal batch retirement: {emitted:?}"
    );
}

struct RestoreMode(std::path::PathBuf, u32);

impl Drop for RestoreMode {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
    }
}

#[test]
fn reopen_preserves_unverified_hash_on_slave() {
    use std::os::unix::fs::PermissionsExt;
    use arborsync_core::config::LoadedSlave;
    use arborsync_core::slave::Slave;
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let cfg_path = s.write_slave_checkouts("dev-alice", &[("src", "/src", &local)]);
    let db_path = s.slave_db("dev-alice");

    let old = {
        let store = RedbStorage::open(&db_path).unwrap();
        let cfg = LoadedSlave::load(&cfg_path).unwrap();
        let mut a = TestSlave::new(Slave::open(cfg, store.clone()).unwrap(), MemoryContent::new());
        let old = a.seed_remote_file("src", P, b"old");
        let host_x = local.join("x");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());
        let _guard = RestoreMode(host_x.clone(), 0o644);

        fs::write(&host_x, b"new").unwrap();
        filetime::set_file_mtime(&host_x, orig_mtime).unwrap();
        fs::set_permissions(&host_x, fs::Permissions::from_mode(0o000)).unwrap();

        let _ = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
        assert!(
            store
                .is_hash_unverified(&CheckoutId::new("src"), &p(P))
                .unwrap(),
            "skipped file must persist unverified marker in redb"
        );
        assert_eq!(
            a.meta("src", &p(P)).unwrap().unwrap().content_hash(),
            hash_bytes(b"old")
        );
        drop(a);
        drop(store);
        old
    };

    // Restore permissions while slave is closed, then reopen persistent redb.
    let host_x = local.join("x");
    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o644)).unwrap();

    let store = RedbStorage::open(&db_path).unwrap();
    let cfg = LoadedSlave::load(&cfg_path).unwrap();
    let mut a = TestSlave::new(Slave::open(cfg, store.clone()).unwrap(), MemoryContent::new());
    assert!(
        store
            .is_hash_unverified(&CheckoutId::new("src"), &p(P))
            .unwrap(),
        "unverified marker must survive Slave reopen"
    );
    let emitted = a.rescan("src").unwrap();
    assert!(!a.crawl_pending());
    assert_eq!(
        a.meta("src", &p(P)).unwrap().unwrap().content_hash(),
        hash_bytes(b"new"),
        "reopened slave must rehash same-stat `new` instead of reusing cached `old`"
    );
    assert!(
        !store
            .is_hash_unverified(&CheckoutId::new("src"), &p(P))
            .unwrap(),
        "verified rescan commit must clear persisted unverified marker"
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old))
        )),
        "expected FileAnnounce for recovered `new` after reopen: {emitted:?}"
    );
}

#[test]
fn reconnect_preserves_in_flight_forced_hash_obligation() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let host_x = a.local("src").join("x");
    let orig_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());

    fs::write(&host_x, b"new").unwrap();
    filetime::set_file_mtime(&host_x, orig_mtime).unwrap();

    let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(plan.hash.len(), 1);
    // Disconnect before the off-actor hash worker delivers HashDone.
    a.reset_session_state();

    let emitted = a.rescan("src").unwrap();
    assert!(!a.crawl_pending());
    assert_eq!(
        a.meta("src", &p(P)).unwrap().unwrap().content_hash(),
        hash_bytes(b"new"),
        "rescan after reconnect must rehash same-stat `new`"
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old))
        )),
        "expected FileAnnounce for `new` after reconnect: {emitted:?}"
    );
}

#[test]
fn stale_stat_rechecks_unverified_and_never_emits_old_hash_with_new_mode() {
    use std::os::unix::fs::PermissionsExt;
    use arborsync_core::slave::RescanStat;

    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let host_x = a.local("src").join("x");
    let orig_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());
    let _guard = RestoreMode(host_x.clone(), 0o644);

    // Same-stat edit on disk, then take off-actor RescanStat BEFORE `/src/x` is marked unverified.
    fs::write(&host_x, b"new").unwrap();
    filetime::set_file_mtime(&host_x, orig_mtime).unwrap();
    a.request_rescan("src").unwrap();
    let stats = a.take_rescan_stats().unwrap();
    assert!(!stats.is_empty());

    // Mark `/src/x` unverified via chmod 000 skip, then make it readable with a DIFFERENT mode 0600.
    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o000)).unwrap();
    let _ = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o600)).unwrap();

    // Off-actor stat runs with the stale pre-invalidation `force_rehash = false` snapshot.
    let stated: Vec<_> = stats.into_iter().map(RescanStat::inspect).collect();
    let applied = a.apply_rescan_stats(stated).unwrap();
    assert!(
        !applied.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && new.content_hash() == hash_bytes(b"old")
        )),
        "stale RescanStated must NOT emit FileAnnounce with stale `old` hash: {applied:?}"
    );
    assert!(
        a.crawl_pending(),
        "stale stat recheck must defer rescan to a fresh off-actor hash"
    );

    let mut all_emitted = applied;
    all_emitted.extend(a.finish_crawl().unwrap());
    all_emitted.extend(a.rescan("src").unwrap());
    assert!(!a.crawl_pending());

    let indexed = a.meta("src", &p(P)).unwrap().expect("/src/x indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(b"new"));
    assert_eq!(indexed.mode() & 0o7777, 0o600);
    assert!(
        all_emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"new")
                    && (new.mode() & 0o7777) == 0o600
                    && *basis == Some(file_node(&old))
        )),
        "expected FileAnnounce with `new` hash and 0600 mode: {all_emitted:?}"
    );
}

#[test]
fn master_reopen_preserves_unverified_hash() {
    use std::os::unix::fs::PermissionsExt;
    use arborsync_core::config::LoadedMaster;
    use arborsync_core::master::Master;
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let s = SyncSandbox::new();
    let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let db_path = s.master_db();
    let host_x = s.central_root().join("src/x");
    let _guard = RestoreMode(host_x.clone(), 0o644);

    {
        let store = RedbStorage::open(&db_path).unwrap();
        let cfg = LoadedMaster::load(&cfg_path).unwrap();
        let mut m = TestMaster::new(Master::open(cfg, store.clone()).unwrap(), MemoryContent::new());
        m.sub_alice();
        let _old = m.seed_file(ALICE, "src", P, b"old");
        let _ = m.poll(ALICE);
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());

        fs::write(&host_x, b"new").unwrap();
        filetime::set_file_mtime(&host_x, orig_mtime).unwrap();
        fs::set_permissions(&host_x, fs::Permissions::from_mode(0o000)).unwrap();

        m.note_local(LocalEvent::Changed(p(P))).unwrap();
        assert!(
            store
                .is_hash_unverified(&CheckoutId::master(), &p(P))
                .unwrap(),
            "master skip must persist unverified marker in redb"
        );
        assert_eq!(
            m.meta(&p(P)).unwrap().unwrap().content_hash(),
            hash_bytes(b"old")
        );
        drop(m);
        drop(store);
    }

    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o644)).unwrap();

    let store = RedbStorage::open(&db_path).unwrap();
    assert!(
        store
            .is_hash_unverified(&CheckoutId::master(), &p(P))
            .unwrap(),
        "unverified marker must persist across master DB reopen"
    );
    let cfg = LoadedMaster::load(&cfg_path).unwrap();
    let mut m = TestMaster::new(Master::open(cfg, store.clone()).unwrap(), MemoryContent::new());
    m.rescan().unwrap();
    assert_eq!(
        m.meta(&p(P)).unwrap().unwrap().content_hash(),
        hash_bytes(b"new"),
        "reopened master must rehash same-stat `new`"
    );
    assert!(
        !store
            .is_hash_unverified(&CheckoutId::master(), &p(P))
            .unwrap(),
        "reopened master rescan must clear unverified marker after committing `new`"
    );
}

#[test]
fn hard_crash_mid_forced_hash_survives_reopen_on_slave_and_master() {
    use arborsync_core::config::{LoadedMaster, LoadedSlave};
    use arborsync_core::master::Master;
    use arborsync_core::slave::Slave;
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    // 1. Slave: same-stat edit -> plan_local(Changed) -> hard drop WITHOUT reset_session_state/skip.
    {
        let s = SyncSandbox::new();
        let local = s.add_checkout("dev-alice", "src");
        let cfg_path = s.write_slave_checkouts("dev-alice", &[("src", "/src", &local)]);
        let db_path = s.slave_db("dev-alice");

        let old = {
            let store = RedbStorage::open(&db_path).unwrap();
            let cfg = LoadedSlave::load(&cfg_path).unwrap();
            let mut a =
                TestSlave::new(Slave::open(cfg, store.clone()).unwrap(), MemoryContent::new());
            let old = a.seed_remote_file("src", P, b"old");
            let host_x = local.join("x");
            let orig_mtime =
                filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());

            fs::write(&host_x, b"new").unwrap();
            filetime::set_file_mtime(&host_x, orig_mtime).unwrap();

            let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
            assert_eq!(plan.hash.len(), 1);
            assert!(
                store
                    .is_hash_unverified(&CheckoutId::new("src"), &p(P))
                    .unwrap(),
                "same-stat forced inspect must persist unverified marker before worker runs"
            );
            // Simulate SIGKILL / power loss: drop immediately without reset_session_state or commit.
            drop(a);
            drop(store);
            old
        };

        let store = RedbStorage::open(&db_path).unwrap();
        let cfg = LoadedSlave::load(&cfg_path).unwrap();
        let mut a = TestSlave::new(Slave::open(cfg, store.clone()).unwrap(), MemoryContent::new());
        let emitted = a.rescan("src").unwrap();
        assert_eq!(
            a.meta("src", &p(P)).unwrap().unwrap().content_hash(),
            hash_bytes(b"new"),
            "slave after hard crash mid-forced-hash must commit `new`"
        );
        assert!(
            emitted.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p(P)
                        && new.content_hash() == hash_bytes(b"new")
                        && *basis == Some(file_node(&old))
            )),
            "expected FileAnnounce for `new` after slave hard crash: {emitted:?}"
        );
    }

    // 2. Master: same-stat edit -> plan_local(Changed) -> hard drop WITHOUT skip or commit.
    {
        let s = SyncSandbox::new();
        let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
        let db_path = s.master_db();
        let host_x = s.central_root().join("src/x");

        {
            let store = RedbStorage::open(&db_path).unwrap();
            let cfg = LoadedMaster::load(&cfg_path).unwrap();
            let mut m =
                TestMaster::new(Master::open(cfg, store.clone()).unwrap(), MemoryContent::new());
            m.sub_alice();
            let _old = m.seed_file(ALICE, "src", P, b"old");
            let orig_mtime =
                filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());

            fs::write(&host_x, b"new").unwrap();
            filetime::set_file_mtime(&host_x, orig_mtime).unwrap();

            let plan = m.plan_local(LocalEvent::Changed(p(P))).unwrap();
            assert_eq!(plan.hash.len(), 1);
            assert!(
                store
                    .is_hash_unverified(&CheckoutId::master(), &p(P))
                    .unwrap(),
                "master same-stat forced inspect must persist unverified marker before worker runs"
            );
            drop(m);
            drop(store);
        }

        let store = RedbStorage::open(&db_path).unwrap();
        let cfg = LoadedMaster::load(&cfg_path).unwrap();
        let mut m = TestMaster::new(Master::open(cfg, store.clone()).unwrap(), MemoryContent::new());
        m.rescan().unwrap();
        assert_eq!(
            m.meta(&p(P)).unwrap().unwrap().content_hash(),
            hash_bytes(b"new"),
            "master after hard crash mid-forced-hash must commit `new`"
        );
        assert!(
            !store
                .is_hash_unverified(&CheckoutId::master(), &p(P))
                .unwrap()
        );
    }
}

#[test]
fn disconnect_while_forced_dirty_subtree_blocked_by_rename_rehashes_descendants() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    a.seed_remote_dir("src", "/src/a");
    let old_y = a.seed_remote_file("src", "/src/a/y", b"old");

    let orig_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(local.join("a/y")).unwrap());

    // Rename `a -> b` and same-stat overwrite `b/y` to `new` before notifying slave.
    fs::rename(local.join("a"), local.join("b")).unwrap();
    fs::write(local.join("b/y"), b"new").unwrap();
    filetime::set_file_mtime(local.join("b/y"), orig_mtime).unwrap();

    let msgs = a
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/a"),
                to: p("/src/b"),
            },
        )
        .unwrap();
    assert!(
        msgs.iter().any(|m| matches!(
            m,
            ProtocolMessage::Rename { from, to, .. }
                if from == &p("/src/a") && to == &p("/src/b")
        )),
        "expected Rename fast path, got {msgs:?}"
    );
    // Index remapped `/src/a/y` -> `/src/b/y` with cached `old` hash while `/src/b` sits
    // in `outbound.dirty` with `DirtyMode::FORCED_SUBTREE` behind the in-flight Rename claim.
    assert_eq!(
        a.meta("src", &p("/src/b/y"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"old")
    );

    // Disconnect BEFORE CasAccept arrives for the Rename.
    a.reset_session_state();
    assert!(
        store.is_hash_unverified(&ck, &p("/src/b/y")).unwrap(),
        "disconnect while FORCED_SUBTREE is blocked behind Rename must persist descendant obligations"
    );

    // Offline rescan before SubscribeAck must not prematurely announce `/src/b/y`
    // while `PendingRename(/src/a -> /src/b)` is unsettled (Round 24 Finding 6).
    let offline = a.rescan("src").unwrap();
    assert!(!a.crawl_pending());
    assert!(
        !offline.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/b/y")
        )),
        "offline rescan must stay blocked behind unsettled PendingRename(/src/a -> /src/b): {offline:?}"
    );
    assert!(store.is_hash_unverified(&ck, &p("/src/b/y")).unwrap());

    // Reconnect: SubscribeAck replays Rename(/src/a -> /src/b), and settling it
    // unblocks `/src/b/y` to rehash and announce `new` with basis `old_y`.
    let mut ack_msgs = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    ack_msgs.extend(a.finish_crawl().unwrap());
    let (ren_tid, to_node) = ack_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Rename {
                transfer_id,
                from,
                to,
                to_new,
                ..
            } if from == &p("/src/a") && to == &p("/src/b") => Some((*transfer_id, file_node(to_new))),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected replayed Rename(/src/a -> /src/b), got {ack_msgs:?}"));

    let mut emitted = a.send_and_drain(cas_accept(ren_tid, "src", "/src/b", Some(to_node)));
    emitted.extend(a.finish_crawl().unwrap());
    assert!(!a.crawl_pending());
    assert_eq!(
        a.meta("src", &p("/src/b/y"))
            .unwrap()
            .unwrap()
            .content_hash(),
        hash_bytes(b"new"),
        "settling replayed Rename after disconnect must rehash descendant `/src/b/y` to `new`"
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/b/y")
                    && new.content_hash() == hash_bytes(b"new")
                    && *basis == Some(file_node(&old_y))
        )),
        "expected FileAnnounce for /src/b/y with `new`: {emitted:?}"
    );
}

#[test]
fn master_stale_survey_does_not_overwrite_newer_invalidation() {
    use std::os::unix::fs::PermissionsExt;
    use arborsync_core::config::LoadedMaster;
    use arborsync_core::master::{Master, survey_central};
    use arborsync_core::storage::RedbStorage;

    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let s = SyncSandbox::new();
    let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let store = RedbStorage::in_memory().unwrap();
    let cfg = LoadedMaster::load(&cfg_path).unwrap();
    let mut m = TestMaster::new(Master::open(cfg, store.clone()).unwrap(), MemoryContent::new());
    m.sub_alice();
    let old = m.seed_file(ALICE, "src", P, b"old");
    let _ = m.poll(ALICE);

    let host_x = s.central_root().join("src/x");
    let orig_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());
    let _guard = RestoreMode(host_x.clone(), 0o644);

    // Same-stat edit + mode 0600, then capture off-actor survey BEFORE `/src/x` is invalidated.
    fs::write(&host_x, b"new").unwrap();
    filetime::set_file_mtime(&host_x, orig_mtime).unwrap();
    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o600)).unwrap();

    let stale_walk = survey_central(&s.central_root(), &store).unwrap();
    let stale_ready = stale_walk
        .ready
        .get(&p(P))
        .expect("stale survey cached /src/x in walk.ready");
    assert_eq!(stale_ready.found.content_hash(), hash_bytes(b"old"));
    assert_eq!(stale_ready.found.mode() & 0o7777, 0o600);

    // Now invalidate `/src/x` via chmod 000 skip, then restore mode 0600.
    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o000)).unwrap();
    m.note_local(LocalEvent::Changed(p(P))).unwrap();
    fs::set_permissions(&host_x, fs::Permissions::from_mode(0o600)).unwrap();
    let _ = m.poll(ALICE);

    // Adopting the stale survey must NOT commit `old` hash with 0600 mode, and MUST enqueue rehash.
    let plan = m.adopt_survey(stale_walk).unwrap();
    let pre_drain = m.poll(ALICE);
    assert!(
        !pre_drain.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && new.content_hash() == hash_bytes(b"old")
        )),
        "stale survey must not fan out `old` hash with 0600 mode: {pre_drain:?}"
    );
    assert_eq!(
        m.meta(&p(P)).unwrap().unwrap().content_hash(),
        hash_bytes(b"old")
    );
    assert_eq!(
        m.meta(&p(P)).unwrap().unwrap().mode() & 0o7777,
        0o644,
        "stale survey must not overwrite indexed mode before rehash"
    );
    assert!(!plan.hash.is_empty(), "adopt_survey must enqueue rehash");

    for need in plan.hash {
        m.start_hashed(&need.key);
        let done = need.run();
        let next = m.commit_hashed(done).unwrap();
        assert!(next.hash.is_empty());
    }

    let indexed = m.meta(&p(P)).unwrap().expect("/src/x indexed");
    assert_eq!(indexed.content_hash(), hash_bytes(b"new"));
    assert_eq!(indexed.mode() & 0o7777, 0o600);
    let post_drain = m.poll(ALICE);
    assert!(
        post_drain.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p(P)
                    && new.content_hash() == hash_bytes(b"new")
                    && (new.mode() & 0o7777) == 0o600
                    && *basis == Some(file_node(&old))
        )),
        "expected FileAnnounce for `new` with 0600 mode: {post_drain:?}"
    );
}

#[test]
fn subscribe_ack_and_abort_rescan_preserve_forced_hash_obligations() {
    // 1. SubscribeAck while a same-stat forced hash is pending.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let old = a.seed_remote_file("src", P, b"old");
        let host_x = a.local("src").join("x");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());

        fs::write(&host_x, b"new").unwrap();
        filetime::set_file_mtime(&host_x, orig_mtime).unwrap();

        let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
        assert_eq!(plan.hash.len(), 1);

        let mut emitted = a.send(subscribe_ack_empty("src", "/src"));
        emitted.extend(a.finish_crawl().unwrap());
        emitted.extend(a.rescan("src").unwrap());
        assert!(!a.crawl_pending());
        assert_eq!(
            a.meta("src", &p(P)).unwrap().unwrap().content_hash(),
            hash_bytes(b"new"),
            "SubscribeAck must preserve forced hash obligation"
        );
        assert!(
            emitted.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p(P)
                        && new.content_hash() == hash_bytes(b"new")
                        && *basis == Some(file_node(&old))
            )),
            "expected FileAnnounce for `new` after SubscribeAck: {emitted:?}"
        );
    }

    // 2. abort_rescan while a same-stat forced hash is pending.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let old = a.seed_remote_file("src", P, b"old");
        let host_x = a.local("src").join("x");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());

        fs::write(&host_x, b"new").unwrap();
        filetime::set_file_mtime(&host_x, orig_mtime).unwrap();

        a.request_rescan("src").unwrap();
        let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
        assert_eq!(plan.hash.len(), 1);

        a.abort_rescan("src");

        let emitted = a.rescan("src").unwrap();
        assert!(!a.crawl_pending());
        assert_eq!(
            a.meta("src", &p(P)).unwrap().unwrap().content_hash(),
            hash_bytes(b"new"),
            "abort_rescan must preserve forced hash obligation"
        );
        assert!(
            emitted.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p(P)
                        && new.content_hash() == hash_bytes(b"new")
                        && *basis == Some(file_node(&old))
            )),
            "expected FileAnnounce for `new` after abort_rescan: {emitted:?}"
        );
    }
}

#[test]
fn crash_after_rename() {
    use arborsync_core::storage::RedbStorage;

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");

    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store,
            MemoryContent::new(),
        );
        a.seed_remote_dir("src", "/src/a");
        a.seed_remote_file("src", "/src/a/y", b"old");

        let y_old = local.join("a/y");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&y_old).unwrap());
        fs::rename(local.join("a"), local.join("b")).unwrap();
        let y_new = local.join("b/y");
        fs::write(&y_new, b"new").unwrap();
        filetime::set_file_mtime(&y_new, orig_mtime).unwrap();

        let emitted = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/a"),
                    to: p("/src/b"),
                },
            )
            .unwrap();
        assert!(
            emitted
                .iter()
                .any(|m| matches!(m, ProtocolMessage::Rename { from, to, .. } if from == &p("/src/a") && to == &p("/src/b"))),
            "expected Rename message before simulated crash: {emitted:?}"
        );
        // Simulate abrupt crash: drop `a` WITHOUT calling `reset_session_state()`.
        drop(a);
    }

    let store = RedbStorage::open(&db_path).unwrap();
    let ck = arborsync_core::storage::CheckoutId::new("src");
    assert!(
        store.is_hash_unverified(&ck, &p("/src/b/y")).unwrap(),
        "hard crash after dir rename must have persisted descendant unverified marker"
    );
    let mut b = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let offline = b.rescan("src").unwrap();
    assert!(
        !offline.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/b/y")
        )),
        "offline rescan before SubscribeAck must stay blocked behind unsettled PendingRename: {offline:?}"
    );
    assert!(store.is_hash_unverified(&ck, &p("/src/b/y")).unwrap());

    let mut ack_msgs = b.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    ack_msgs.extend(b.finish_crawl().unwrap());
    let (ren_tid, to_node) = ack_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Rename {
                transfer_id,
                from,
                to,
                to_new,
                ..
            } if from == &p("/src/a") && to == &p("/src/b") => Some((*transfer_id, file_node(to_new))),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected replayed Rename(/src/a -> /src/b), got {ack_msgs:?}"));

    let mut emitted = b.send_and_drain(cas_accept(ren_tid, "src", "/src/b", Some(to_node)));
    emitted.extend(b.finish_crawl().unwrap());
    assert_eq!(
        b.meta("src", &p("/src/b/y"))
            .unwrap()
            .expect("/src/b/y indexed after reopen + settlement")
            .content_hash(),
        hash_bytes(b"new"),
        "reopen + replay settlement must detect same-stat edit inside renamed dir after hard crash"
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/b/y") && new.content_hash() == hash_bytes(b"new")
        )),
        "expected FileAnnounce for /src/b/y with `new` after reopen + settlement: {emitted:?}"
    );
}

#[test]
fn stale_survey_after_verified() {
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let _ = m.poll(ALICE);

    m.seed_file(ALICE, "src", P, b"old");
    let _ = m.poll(ALICE);

    let host_x = s.central_root().join("src/x");
    let orig_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(&host_x).unwrap());

    let stale = arborsync_core::master::survey_central(&s.central_root(), &m.storage_handle())
        .unwrap();

    fs::write(&host_x, b"new").unwrap();
    filetime::set_file_mtime(&host_x, orig_mtime).unwrap();
    m.note_local(LocalEvent::Changed(p(P))).unwrap();
    assert_eq!(
        m.meta(&p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"new")
    );
    let _ = m.poll(ALICE);

    let plan = m.adopt_survey(stale).unwrap();
    assert_eq!(
        m.meta(&p(P)).unwrap().expect("/src/x indexed").content_hash(),
        hash_bytes(b"new"),
        "stale survey must not overwrite verified `new` hash back to `old`"
    );
    let fanned = m.poll(ALICE);
    assert!(
        !fanned.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && new.content_hash() == hash_bytes(b"old")
        )),
        "stale survey must not fan out stale `old` announce: {fanned:?}"
    );
    assert!(
        plan.hash.is_empty(),
        "stale survey after verified commit should not need follow-up hashes: {:?}",
        plan.hash
    );
}

#[test]
fn crash_after_file_rename_preserves_verification_on_slave_and_master() {
    use arborsync_core::{
        config::LoadedMaster,
        master::Master,
        storage::RedbStorage,
    };

    // 1. Slave: regular-file rename a -> b + same-stat edit + hard drop without reset_session_state.
    {
        let s = SyncSandbox::new();
        let local = s.add_checkout("dev-alice", "src");
        let db_path = s.slave_db("dev-alice");

        {
            let store = RedbStorage::open(&db_path).unwrap();
            let mut a = s.open_slave_with_store(
                "dev-alice",
                &[("src", "/src", &local)],
                store,
                MemoryContent::new(),
            );
            a.seed_remote_file("src", "/src/a", b"old");

            let f_old = local.join("a");
            let orig_mtime =
                filetime::FileTime::from_last_modification_time(&fs::metadata(&f_old).unwrap());
            fs::rename(&f_old, local.join("b")).unwrap();
            let f_new = local.join("b");
            fs::write(&f_new, b"new").unwrap();
            filetime::set_file_mtime(&f_new, orig_mtime).unwrap();

            let emitted = a
                .note_local(
                    "src",
                    LocalEvent::Renamed {
                        from: p("/src/a"),
                        to: p("/src/b"),
                    },
                )
                .unwrap();
            assert!(
                emitted
                    .iter()
                    .any(|m| matches!(m, ProtocolMessage::Rename { from, to, .. } if from == &p("/src/a") && to == &p("/src/b"))),
                "expected Rename message on slave: {emitted:?}"
            );
            drop(a);
        }

        let store = RedbStorage::open(&db_path).unwrap();
        let ck = arborsync_core::storage::CheckoutId::new("src");
        assert!(
            store.is_hash_unverified(&ck, &p("/src/b")).unwrap(),
            "hard crash after file rename must have persisted unverified marker on /src/b"
        );
        let mut b = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let offline = b.rescan("src").unwrap();
        assert!(
            !offline.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/b")
            )),
            "offline rescan before SubscribeAck must stay blocked behind unsettled PendingRename: {offline:?}"
        );
        assert!(store.is_hash_unverified(&ck, &p("/src/b")).unwrap());

        let mut ack_msgs = b.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        ack_msgs.extend(b.finish_crawl().unwrap());
        let (ren_tid, to_node) = ack_msgs
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::Rename {
                    transfer_id,
                    from,
                    to,
                    to_new,
                    ..
                } if from == &p("/src/a") && to == &p("/src/b") => {
                    Some((*transfer_id, file_node(to_new)))
                }
                _ => None,
            })
            .unwrap_or_else(|| {
                panic!("expected replayed Rename(/src/a -> /src/b), got {ack_msgs:?}")
            });
        let _ = b.send_and_drain(cas_accept(ren_tid, "src", "/src/b", Some(to_node)));
        let _ = b.finish_crawl().unwrap();
        assert_eq!(
            b.meta("src", &p("/src/b"))
                .unwrap()
                .expect("/src/b indexed on slave")
                .content_hash(),
            hash_bytes(b"new"),
            "slave reopen + replay settlement must commit `new` after hard crash on file rename"
        );
    }

    // 2. Master: regular-file rename a -> b + same-stat edit + hard drop before hashing plan.hash.
    {
        let s = SyncSandbox::new();
        let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
        let db_path = s.master_db();
        let central = s.central_root();

        {
            let store = RedbStorage::open(&db_path).unwrap();
            let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap();
            s.tree(&central).file("src/a", b"old");
            m.note_local(LocalEvent::Changed(p("/src/a"))).unwrap();

            let f_old = central.join("src/a");
            let orig_mtime =
                filetime::FileTime::from_last_modification_time(&fs::metadata(&f_old).unwrap());
            fs::rename(&f_old, central.join("src/b")).unwrap();
            let f_new = central.join("src/b");
            fs::write(&f_new, b"new").unwrap();
            filetime::set_file_mtime(&f_new, orig_mtime).unwrap();

            let plan = m
                .plan_local(LocalEvent::Renamed {
                    from: p("/src/a"),
                    to: p("/src/b"),
                })
                .unwrap();
            assert_eq!(plan.hash.len(), 1, "master plan_local should queue /src/b");
            // Simulate hard crash before executing `plan.hash`.
            drop(m);
        }

        let store = RedbStorage::open(&db_path).unwrap();
        let mut m2 = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap();
        m2.rescan().unwrap();
        assert_eq!(
            m2.meta(&p("/src/b"))
                .unwrap()
                .expect("/src/b indexed on master")
                .content_hash(),
            hash_bytes(b"new"),
            "master reopen + rescan must commit `new` after hard crash on file rename"
        );
    }
}

#[test]
fn master_crash_after_dir_rename_preserves_descendant_verification() {
    use arborsync_core::{config::LoadedMaster, master::Master, storage::RedbStorage};

    let s = SyncSandbox::new();
    let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let db_path = s.master_db();
    let central = s.central_root();

    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap();
        s.tree(&central).file("src/a/y", b"old");
        m.note_local(LocalEvent::Changed(p("/src/a"))).unwrap();
        assert_eq!(
            m.meta(&p("/src/a/y"))
                .unwrap()
                .expect("/src/a/y indexed")
                .content_hash(),
            hash_bytes(b"old")
        );

        let y_old = central.join("src/a/y");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&y_old).unwrap());
        fs::rename(central.join("src/a"), central.join("src/b")).unwrap();
        let y_new = central.join("src/b/y");
        fs::write(&y_new, b"new").unwrap();
        filetime::set_file_mtime(&y_new, orig_mtime).unwrap();

        let plan = m
            .plan_local(LocalEvent::Renamed {
                from: p("/src/a"),
                to: p("/src/b"),
            })
            .unwrap();
        assert_eq!(plan.hash.len(), 1, "master plan_local should queue /src/b/y");
        // Simulate abrupt crash before hashing `plan.hash`.
        drop(m);
    }

    let store = RedbStorage::open(&db_path).unwrap();
    let mut m2 = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store).unwrap();
    m2.rescan().unwrap();
    assert_eq!(
        m2.meta(&p("/src/b/y"))
            .unwrap()
            .expect("/src/b/y indexed on master after reopen")
            .content_hash(),
        hash_bytes(b"new"),
        "master reopen + rescan must commit descendant `new` after hard crash on dir rename"
    );
}

#[test]
fn stale_survey_does_not_resurrect_deleted_file_or_revert_dir_change() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    let _ = m.poll(ALICE);
    let central = s.central_root();

    // Seed file, directory, and symlink.
    m.seed_file(ALICE, "src", "/src/del", b"v1");
    m.seed_dir(ALICE, "src", "/src/d");
    s.tree(&central);
    let link_host = central.join("src/link");
    symlink("t0", &link_host).unwrap();
    m.note_local(LocalEvent::Changed(p("/src/link"))).unwrap();
    let _ = m.poll(ALICE);

    // Mutate all three on disk without notifying master yet, then capture a stale survey.
    let del_host = central.join("src/del");
    let del_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(&del_host).unwrap());
    fs::set_permissions(&del_host, fs::Permissions::from_mode(0o600)).unwrap();

    let dir_host = central.join("src/d");
    fs::set_permissions(&dir_host, fs::Permissions::from_mode(0o700)).unwrap();
    let dir_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(&dir_host).unwrap());

    fs::remove_file(&link_host).unwrap();
    symlink("t1", &link_host).unwrap();
    let link_mtime =
        filetime::FileTime::from_last_modification_time(&fs::symlink_metadata(&link_host).unwrap());

    let stale = arborsync_core::master::survey_central(&central, &m.storage_handle()).unwrap();
    assert!(stale.ready.contains_key(&p("/src/del")));
    assert!(stale.ready.contains_key(&p("/src/d")));
    assert!(stale.ready.contains_key(&p("/src/link")));

    // Now advance master's authoritative state:
    // 1) Delete /src/del (and even recreate it with matching stat/mode to prove
    //    `current (None) != entry.previous (Some(..))` blocks resurrection!).
    fs::remove_file(&del_host).unwrap();
    m.note_local(LocalEvent::Removed(p("/src/del"))).unwrap();
    assert_eq!(m.meta(&p("/src/del")).unwrap(), None);
    fs::write(&del_host, b"v1").unwrap();
    fs::set_permissions(&del_host, fs::Permissions::from_mode(0o600)).unwrap();
    filetime::set_file_mtime(&del_host, del_mtime).unwrap();

    // 2) Update /src/d to mode 0o750 on master, then put 0o700 + old mtime back on disk
    //    so live stat matches `stale.found` while index holds 0o750.
    fs::set_permissions(&dir_host, fs::Permissions::from_mode(0o750)).unwrap();
    m.note_local(LocalEvent::Metadata(p("/src/d"))).unwrap();
    assert_eq!(
        m.meta(&p("/src/d")).unwrap().unwrap().mode() & 0o7777,
        0o750
    );
    fs::set_permissions(&dir_host, fs::Permissions::from_mode(0o700)).unwrap();
    filetime::set_file_mtime(&dir_host, dir_mtime).unwrap();

    // 3) Update /src/link to "t2" on master, then put "t1" + old mtime back on disk.
    fs::remove_file(&link_host).unwrap();
    symlink("t2", &link_host).unwrap();
    m.note_local(LocalEvent::Changed(p("/src/link"))).unwrap();
    assert_eq!(
        m.meta(&p("/src/link")).unwrap().unwrap().content_hash(),
        hash_bytes(b"t2")
    );
    fs::remove_file(&link_host).unwrap();
    symlink("t1", &link_host).unwrap();
    filetime::set_symlink_file_times(&link_host, link_mtime, link_mtime).unwrap();

    let _ = m.poll(ALICE);

    // Adopting the stale survey must refuse to resurrect /src/del or revert /src/d or /src/link.
    let _plan = m.adopt_survey(stale).unwrap();
    assert_eq!(
        m.meta(&p("/src/del")).unwrap(),
        None,
        "stale survey must not resurrect deleted file"
    );
    assert_eq!(
        m.meta(&p("/src/d")).unwrap().unwrap().mode() & 0o7777,
        0o750,
        "stale survey must not revert updated directory mode"
    );
    assert_eq!(
        m.meta(&p("/src/link")).unwrap().unwrap().content_hash(),
        hash_bytes(b"t2"),
        "stale survey must not revert updated symlink target"
    );
    let fanned = m.poll(ALICE);
    assert!(
        fanned.is_empty(),
        "stale survey must not emit stale announcements: {fanned:?}"
    );
}

#[test]
fn forced_subtree_rename_and_unchanged_rehash_batch_redb_transactions() {
    use arborsync_core::{
        config::LoadedMaster,
        master::Master,
        storage::{CheckoutId, RedbStorage},
    };

    const FILE_COUNT: usize = 50;

    // 1. Slave: 50 regular files inside /src/dir renamed to /src/dir_moved.
    {
        let s = SyncSandbox::new();
        let local = s.add_checkout("dev-alice", "src");
        let store = RedbStorage::in_memory().unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        a.seed_remote_dir("src", "/src/dir");
        for i in 0..FILE_COUNT {
            let path = format!("/src/dir/f{i:02}");
            let body = format!("payload-{i:02}");
            a.seed_remote_file("src", &path, body.as_bytes());
        }

        fs::rename(local.join("dir"), local.join("dir_moved")).unwrap();

        store.reset_write_txn_count();
        let msgs = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/dir"),
                    to: p("/src/dir_moved"),
                },
            )
            .unwrap();
        assert!(
            store.write_txn_count() <= 2,
            "slave note_local(Renamed) must use <= 2 write txns (Stage 2 pre-marks + atomic rename/50 destination markers), got {}",
            store.write_txn_count()
        );
        let (transfer_id, to_new) = match &msgs[..] {
            [ProtocolMessage::Rename {
                transfer_id,
                from,
                to,
                to_new,
                ..
            }] if from == &p("/src/dir") && to == &p("/src/dir_moved") => {
                (*transfer_id, to_new.clone())
            }
            other => panic!("expected single Rename message, got {other:?}"),
        };

        store.reset_write_txn_count();
        let ack_out = a.send(cas_accept(
            transfer_id,
            "src",
            "/src/dir_moved",
            Some(file_node(&to_new)),
        ));
        assert!(ack_out.is_empty(), "unchanged rename ack should emit no traffic: {ack_out:?}");
        let jobs = a.take_hash_jobs();
        assert_eq!(
            jobs.len(),
            FILE_COUNT,
            "expected forced rediscovery of all 50 moved regular files"
        );
        assert!(
            store.write_txn_count() <= 2,
            "slave cas_accept + forced rediscovery of 50 files must use <= 2 write txns, got {}",
            store.write_txn_count()
        );

        let dones: Vec<_> = jobs
            .into_iter()
            .map(|need| {
                a.start_hashed(&need.key);
                need.run()
            })
            .collect();
        store.reset_write_txn_count();
        let post = a.commit_hashed_batch(dones).unwrap();
        assert!(
            post.is_empty(),
            "unchanged rehash batch must emit zero traffic: {post:?}"
        );
        assert_eq!(
            store.write_txn_count(),
            1,
            "slave commit_hashed_batch of 50 unchanged files must use 1 write txn"
        );
        assert!(
            store
                .list_unverified_hashes(&CheckoutId::new("src"))
                .unwrap()
                .is_empty(),
            "all 50 slave unverified markers must be cleared"
        );
    }

    // 2. Master: 50 regular files inside /src/dir renamed to /src/dir_moved.
    {
        let s = SyncSandbox::new();
        let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
        let store = RedbStorage::in_memory().unwrap();
        let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store.clone()).unwrap();
        let central = s.central_root();

        for i in 0..FILE_COUNT {
            let rel = format!("src/dir/f{i:02}");
            let body = format!("payload-{i:02}");
            s.tree(&central).file(&rel, body.as_bytes());
        }
        m.note_local(LocalEvent::Changed(p("/src/dir"))).unwrap();

        fs::rename(central.join("src/dir"), central.join("src/dir_moved")).unwrap();

        store.reset_write_txn_count();
        let plan = m
            .plan_local(LocalEvent::Renamed {
                from: p("/src/dir"),
                to: p("/src/dir_moved"),
            })
            .unwrap();
        assert_eq!(
            plan.hash.len(),
            FILE_COUNT,
            "master plan_local(Renamed) must queue forced rehash for all 50 moved files"
        );
        assert!(
            store.write_txn_count() <= 2,
            "master plan_local(Renamed) must use <= 2 write txns (Stage 2 pre-marks + atomic rename/50 destination markers), got {}",
            store.write_txn_count()
        );

        let dones: Vec<_> = plan
            .hash
            .into_iter()
            .map(|need| {
                m.start_hashed(&need.key);
                need.run()
            })
            .collect();
        store.reset_write_txn_count();
        let next = m.commit_hashed_batch(dones).unwrap();
        assert!(
            next.hash.is_empty(),
            "unchanged master rehash batch must not queue follow-up hashes"
        );
        assert_eq!(
            store.write_txn_count(),
            1,
            "master commit_hashed_batch of 50 unchanged files must use 1 write txn"
        );
        assert!(
            store
                .list_unverified_hashes(&CheckoutId::master())
                .unwrap()
                .is_empty(),
            "all 50 master unverified markers must be cleared"
        );
    }
}

#[test]
fn crash_behind_announce() {
    use arborsync_core::storage::RedbStorage;

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");

    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store,
            MemoryContent::new(),
        );
        a.seed_remote_file("src", P, b"old");

        let f = local.join("x");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
        fs::write(&f, b"mid").unwrap();
        filetime::set_file_mtime(&f, orig_mtime).unwrap();

        let emitted = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
        assert!(
            matches!(
                &emitted[..],
                [ProtocolMessage::FileAnnounce { path, new, .. }]
                    if path == &p(P) && new.content_hash() == hash_bytes(b"mid")
            ),
            "expected in-flight FileAnnounce for `mid`, got {emitted:?}"
        );

        // Same-size, same-mtime edit while FileAnnounce is still in flight.
        fs::write(&f, b"new").unwrap();
        filetime::set_file_mtime(&f, orig_mtime).unwrap();

        let plan = a.plan_local("src", LocalEvent::Changed(p(P))).unwrap();
        assert!(
            plan.send.is_empty() && plan.hash.is_empty(),
            "edit behind in-flight FileAnnounce must defer without emitting or hashing: {plan:?}"
        );
        // Simulate abrupt crash: drop without reset_session_state().
        drop(a);
    }

    let store = RedbStorage::open(&db_path).unwrap();
    let mut b = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store,
        MemoryContent::new(),
    );
    let emitted = b.rescan("src").unwrap();
    assert_eq!(
        b.meta("src", &p(P))
            .unwrap()
            .expect("/src/x indexed after reopen + rescan")
            .content_hash(),
        hash_bytes(b"new"),
        "reopen + rescan must rehash same-stat edit that arrived behind an in-flight FileAnnounce"
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p(P) && new.content_hash() == hash_bytes(b"new")
        )),
        "expected FileAnnounce for `new` after reopen + rescan: {emitted:?}"
    );
}

#[test]
fn drain_error() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let local = a.local("src");

    a.seed_remote_file("src", P, b"old");
    let f = local.join("x");
    let orig_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
    fs::write(&f, b"new").unwrap();
    filetime::set_file_mtime(&f, orig_mtime).unwrap();

    // Overlong component causes `ENAMETOOLONG` mid-batch AFTER `/src/x`
    // (depth 2) has already been enqueued into the unpublished `HashPlan`.
    let overlong = p(&format!("/src/{}/y", "z".repeat(300)));
    let err = a.plan_local_batch(
        "src",
        [LocalEvent::Changed(p(P)), LocalEvent::Changed(overlong)],
    );
    assert!(
        err.is_err(),
        "batch containing ENAMETOOLONG path must fail: {err:?}"
    );

    let _ = a.rescan("src").unwrap();
    let _ = a.finish_crawl().unwrap();
    assert!(
        !a.crawl_pending(),
        "crawl must not wedge on orphaned Hashing claim after mid-batch drain error"
    );
    assert_eq!(
        a.meta("src", &p(P))
            .unwrap()
            .expect("/src/x indexed after recovery rescan")
            .content_hash(),
        hash_bytes(b"new"),
        "recovery rescan must observe same-stat `new` content after unpublished plan unwind"
    );
}

#[test]
fn crash_behind_blocked_forced_subtree_dirty_preserves_descendant_verification() {
    use arborsync_core::storage::RedbStorage;

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");

    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store,
            MemoryContent::new(),
        );
        a.seed_remote_dir("src", "/src/dir");
        a.seed_remote_file("src", "/src/dir/y", b"old");

        let y = local.join("dir/y");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&y).unwrap());
        fs::write(&y, b"mid").unwrap();
        filetime::set_file_mtime(&y, orig_mtime).unwrap();

        let emitted = a
            .note_local("src", LocalEvent::Changed(p("/src/dir/y")))
            .unwrap();
        assert!(
            matches!(
                &emitted[..],
                [ProtocolMessage::FileAnnounce { path, new, .. }]
                    if path == &p("/src/dir/y") && new.content_hash() == hash_bytes(b"mid")
            ),
            "expected in-flight FileAnnounce on /src/dir/y, got {emitted:?}"
        );

        // Same-size, same-mtime edit on descendant `/src/dir/y` while in-flight
        // Announce blocks subtree operations under `/src/dir`.
        fs::write(&y, b"new").unwrap();
        filetime::set_file_mtime(&y, orig_mtime).unwrap();

        // Subtree-level forced event on `/src/dir` (does not mention `/src/dir/y` directly).
        let plan = a
            .plan_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/dir"),
                    to: p("/src/dir2"),
                },
            )
            .unwrap();
        assert!(
            plan.send.is_empty() && plan.hash.is_empty(),
            "subtree rename on /src/dir must defer behind in-flight /src/dir/y Announce: {plan:?}"
        );
        // Simulate abrupt crash without reset_session_state().
        drop(a);
    }

    let store = RedbStorage::open(&db_path).unwrap();
    let mut b = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store,
        MemoryContent::new(),
    );
    let emitted = b.rescan("src").unwrap();
    assert_eq!(
        b.meta("src", &p("/src/dir/y"))
            .unwrap()
            .expect("/src/dir/y indexed after reopen + rescan")
            .content_hash(),
        hash_bytes(b"new"),
        "reopen + rescan must rehash regular-file descendant /src/dir/y after blocked forced-subtree event"
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/dir/y") && new.content_hash() == hash_bytes(b"new")
        )),
        "expected FileAnnounce for /src/dir/y with `new`: {emitted:?}"
    );
}

#[test]
fn crash_behind_blocked_rename_hint_preserves_destination_verification() {
    use arborsync_core::storage::RedbStorage;

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");

    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store,
            MemoryContent::new(),
        );
        a.seed_remote_file("src", "/src/a", b"v1");
        a.seed_remote_file("src", "/src/b", b"old");

        let f_a = local.join("a");
        let f_b = local.join("b");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&f_b).unwrap());
        fs::write(&f_b, b"mid").unwrap();
        filetime::set_file_mtime(&f_b, orig_mtime).unwrap();

        // Keep an in-flight Announce blocking `/src/b`.
        let emitted = a
            .note_local("src", LocalEvent::Changed(p("/src/b")))
            .unwrap();
        assert!(
            matches!(
                &emitted[..],
                [ProtocolMessage::FileAnnounce { path, new, .. }]
                    if path == &p("/src/b") && new.content_hash() == hash_bytes(b"mid")
            ),
            "expected in-flight FileAnnounce on /src/b, got {emitted:?}"
        );

        // Rename `a -> b` and same-stat edit `b` to `new` (matching indexed `b`'s size & mtime).
        fs::rename(&f_a, &f_b).unwrap();
        fs::write(&f_b, b"new").unwrap();
        filetime::set_file_mtime(&f_b, orig_mtime).unwrap();

        let plan = a
            .plan_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/a"),
                    to: p("/src/b"),
                },
            )
            .unwrap();
        assert!(
            plan.send.is_empty() && plan.hash.is_empty(),
            "rename hint onto blocked /src/b must defer: {plan:?}"
        );
        // Simulate abrupt crash without reset_session_state().
        drop(a);
    }

    let store = RedbStorage::open(&db_path).unwrap();
    let mut b = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store,
        MemoryContent::new(),
    );
    let emitted = b.rescan("src").unwrap();
    assert_eq!(
        b.meta("src", &p("/src/b"))
            .unwrap()
            .expect("/src/b indexed after reopen + rescan")
            .content_hash(),
        hash_bytes(b"new"),
        "reopen + rescan must rehash /src/b to `new` after crash behind blocked rename hint"
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/b") && new.content_hash() == hash_bytes(b"new")
        )),
        "expected FileAnnounce for /src/b with `new`: {emitted:?}"
    );
}

#[test]
fn master_batch() {
    use arborsync_core::{
        config::LoadedMaster,
        master::Master,
        storage::{CheckoutId, RedbStorage},
    };

    const FILE_COUNT: usize = 64;

    let s = SyncSandbox::new();
    let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let store = RedbStorage::in_memory().unwrap();
    let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store.clone()).unwrap();
    let central = s.central_root();

    for i in 0..FILE_COUNT {
        let rel = format!("src/f{i:02}");
        let body = format!("old-{i:02}");
        s.tree(&central).file(&rel, body.as_bytes());
    }
    m.note_local(LocalEvent::Changed(p("/src"))).unwrap();

    // Perform same-size, same-mtime edits on all 64 files.
    let mut events = Vec::with_capacity(FILE_COUNT);
    for i in 0..FILE_COUNT {
        let f = central.join(format!("src/f{i:02}"));
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
        let body = format!("new-{i:02}");
        fs::write(&f, body.as_bytes()).unwrap();
        filetime::set_file_mtime(&f, orig_mtime).unwrap();
        events.push(LocalEvent::Changed(p(&format!("/src/f{i:02}"))));
    }

    store.reset_write_txn_count();
    let plan = m.plan_local_batch(events).unwrap();
    assert_eq!(
        plan.hash.len(),
        FILE_COUNT,
        "master plan_local_batch must enqueue forced hashes for all 64 same-stat files"
    );
    assert!(
        store.write_txn_count() <= 1,
        "master plan_local_batch of 64 same-stat changed files must batch UNVERIFIED_HASHES into <= 1 write txn, got {}",
        store.write_txn_count()
    );
    assert_eq!(
        store
            .list_unverified_hashes(&CheckoutId::master())
            .unwrap()
            .len(),
        FILE_COUNT,
        "all 64 same-stat files must be durably marked in UNVERIFIED_HASHES before returning plan"
    );

    // Committing the hashed batch must update all 64 rows and clear all markers.
    let dones: Vec<_> = plan
        .hash
        .into_iter()
        .map(|need| {
            m.start_hashed(&need.key);
            need.run()
        })
        .collect();
    let next = m.commit_hashed_batch(dones).unwrap();
    assert!(next.hash.is_empty());
    assert!(
        store
            .list_unverified_hashes(&CheckoutId::master())
            .unwrap()
            .is_empty(),
        "all 64 master unverified markers must be cleared after commit_hashed_batch"
    );
    for i in 0..FILE_COUNT {
        let body = format!("new-{i:02}");
        assert_eq!(
            m.meta(&p(&format!("/src/f{i:02}")))
                .unwrap()
                .unwrap()
                .content_hash(),
            hash_bytes(body.as_bytes())
        );
    }
}

#[test]
fn master_plan_local_batch_error_unwinds_prior_hash_and_retains_unverified_marker() {
    use arborsync_core::{
        config::LoadedMaster,
        master::Master,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let store = RedbStorage::in_memory().unwrap();
    let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store.clone()).unwrap();
    let central = s.central_root();

    s.tree(&central).file("src/x", b"old");
    m.note_local(LocalEvent::Changed(p(P))).unwrap();

    let f = central.join("src/x");
    let orig_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
    fs::write(&f, b"new").unwrap();
    filetime::set_file_mtime(&f, orig_mtime).unwrap();

    // Overlong component (`"z"*300`, depth 3) causes `ENAMETOOLONG` mid-batch
    // AFTER `/src/x` (depth 2) has already been enqueued into the unpublished `HashPlan`.
    let overlong = p(&format!("/src/{}/y", "z".repeat(300)));
    let err = m.plan_local_batch([LocalEvent::Changed(p(P)), LocalEvent::Changed(overlong)]);
    assert!(
        err.is_err(),
        "master batch containing ENAMETOOLONG path must fail: {err:?}"
    );
    assert!(
        store
            .is_hash_unverified(&CheckoutId::master(), &p(P))
            .unwrap(),
        "retire_unpublished_plan must retain durable UNVERIFIED_HASHES marker for /src/x"
    );

    m.rescan().unwrap();
    assert_eq!(
        m.meta(&p(P))
            .unwrap()
            .expect("/src/x indexed after recovery rescan")
            .content_hash(),
        hash_bytes(b"new"),
        "master recovery rescan must observe same-stat `new` content after unpublished plan unwind"
    );
    assert!(
        !store
            .is_hash_unverified(&CheckoutId::master(), &p(P))
            .unwrap(),
        "/src/x unverified marker must clear after verified rescan commit"
    );
}

#[test]
fn slave_batch_64_same_stat_changed_files_uses_single_marker_transaction() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    const FILE_COUNT: usize = 64;

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );

    for i in 0..FILE_COUNT {
        let path = format!("/src/f{i:02}");
        let body = format!("old-{i:02}");
        a.seed_remote_file("src", &path, body.as_bytes());
    }

    // Perform same-size, same-mtime edits on all 64 files.
    let mut events = Vec::with_capacity(FILE_COUNT);
    for i in 0..FILE_COUNT {
        let f = local.join(format!("f{i:02}"));
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
        let body = format!("new-{i:02}");
        fs::write(&f, body.as_bytes()).unwrap();
        filetime::set_file_mtime(&f, orig_mtime).unwrap();
        events.push(LocalEvent::Changed(p(&format!("/src/f{i:02}"))));
    }

    store.reset_write_txn_count();
    let plan = a.plan_local_batch("src", events).unwrap();
    assert_eq!(
        plan.hash.len(),
        FILE_COUNT,
        "slave plan_local_batch must enqueue forced hashes for all 64 same-stat files"
    );
    assert!(
        store.write_txn_count() <= 1,
        "slave plan_local_batch of 64 same-stat changed files must batch UNVERIFIED_HASHES into <= 1 write txn, got {}",
        store.write_txn_count()
    );
    assert_eq!(
        store
            .list_unverified_hashes(&CheckoutId::new("src"))
            .unwrap()
            .len(),
        FILE_COUNT,
        "all 64 same-stat files must be durably marked in UNVERIFIED_HASHES before returning plan"
    );

    // Committing the hashed batch must announce all 64 new contents and clear all markers.
    let dones: Vec<_> = plan
        .hash
        .into_iter()
        .map(|need| {
            a.start_hashed(&need.key);
            need.run()
        })
        .collect();
    let msgs = a.commit_hashed_batch(dones).unwrap();
    assert_eq!(
        msgs.len(),
        FILE_COUNT,
        "expected 64 FileAnnounce messages after committing 64 changed files"
    );
    assert!(
        store
            .list_unverified_hashes(&CheckoutId::new("src"))
            .unwrap()
            .is_empty(),
        "all 64 slave unverified markers must be cleared after commit_hashed_batch"
    );
    for i in 0..FILE_COUNT {
        let body = format!("new-{i:02}");
        assert_eq!(
            a.meta("src", &p(&format!("/src/f{i:02}")))
                .unwrap()
                .unwrap()
                .content_hash(),
            hash_bytes(body.as_bytes())
        );
    }
}

#[test]
fn master_bad_first() {
    use arborsync_core::{
        config::LoadedMaster,
        master::Master,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
    let store = RedbStorage::in_memory().unwrap();
    let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store.clone()).unwrap();
    let central = s.central_root();

    s.tree(&central).file("src/z/x", b"old");
    m.note_local(LocalEvent::Changed(p("/src/z/x"))).unwrap();
    assert_eq!(
        m.meta(&p("/src/z/x"))
            .unwrap()
            .expect("/src/z/x indexed")
            .content_hash(),
        hash_bytes(b"old")
    );

    let f = central.join("src/z/x");
    let orig_mtime =
        filetime::FileTime::from_last_modification_time(&fs::metadata(&f).unwrap());
    fs::write(&f, b"new").unwrap();
    filetime::set_file_mtime(&f, orig_mtime).unwrap();

    // Overlong component (`"a"*300`, lexicographically BEFORE `/src/z/x` at
    // depth 3) fails with `ENAMETOOLONG` BEFORE Stage 3 inspects `/src/z/x`.
    let overlong = p(&format!("/src/{}/y", "a".repeat(300)));
    let err = m.plan_local_batch([
        LocalEvent::Changed(overlong),
        LocalEvent::Changed(p("/src/z/x")),
    ]);
    assert!(
        err.is_err(),
        "batch with leading ENAMETOOLONG path must fail: {err:?}"
    );
    assert!(
        store
            .is_hash_unverified(&CheckoutId::master(), &p("/src/z/x"))
            .unwrap(),
        "Stage 2 must durably mark `/src/z/x` in UNVERIFIED_HASHES before Stage 3 hits ENAMETOOLONG"
    );

    m.rescan().unwrap();
    assert_eq!(
        m.meta(&p("/src/z/x"))
            .unwrap()
            .expect("/src/z/x indexed after rescan")
            .content_hash(),
        hash_bytes(b"new"),
        "rescan after batch error must commit same-stat `new` content"
    );
    assert!(
        !store
            .is_hash_unverified(&CheckoutId::master(), &p("/src/z/x"))
            .unwrap(),
        "/src/z/x unverified marker must clear after verified rescan commit"
    );
}

#[test]
fn master_bad_first_before_rename_retains_rename_verification() {
    use arborsync_core::{
        config::LoadedMaster,
        master::Master,
        storage::{CheckoutId, RedbStorage},
    };

    // Case 1: failing `Changed(overlong)` paired with `Renamed { from: "/src/z/x", to: "/src/z/y" }`
    // with same-stat edit `old -> new` on `/src/z/y`.
    {
        let s = SyncSandbox::new();
        let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
        let store = RedbStorage::in_memory().unwrap();
        let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store.clone()).unwrap();
        let central = s.central_root();

        s.tree(&central).file("src/z/x", b"old");
        s.tree(&central).file("src/z/y", b"old");
        m.note_local(LocalEvent::Changed(p("/src/z"))).unwrap();

        let y = central.join("src/z/y");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&y).unwrap());
        fs::rename(central.join("src/z/x"), &y).unwrap();
        fs::write(&y, b"new").unwrap();
        filetime::set_file_mtime(&y, orig_mtime).unwrap();

        let overlong = p(&format!("/src/{}/y", "a".repeat(300)));
        let err = m.plan_local_batch([
            LocalEvent::Changed(overlong),
            LocalEvent::Renamed {
                from: p("/src/z/x"),
                to: p("/src/z/y"),
            },
        ]);
        assert!(
            err.is_err(),
            "batch with failing ENAMETOOLONG Changed must fail: {err:?}"
        );
        assert!(
            store
                .is_hash_unverified(&CheckoutId::master(), &p("/src/z/y"))
                .unwrap(),
            "destination `/src/z/y` must remain durably marked unverified on batch error"
        );

        m.rescan().unwrap();
        assert_eq!(
            m.meta(&p("/src/z/y"))
                .unwrap()
                .expect("/src/z/y indexed after rescan")
                .content_hash(),
            hash_bytes(b"new"),
            "rescan must commit same-stat `new` content at rename destination `/src/z/y`"
        );
        assert_eq!(m.meta(&p("/src/z/x")).unwrap(), None);
        assert!(
            store
                .list_unverified_hashes(&CheckoutId::master())
                .unwrap()
                .is_empty()
        );
    }

    // Case 2: failing leading `Renamed { from: overlong, to: "/src/a/y2" }` BEFORE
    // directory `Renamed { from: "/src/z/a", to: "/src/z/b" }` with same-stat edit on
    // `/src/z/b/file`, so Stage 3 fails before the second rename is ever inspected.
    {
        let s = SyncSandbox::new();
        let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
        let store = RedbStorage::in_memory().unwrap();
        let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store.clone()).unwrap();
        let central = s.central_root();

        s.tree(&central).file("src/z/a/file", b"old");
        s.tree(&central).file("src/z/b/file", b"old");
        m.note_local(LocalEvent::Changed(p("/src/z"))).unwrap();

        let dst_file = central.join("src/z/b/file");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&dst_file).unwrap());
        fs::remove_dir_all(central.join("src/z/b")).unwrap();
        fs::rename(central.join("src/z/a"), central.join("src/z/b")).unwrap();
        fs::write(&dst_file, b"new").unwrap();
        filetime::set_file_mtime(&dst_file, orig_mtime).unwrap();

        let overlong = p(&format!("/src/{}/y", "a".repeat(300)));
        let err = m.plan_local_batch([
            LocalEvent::Renamed {
                from: overlong,
                to: p("/src/a/y2"),
            },
            LocalEvent::Renamed {
                from: p("/src/z/a"),
                to: p("/src/z/b"),
            },
        ]);
        assert!(
            err.is_err(),
            "batch with leading ENAMETOOLONG rename must fail before inspecting second rename: {err:?}"
        );
        assert!(
            store
                .is_hash_unverified(&CheckoutId::master(), &p("/src/z/b/file"))
                .unwrap(),
            "Stage 2 must durably mark `/src/z/b/file` before Stage 3 fails on leading rename"
        );

        m.rescan().unwrap();
        assert_eq!(
            m.meta(&p("/src/z/b/file"))
                .unwrap()
                .expect("/src/z/b/file indexed after rescan")
                .content_hash(),
            hash_bytes(b"new"),
            "rescan must commit same-stat `new` content at `/src/z/b/file`"
        );
        assert_eq!(m.meta(&p("/src/z/a")).unwrap(), None);
        assert!(
            store
                .list_unverified_hashes(&CheckoutId::master())
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn slave_unpublished_delete() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    a.seed_remote_file("src", P, b"old");
    let local = a.local("src");
    let x = local.join("x");
    let orig_mtime = filetime::FileTime::from_last_modification_time(&fs::metadata(&x).unwrap());
    fs::remove_file(&x).unwrap();

    // Overlong component (depth 3) causes `ENAMETOOLONG` AFTER `/src/x`
    // (depth 2) has already registered a provisional `Delete` claim.
    let overlong = p(&format!("/src/{}/y", "z".repeat(300)));
    let err = a.plan_local_batch(
        "src",
        [LocalEvent::Removed(p(P)), LocalEvent::Changed(overlong)],
    );
    assert!(
        err.is_err(),
        "batch with trailing ENAMETOOLONG path must fail: {err:?}"
    );

    fs::write(&x, b"new").unwrap();
    filetime::set_file_mtime(&x, orig_mtime).unwrap();

    let announced = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let rescanned = a.rescan("src").unwrap();
    assert_eq!(
        a.meta("src", &p(P))
            .unwrap()
            .expect("/src/x indexed after rollback + note_local + rescan")
            .content_hash(),
        hash_bytes(b"new"),
        "unpublished Delete claim must roll back so recreated /src/x indexes `new`"
    );
    assert!(
        announced
            .iter()
            .chain(rescanned.iter())
            .any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p(P) && new.content_hash() == hash_bytes(b"new")
            )),
        "expected FileAnnounce for /src/x with `new`, got announced={announced:?} rescanned={rescanned:?}"
    );
}

#[test]
fn slave_unpublished_rename() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    a.seed_remote_file("src", "/src/x", b"old");
    let local = a.local("src");
    let x = local.join("x");
    let y = local.join("y");
    let orig_mtime = filetime::FileTime::from_last_modification_time(&fs::metadata(&x).unwrap());
    fs::rename(&x, &y).unwrap();
    fs::write(&y, b"new").unwrap();
    filetime::set_file_mtime(&y, orig_mtime).unwrap();

    // Overlong component causes `ENAMETOOLONG` AFTER `Renamed(x -> y)`
    // has already registered a provisional `Rename` claim in `drain_rename_hints`.
    let overlong = p(&format!("/src/{}/y", "z".repeat(300)));
    let err = a.plan_local_batch(
        "src",
        [
            LocalEvent::Renamed {
                from: p("/src/x"),
                to: p("/src/y"),
            },
            LocalEvent::Changed(overlong),
        ],
    );
    assert!(
        err.is_err(),
        "batch with trailing ENAMETOOLONG path after rename must fail: {err:?}"
    );

    let announced = a.note_local("src", LocalEvent::Changed(p("/src/y"))).unwrap();
    let rescanned = a.rescan("src").unwrap();
    assert_eq!(
        a.meta("src", &p("/src/y"))
            .unwrap()
            .expect("/src/y indexed after rollback + note_local + rescan")
            .content_hash(),
        hash_bytes(b"new"),
        "unpublished Rename claim must roll back so /src/y commits same-stat `new`"
    );
    assert!(
        announced
            .iter()
            .chain(rescanned.iter())
            .any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/y") && new.content_hash() == hash_bytes(b"new")
            )),
        "expected FileAnnounce for /src/y with `new`, got announced={announced:?} rescanned={rescanned:?}"
    );
}

#[test]
fn slave_unpublished_announce_releases_claim_on_batch_error() {
    use std::os::unix::fs::symlink;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    a.seed_remote_file("src", "/src/b_absent", b"gone");
    let local = a.local("src");

    // `/src/a_link` stages a synchronous symlink Announce; `/src/b_absent`
    // flushes staged rows via `commit_staged_tracking` (promoting `/src/a_link`
    // to a live `ClaimOp::Announce`); then an overlong depth-3 path hits ENAMETOOLONG.
    symlink("target1", local.join("a_link")).unwrap();
    fs::remove_file(local.join("b_absent")).unwrap();
    let overlong = p(&format!("/src/{}/y", "z".repeat(300)));

    let err = a.plan_local_batch(
        "src",
        [
            LocalEvent::Changed(p("/src/a_link")),
            LocalEvent::Removed(p("/src/b_absent")),
            LocalEvent::Changed(overlong),
        ],
    );
    assert!(
        err.is_err(),
        "batch with trailing ENAMETOOLONG after flushed Announce must fail: {err:?}"
    );

    fs::remove_file(local.join("a_link")).unwrap();
    symlink("target2", local.join("a_link")).unwrap();

    let emitted = a
        .note_local("src", LocalEvent::Changed(p("/src/a_link")))
        .unwrap();
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/a_link")
                    && new.is_symlink()
                    && new.content_hash() == hash_bytes(b"target2")
        )),
        "released Announce claim must allow immediate re-announce of retargeted symlink: {emitted:?}"
    );
    let indexed = a
        .meta("src", &p("/src/a_link"))
        .unwrap()
        .expect("/src/a_link indexed");
    assert!(indexed.is_symlink());
    assert_eq!(indexed.content_hash(), hash_bytes(b"target2"));
}

#[test]
fn slave_bad_first_retains_later_forced_event_and_rename_hints() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    // Case 1: Leading ENAMETOOLONG dirty path BEFORE same-stat `/src/z/x`
    // and a `Renamed` hint in the same `plan_local_batch`.
    {
        let s = SyncSandbox::new();
        let local = s.add_checkout("dev-alice", "src");
        let store = RedbStorage::in_memory().unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        a.seed_remote_file("src", "/src/z/x", b"old");
        a.seed_remote_file("src", "/src/r1", b"r1v");

        let zx = local.join("z/x");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&zx).unwrap());
        fs::write(&zx, b"new").unwrap();
        filetime::set_file_mtime(&zx, orig_mtime).unwrap();

        let r1 = local.join("r1");
        let r2 = local.join("r2");
        let r_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&r1).unwrap());
        fs::rename(&r1, &r2).unwrap();
        fs::write(&r2, b"r2n").unwrap();
        filetime::set_file_mtime(&r2, r_mtime).unwrap();

        let overlong = p(&format!("/src/{}/y", "a".repeat(300)));
        let err = a.plan_local_batch(
            "src",
            [
                LocalEvent::Changed(overlong),
                LocalEvent::Changed(p("/src/z/x")),
                LocalEvent::Renamed {
                    from: p("/src/r1"),
                    to: p("/src/r2"),
                },
            ],
        );
        assert!(
            err.is_err(),
            "batch with leading ENAMETOOLONG must fail: {err:?}"
        );
        assert!(
            store
                .is_hash_unverified(&CheckoutId::new("src"), &p("/src/z/x"))
                .unwrap(),
            "Stage 2 must durably mark /src/z/x before Stage 3 hits ENAMETOOLONG"
        );

        a.rescan("src").unwrap();
        assert_eq!(
            a.meta("src", &p("/src/z/x"))
                .unwrap()
                .expect("/src/z/x indexed after rescan")
                .content_hash(),
            hash_bytes(b"new"),
            "rescan must commit same-stat `new` content for /src/z/x"
        );
        assert_eq!(
            a.meta("src", &p("/src/r2"))
                .unwrap()
                .expect("/src/r2 indexed after rescan")
                .content_hash(),
            hash_bytes(b"r2n"),
            "rescan must commit same-stat `r2n` content for /src/r2"
        );
    }

    // Case 2: Leading ELOOP `Renamed` hint BEFORE a second valid `Renamed` hint
    // and same-stat `Changed("/src/z/x")`: `drain_rename_hints` must preserve
    // the remaining unprocessed rename hint instead of dropping it, and Stage 2
    // must durably mark `/src/z/x` before `drain_rename_hints` fails.
    {
        let s = SyncSandbox::new();
        let local = s.add_checkout("dev-alice", "src");
        let store = RedbStorage::in_memory().unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        a.seed_remote_file("src", "/src/z/x", b"old");
        a.seed_remote_file("src", "/src/r1", b"keep-rename");

        let zx = local.join("z/x");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&zx).unwrap());
        fs::write(&zx, b"new").unwrap();
        filetime::set_file_mtime(&zx, orig_mtime).unwrap();
        fs::rename(local.join("r1"), local.join("r2")).unwrap();

        let overlong = p(&format!("/src/{}/y", "a".repeat(300)));
        let err = a.plan_local_batch(
            "src",
            [
                LocalEvent::Renamed {
                    from: overlong,
                    to: p("/src/a/y2"),
                },
                LocalEvent::Renamed {
                    from: p("/src/r1"),
                    to: p("/src/r2"),
                },
                LocalEvent::Changed(p("/src/z/x")),
            ],
        );
        assert!(
            err.is_err(),
            "batch with leading ENAMETOOLONG rename must fail: {err:?}"
        );
        assert!(
            store
                .is_hash_unverified(&CheckoutId::new("src"), &p("/src/z/x"))
                .unwrap(),
            "Stage 2 must durably mark /src/z/x before leading rename hits ENAMETOOLONG"
        );

        // Empty local batch pumps preserved queues without adding new events.
        let pumped = a.note_local_batch("src", std::iter::empty()).unwrap();
        assert!(
            pumped.iter().any(|m| matches!(
                m,
                ProtocolMessage::Rename { from, to, .. }
                    if from == &p("/src/r1") && to == &p("/src/r2")
            )),
            "preserved unprocessed RenameHint must emit Rename on next pump: {pumped:?}"
        );
        assert_eq!(
            a.meta("src", &p("/src/z/x"))
                .unwrap()
                .expect("/src/z/x indexed after recovery pump")
                .content_hash(),
            hash_bytes(b"new"),
            "preserved /src/z/x forced edit must commit `new`"
        );
    }
}

#[test]
fn blocked_subtree_rename_and_dirty_do_not_rescan_on_repeated_pumps() {
    use arborsync_core::storage::RedbStorage;

    const FILE_COUNT: usize = 50;
    const INTERVENING_PUMPS: usize = 20;

    // Part 1: Blocked dirty subtree `/src/big_moved` behind an in-flight Rename claim.
    {
        let s = SyncSandbox::new();
        let local = s.add_checkout("dev-alice", "src");
        let store = RedbStorage::in_memory().unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        a.seed_remote_dir("src", "/src/big");
        for i in 0..FILE_COUNT {
            let path = format!("/src/big/f{i:02}");
            let body = format!("file-{i:02}");
            a.seed_remote_file("src", &path, body.as_bytes());
        }
        a.seed_remote_file("src", "/src/other", b"v0");

        fs::rename(local.join("big"), local.join("big_moved")).unwrap();
        let emitted = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/big"),
                    to: p("/src/big_moved"),
                },
            )
            .unwrap();
        assert!(
            matches!(
                &emitted[..],
                [ProtocolMessage::Rename { from, to, .. }]
                    if from == &p("/src/big") && to == &p("/src/big_moved")
            ),
            "expected in-flight Rename for /src/big -> /src/big_moved, got {emitted:?}"
        );

        // Reset counters while `/src/big_moved` sits in `outbound.dirty` with
        // `DurableCoverage::Subtree` behind the unacknowledged `Rename` claim.
        store.reset_range_meta_calls();
        store.reset_write_txn_count();

        for i in 0..INTERVENING_PUMPS {
            let body = format!("edit-{i:02}");
            fs::write(local.join("other"), body.as_bytes()).unwrap();
            let msgs = a
                .note_local("src", LocalEvent::Changed(p("/src/other")))
                .unwrap();
            let (tid, node) = match &msgs[..] {
                [ProtocolMessage::FileAnnounce { transfer_id, path, new, .. }]
                    if path == &p("/src/other") =>
                {
                    (*transfer_id, file_node(new))
                }
                other => panic!("expected FileAnnounce for /src/other, got {other:?}"),
            };
            a.send(cas_accept(tid, "src", "/src/other", Some(node)));
        }

        assert_eq!(
            store.range_meta_calls(),
            0,
            "blocked dirty subtree with DurableCoverage::Subtree must perform 0 range_meta scans across {INTERVENING_PUMPS} intervening edits"
        );
    }

    // Part 2: Blocked `RenameHint` for a 50-file directory across 20 intervening pumps.
    {
        let s = SyncSandbox::new();
        let local = s.add_checkout("dev-alice", "src");
        let store = RedbStorage::in_memory().unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        a.seed_remote_dir("src", "/src/dir2");
        for i in 0..FILE_COUNT {
            let path = format!("/src/dir2/f{i:02}");
            let body = format!("dir2-file-{i:02}");
            a.seed_remote_file("src", &path, body.as_bytes());
        }
        a.seed_remote_file("src", "/src/other", b"v0");

        // Hold an in-flight `FileAnnounce` on `/src/dir2/f00` so a subtree
        // `RenameHint` on `/src/dir2` stays blocked.
        fs::write(local.join("dir2/f00"), b"dir2-edited").unwrap();
        let blocker = a
            .note_local("src", LocalEvent::Changed(p("/src/dir2/f00")))
            .unwrap();
        assert!(
            matches!(
                &blocker[..],
                [ProtocolMessage::FileAnnounce { path, .. }] if path == &p("/src/dir2/f00")
            ),
            "expected in-flight FileAnnounce on /src/dir2/f00, got {blocker:?}"
        );

        fs::rename(local.join("dir2"), local.join("dir2_moved")).unwrap();

        // First pump (initial ingestion): Stage 2 persists once (<= 2 range_meta calls).
        store.reset_range_meta_calls();
        let plan = a
            .plan_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/dir2"),
                    to: p("/src/dir2_moved"),
                },
            )
            .unwrap();
        assert!(
            plan.send.is_empty() && plan.hash.is_empty(),
            "rename of blocked directory must defer as a blocked RenameHint: {plan:?}"
        );
        assert!(
            store.range_meta_calls() <= 2,
            "initial blocked RenameHint ingestion should scan endpoints at most once, got {}",
            store.range_meta_calls()
        );

        // Subsequent 20 intervening edits (40 pumps) must perform ZERO additional range_meta scans.
        store.reset_range_meta_calls();
        for i in 0..INTERVENING_PUMPS {
            let body = format!("other-edit-{i:02}");
            fs::write(local.join("other"), body.as_bytes()).unwrap();
            let msgs = a
                .note_local("src", LocalEvent::Changed(p("/src/other")))
                .unwrap();
            let (tid, node) = match &msgs[..] {
                [ProtocolMessage::FileAnnounce { transfer_id, path, new, .. }]
                    if path == &p("/src/other") =>
                {
                    (*transfer_id, file_node(new))
                }
                other => panic!("expected FileAnnounce for /src/other, got {other:?}"),
            };
            a.send(cas_accept(tid, "src", "/src/other", Some(node)));
        }

        assert_eq!(
            store.range_meta_calls(),
            0,
            "persisted blocked RenameHint must perform 0 additional range_meta scans across {INTERVENING_PUMPS} intervening edits"
        );
    }
}

#[test]
fn duplicate_rename_hints_deduplicate_subtree_scans_on_slave_and_master() {
    use arborsync_core::config::LoadedMaster;
    use arborsync_core::master::Master;
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    const DUPLICATE_HINTS: usize = 64;

    let build_events = || {
        let mut events = Vec::with_capacity(DUPLICATE_HINTS + 2);
        for _ in 0..DUPLICATE_HINTS {
            events.push(LocalEvent::Renamed {
                from: p("/src/a"),
                to: p("/src/b"),
            });
        }
        events.push(LocalEvent::Renamed {
            from: p("/src/a/sub"),
            to: p("/src/b/sub"),
        });
        events.push(LocalEvent::Renamed {
            from: p("/src/a/sub"),
            to: p("/src/b/sub"),
        });
        events
    };

    // Part 1: Slave with `/src/a` blocked by an in-flight FileAnnounce on `/src/a/f00`.
    {
        let s = SyncSandbox::new();
        let local = s.add_checkout("dev-alice", "src");
        let store = RedbStorage::in_memory().unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        a.seed_remote_dir("src", "/src/a");
        a.seed_remote_dir("src", "/src/a/sub");
        for i in 0..15 {
            a.seed_remote_file("src", &format!("/src/a/f{i:02}"), format!("body-{i:02}").as_bytes());
        }
        for i in 0..5 {
            a.seed_remote_file(
                "src",
                &format!("/src/a/sub/s{i:02}"),
                format!("sub-{i:02}").as_bytes(),
            );
        }
        a.seed_remote_file("src", "/src/other", b"v0");

        // Block `/src/a` with an in-flight announce on `/src/a/f00`.
        fs::write(local.join("a/f00"), b"edited-f00").unwrap();
        let blocker = a
            .note_local("src", LocalEvent::Changed(p("/src/a/f00")))
            .unwrap();
        assert!(matches!(
            &blocker[..],
            [ProtocolMessage::FileAnnounce { path, .. }] if path == &p("/src/a/f00")
        ));

        fs::rename(local.join("a"), local.join("b")).unwrap();

        store.reset_range_meta_calls();
        store.reset_write_txn_count();
        let plan = a.plan_local_batch("src", build_events()).unwrap();
        assert!(
            plan.send.is_empty() && plan.hash.is_empty(),
            "blocked duplicate rename batch must defer without emitting: {plan:?}"
        );
        assert!(
            store.range_meta_calls() <= 2,
            "Slave duplicate + nested rename hints must deduplicate to <= 2 range_meta calls, got {}",
            store.range_meta_calls()
        );
        assert!(
            store.write_txn_count() <= 1,
            "Slave Stage 2 must commit all marks in at most 1 write txn, got {}",
            store.write_txn_count()
        );

        let ck = CheckoutId::new("src");
        for i in 0..15 {
            assert!(
                store
                    .is_hash_unverified(&ck, &p(&format!("/src/a/f{i:02}")))
                    .unwrap(),
                "/src/a/f{i:02} must be durably marked unverified"
            );
        }
        for i in 0..5 {
            assert!(
                store
                    .is_hash_unverified(&ck, &p(&format!("/src/a/sub/s{i:02}")))
                    .unwrap(),
                "/src/a/sub/s{i:02} must be durably marked unverified"
            );
        }

        // Subsequent unrelated edit must not rescan the persisted blocked hints.
        store.reset_range_meta_calls();
        fs::write(local.join("other"), b"v1").unwrap();
        let _ = a
            .note_local("src", LocalEvent::Changed(p("/src/other")))
            .unwrap();
        assert_eq!(
            store.range_meta_calls(),
            0,
            "persisted blocked duplicate + nested RenameHints must perform 0 additional range_meta scans"
        );
    }

    // Part 2: Master ingesting 64 identical + nested rename hints in one batch.
    {
        let s = SyncSandbox::new();
        let cfg_path = s.write_master_config(vec![slave_acl("dev-alice", ALICE, &["/src"])]);
        let store = RedbStorage::in_memory().unwrap();
        let mut m = Master::open(LoadedMaster::load(&cfg_path).unwrap(), store.clone()).unwrap();
        let central = s.central_root();

        for i in 0..15 {
            s.tree(&central)
                .file(&format!("src/a/f{i:02}"), format!("body-{i:02}").as_bytes());
        }
        for i in 0..5 {
            s.tree(&central).file(
                &format!("src/a/sub/s{i:02}"),
                format!("sub-{i:02}").as_bytes(),
            );
        }
        m.note_local(LocalEvent::Changed(p("/src/a"))).unwrap();

        fs::rename(central.join("src/a"), central.join("src/b")).unwrap();

        store.reset_range_meta_calls();
        let plan = m.plan_local_batch(build_events()).unwrap();
        assert!(
            store.range_meta_calls() <= 2,
            "Master duplicate + nested rename hints must deduplicate to <= 2 range_meta calls, got {}",
            store.range_meta_calls()
        );
        assert!(
            !plan.hash.is_empty(),
            "Master rename batch should enqueue forced verification hashes for moved files"
        );

        let dones: Vec<_> = plan
            .hash
            .into_iter()
            .map(|need| {
                m.start_hashed(&need.key);
                need.run()
            })
            .collect();
        let follow = m.commit_hashed_batch(dones).unwrap();
        assert!(follow.hash.is_empty());
        assert!(store.get_meta(&CheckoutId::master(), &p("/src/a")).unwrap().is_none());
        assert!(store.get_meta(&CheckoutId::master(), &p("/src/b/f00")).unwrap().is_some());
        assert!(store.get_meta(&CheckoutId::master(), &p("/src/b/sub/s04")).unwrap().is_some());
        assert!(
            store
                .list_unverified_hashes(&CheckoutId::master())
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn failed_batch_preserves_delete_for_retry_without_recreate() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", P, b"old");
    let local = a.local("src");
    fs::remove_file(local.join("x")).unwrap();

    // Overlong depth-3 path causes `ENAMETOOLONG` AFTER `/src/x` (depth 2) has
    // already planned a provisional `Delete` claim and queued `DeferredIndexOp::Delete`.
    let overlong = p(&format!("/src/{}/y", "z".repeat(300)));
    let err = a.plan_local_batch(
        "src",
        [LocalEvent::Removed(p(P)), LocalEvent::Changed(overlong)],
    );
    assert!(
        err.is_err(),
        "batch with trailing ENAMETOOLONG path must fail: {err:?}"
    );
    assert_eq!(
        a.meta("src", &p(P)).unwrap().as_ref(),
        Some(&old),
        "failed batch must leave redb META unmutated when DeferredIndexOp::Delete rolls back"
    );

    // Without recreating `/src/x`, retry `Removed("/src/x")` + `rescan`.
    let retried = a.note_local("src", LocalEvent::Removed(p(P))).unwrap();
    let rescanned = a.rescan("src").unwrap();
    assert!(
        retried
            .iter()
            .chain(rescanned.iter())
            .any(|m| matches!(
                m,
                ProtocolMessage::Delete { path, basis, .. }
                    if path == &p(P) && *basis == file_node(&old)
            )),
        "retry without recreate must emit Delete for /src/x: retried={retried:?} rescanned={rescanned:?}"
    );
    assert!(
        a.meta("src", &p(P)).unwrap().is_none(),
        "/src/x must be absent from META after Delete commits"
    );

    // Belt-and-suspenders: even when META is already cleared (e.g. offline rescan)
    // while LAST_SYNCED still holds `basis`, steady `Removed` still emits `Delete`.
    let old_b = a.seed_remote_file("src", "/src/b", b"old-b");
    fs::remove_file(local.join("b")).unwrap();
    let _ = a.rescan("src").unwrap();
    assert!(a.meta("src", &p("/src/b")).unwrap().is_none());
    let emitted_b = a.note_local("src", LocalEvent::Removed(p("/src/b"))).unwrap();
    assert!(
        emitted_b.iter().any(|m| matches!(
            m,
            ProtocolMessage::Delete { path, basis, .. }
                if path == &p("/src/b") && *basis == file_node(&old_b)
        )),
        "belt-and-suspenders Delete must emit from LAST_SYNCED even when META is None: {emitted_b:?}"
    );
}

#[test]
fn failed_batch_preserves_rename_for_retry_without_recreate() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let old = a.seed_remote_file("src", "/src/x", b"old");
    let local = a.local("src");
    fs::rename(local.join("x"), local.join("y")).unwrap();

    // Overlong depth-3 path causes `ENAMETOOLONG` AFTER `Renamed(x -> y)`
    // has recorded its provisional `Rename` claim and queued `DeferredIndexOp::Rename`.
    let overlong = p(&format!("/src/{}/y", "z".repeat(300)));
    let err = a.plan_local_batch(
        "src",
        [
            LocalEvent::Renamed {
                from: p("/src/x"),
                to: p("/src/y"),
            },
            LocalEvent::Changed(overlong),
        ],
    );
    assert!(
        err.is_err(),
        "batch with trailing ENAMETOOLONG path after rename must fail: {err:?}"
    );
    assert_eq!(
        a.meta("src", &p("/src/x")).unwrap().as_ref(),
        Some(&old),
        "failed batch must leave /src/x unmutated in redb META"
    );
    assert!(
        a.meta("src", &p("/src/y")).unwrap().is_none(),
        "failed batch must not move /src/y into redb META"
    );

    // Without recreating `/src/x` or modifying `/src/y`, retry `Renamed`.
    let retried = a
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/x"),
                to: p("/src/y"),
            },
        )
        .unwrap();
    let rescanned = a.rescan("src").unwrap();
    assert!(
        retried
            .iter()
            .chain(rescanned.iter())
            .any(|m| matches!(
                m,
                ProtocolMessage::Rename { from, to, from_basis, .. }
                    if from == &p("/src/x") && to == &p("/src/y") && *from_basis == file_node(&old)
            )),
        "retry without recreate must emit Rename(/src/x -> /src/y): retried={retried:?} rescanned={rescanned:?}"
    );
    assert!(a.meta("src", &p("/src/x")).unwrap().is_none());
    assert!(a.meta("src", &p("/src/y")).unwrap().is_some());
}

#[test]
fn finish_crawl_two_checkouts_error_rolls_back_first_checkout_announce_claim() {
    use arborsync_core::storage::RedbStorage;

    let s = SyncSandbox::new();
    let local1 = s.add_checkout("dev-alice", "ck1");
    let local2 = s.add_checkout("dev-alice", "ck2");
    let store = RedbStorage::in_memory().unwrap();
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("ck1", "/src", &local1), ("ck2", "/docs", &local2)],
        store,
        MemoryContent::new(),
    );

    // Create `/src/f` (`v1`) in `ck1` and queue rescans for both checkouts.
    fs::write(local1.join("f"), b"v1").unwrap();
    a.request_rescan("ck1").unwrap();
    a.request_rescan("ck2").unwrap();

    // Replace `ck2`'s root directory with a regular file so `step_rescan_into`
    // fails with ENOTDIR (works even as root) AFTER `ck1` has already hashed
    // `/src/f` (`v1`) and registered an unpublished `Announce` claim.
    let saved_ck2 = local2.with_extension("saved");
    fs::rename(&local2, &saved_ck2).unwrap();
    fs::write(&local2, b"not-a-directory").unwrap();

    let err = a.finish_crawl();
    assert!(
        err.is_err(),
        "finish_crawl must fail when checkout ck2 root is NotADirectory: {err:?}"
    );

    // Restore `ck2` directory, edit `/src/f` in `ck1` to `v2`, and verify
    // `ck1`'s unpublished `Announce` claim was rolled back (not leaked).
    fs::remove_file(&local2).unwrap();
    fs::rename(&saved_ck2, &local2).unwrap();

    fs::write(local1.join("f"), b"v2").unwrap();
    let emitted = a.note_local("ck1", LocalEvent::Changed(p("/src/f"))).unwrap();
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { checkout_id, path, new, .. }
                if checkout_id == "ck1"
                    && path == &p("/src/f")
                    && new.content_hash() == hash_bytes(b"v2")
        )),
        "rolled-back ck1 Announce claim must allow immediate FileAnnounce for `v2`: {emitted:?}"
    );
    assert_eq!(
        a.meta("ck1", &p("/src/f"))
            .unwrap()
            .expect("/src/f indexed in ck1")
            .content_hash(),
        hash_bytes(b"v2"),
        "ck1 index must reflect `v2` after rollback + note_local"
    );
}

#[test]
fn note_local_batch_drain_error_rolls_back_earlier_claims_and_deferred_deletes() {
    use std::os::unix::fs::symlink;

    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );

    let old_x = a.seed_remote_file("src", "/src/x", b"old");
    a.seed_remote_dir("src", "/src/dir");
    a.seed_remote_file("src", "/src/dir/f", b"f-unchanged");

    // Seed an off-actor `HashNeed` for `/src/dir/f` in `pending_hash` holding a
    // `Hashing` claim on `/src/dir/f`. Because `/src/dir/f` is unchanged on disk,
    // draining it releases its `Hashing` claim without acquiring an `Announce`
    // claim, unblocking the queued `RenameHint` on `/src/dir` inside `drain_planned_batch`.
    store
        .mark_hash_unverified(&CheckoutId::new("src"), &p("/src/dir/f"))
        .unwrap();
    a.request_rescan("src").unwrap();
    for msg in a.crawl_step().unwrap() {
        if let ProtocolMessage::FileAnnounce {
            transfer_id,
            checkout_id,
            path,
            new,
            ..
        } = msg
        {
            a.send(cas_accept(
                transfer_id,
                &checkout_id,
                path.as_str(),
                Some(file_node(&new)),
            ));
        }
    }

    fs::remove_file(local.join("x")).unwrap();
    symlink("target1", local.join("y")).unwrap();
    let overlong_dest = p(&format!("/src/{}/loop", "z".repeat(300)));

    // `plan_local_batch_owned` SUCCEEDS:
    // - `Renamed(/src/dir -> overlong_dest)` is blocked by `/src/dir/f`'s `Hashing` claim;
    // - `/src/x` registers a provisional `Delete` claim + `DeferredIndexOp::Delete`;
    // - `/src/y` registers a provisional synchronous symlink `Announce` claim.
    // Then `drain_planned_batch` drains `/src/dir/f`, unblocks `Renamed(/src/dir -> overlong_dest)`,
    // and hits ENAMETOOLONG on `overlong_dest`, rolling back the entire outer `PlannedBatch`.
    let err = a.note_local_batch(
        "src",
        [
            LocalEvent::Removed(p("/src/x")),
            LocalEvent::Changed(p("/src/y")),
            LocalEvent::Renamed {
                from: p("/src/dir"),
                to: overlong_dest,
            },
        ],
    );
    assert!(
        err.is_err(),
        "drain-phase ENAMETOOLONG must fail note_local_batch: {err:?}"
    );
    assert_eq!(
        a.meta("src", &p("/src/x")).unwrap().as_ref(),
        Some(&old_x),
        "drain-phase rollback must leave /src/x unmutated in redb META"
    );

    // Retarget `/src/y` to `target2` and retry both events.
    fs::remove_file(local.join("y")).unwrap();
    symlink("target2", local.join("y")).unwrap();

    let emitted = a
        .note_local_batch(
            "src",
            [
                LocalEvent::Removed(p("/src/x")),
                LocalEvent::Changed(p("/src/y")),
            ],
        )
        .unwrap();
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::Delete { path, basis, .. }
                if path == &p("/src/x") && *basis == file_node(&old_x)
        )),
        "rolled-back deferred delete must emit Delete for /src/x on retry: {emitted:?}"
    );
    assert!(
        a.meta("src", &p("/src/x")).unwrap().is_none(),
        "/src/x must be absent from META after retry commits"
    );
    assert!(
        emitted.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/y")
                    && new.is_symlink()
                    && new.content_hash() == hash_bytes(b"target2")
        )),
        "rolled-back Announce claim must allow immediate FileAnnounce for retargeted /src/y: {emitted:?}"
    );
}

fn deliver_slave_msgs_to_master(
    m: &mut TestMaster,
    peer: [u8; 32],
    a: &mut TestSlave,
    initial: Vec<ProtocolMessage>,
) -> Vec<TransferResult> {
    let mut queue = std::collections::VecDeque::from(initial);
    let mut results = Vec::new();
    while let Some(msg) = queue.pop_front() {
        match m.handle(peer, msg).unwrap() {
            arborsync_core::master::Reply::Send(reply) => {
                if let ProtocolMessage::TransferResult(ref tr) = reply {
                    results.push(tr.clone());
                }
                for next in a.send_and_drain(reply) {
                    queue.push_back(next);
                }
            }
            arborsync_core::master::Reply::SendMany(replies) => {
                for reply in replies {
                    if let ProtocolMessage::TransferResult(ref tr) = reply {
                        results.push(tr.clone());
                    }
                    for next in a.send_and_drain(reply) {
                        queue.push_back(next);
                    }
                }
            }
            arborsync_core::master::Reply::Quiet | arborsync_core::master::Reply::Hangup { .. } => {
            }
            arborsync_core::master::Reply::Bulk(xfer) => {
                if let arborsync_core::slave::Reply::Send(msgs) =
                    a.apply_bulk(xfer.header, &xfer.body).unwrap()
                {
                    for next in msgs {
                        queue.push_back(next);
                    }
                    for next in a.drain_hashes().unwrap() {
                        queue.push_back(next);
                    }
                }
            }
        }
    }
    results
}

fn sync_dir_and_child_from_master(
    m: &mut TestMaster,
    peer: [u8; 32],
    a: &mut TestSlave,
    ck_name: &str,
    dir: &str,
    child: &str,
    bytes: &[u8],
) {
    let d_meta = m.seed_dir(peer, ck_name, dir);
    let x_meta = m.seed_file(peer, ck_name, child, bytes);
    a.offer(bytes);
    let _ = a.send(announce(ck_name, dir, d_meta, None));
    let _ = a.send(announce(ck_name, child, x_meta, None));
}

#[test]
fn finish_crawl_two_checkouts_error_preserves_first_checkout_meta_and_delete() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let local1 = s.add_checkout("dev-alice", "ck1");
    let local2 = s.add_checkout("dev-alice", "ck2");
    let store = RedbStorage::in_memory().unwrap();
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("ck1", "/src", &local1), ("ck2", "/docs", &local2)],
        store.clone(),
        MemoryContent::new(),
    );

    let old_f = a.seed_remote_file("ck1", "/src/f", b"indexed-v1");
    // Queue a pending hash for `/src/f` in `ck1` and rescans for both checkouts.
    store
        .mark_hash_unverified(&CheckoutId::new("ck1"), &p("/src/f"))
        .unwrap();
    a.request_rescan("ck1").unwrap();
    a.request_rescan("ck2").unwrap();
    let _ = a.crawl_step().unwrap();

    // Remove `/src/f` before hashing completes and break `ck2` with ENOTDIR.
    fs::remove_file(local1.join("f")).unwrap();
    let saved_ck2 = local2.with_extension("saved");
    fs::rename(&local2, &saved_ck2).unwrap();
    fs::write(&local2, b"not-a-directory").unwrap();

    let err = a.finish_crawl();
    assert!(
        err.is_err(),
        "finish_crawl must fail when checkout ck2 root is ENOTDIR: {err:?}"
    );
    assert_eq!(
        a.meta("ck1", &p("/src/f")).unwrap().as_ref(),
        Some(&old_f),
        "failed finish_crawl must NOT prematurely commit ck1 deferred delete to META"
    );
    assert!(
        a.crawl_pending(),
        "rolled-back finished rescan for ck1 must remain re-queued"
    );

    // Repair `ck2`, re-request `ck2` rescan, and finish crawl -> must emit Delete for `/src/f`.
    fs::remove_file(&local2).unwrap();
    fs::rename(&saved_ck2, &local2).unwrap();
    a.request_rescan("ck2").unwrap();
    let emitted = a.finish_crawl().unwrap();
    assert!(
        emitted.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::Delete { checkout_id, path, basis, .. }
                if checkout_id == "ck1"
                    && path == &p("/src/f")
                    && *basis == file_node(&old_f)
        )),
        "finish_crawl after repairing ck2 must emit Delete for /src/f: {emitted:?}"
    );
    assert!(
        a.meta("ck1", &p("/src/f")).unwrap().is_none(),
        "/src/f must be removed from META once finish_crawl commits"
    );
}

#[test]
fn directory_delete_after_rescan_emits_full_descendant_first_deletes_with_dir_basis() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();

    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );

    sync_dir_and_child_from_master(&mut m, ALICE, &mut a, "src", "/src/d", "/src/d/x", b"child-v1");
    assert!(s.central_exists("src/d/x"));

    // Remove `/src/d` on disk and run `rescan` BEFORE `Removed("/src/d")` arrives.
    fs::remove_dir_all(local.join("d")).unwrap();
    let _ = a.rescan("src").unwrap();
    assert!(a.meta("src", &p("/src/d")).unwrap().is_none());
    assert!(a.meta("src", &p("/src/d/x")).unwrap().is_none());

    let emitted = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
    let delete_paths: Vec<String> = emitted
        .iter()
        .filter_map(|msg| match msg {
            ProtocolMessage::Delete { path, .. } => Some(path.as_str().to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(
        delete_paths,
        vec!["/src/d/x".to_string(), "/src/d".to_string()],
        "Removed(/src/d) after rescan must emit descendant-first Deletes: {emitted:?}"
    );

    // Deliver to Master (handling any dir-mtime retry via preserved DirCasBasis).
    let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, emitted);
    assert!(
        results.iter().any(|r| {
            r.path == p("/src/d/x") && matches!(r.outcome, TransferOutcome::Accepted(None))
        }),
        "Master must accept Delete(/src/d/x): {results:?}"
    );
    assert!(
        results.iter().any(|r| {
            r.path == p("/src/d") && matches!(r.outcome, TransferOutcome::Accepted(None))
        }),
        "Master must accept Delete(/src/d) (including DirCasBasis mtime retry if needed): {results:?}"
    );
    assert!(!s.central_exists("src/d/x"));
    assert!(!s.central_exists("src/d"));
    assert!(
        store
            .list_pending_outbound(&CheckoutId::new("src"))
            .unwrap()
            .is_empty(),
        "PENDING_OUTBOUND must be empty after both Deletes settle"
    );
}

#[test]
fn directory_delete_retry_after_failed_multi_checkout_crawl_emits_all_descendants() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    let _ = m
        .handle(ALICE, subscribe("dev-alice", &[("ck1", "/src")]))
        .unwrap();

    let local1 = s.add_checkout("dev-alice", "ck1");
    let local2 = s.add_checkout("dev-alice", "ck2");
    let store = RedbStorage::in_memory().unwrap();
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("ck1", "/src", &local1), ("ck2", "/docs", &local2)],
        store.clone(),
        MemoryContent::new(),
    );

    sync_dir_and_child_from_master(&mut m, ALICE, &mut a, "ck1", "/src/d", "/src/d/x", b"child-v2");

    // Queue pending hash on `/src/d/x`, remove `/src/d` + `/src/d/x`, and break `ck2` with ENOTDIR.
    store
        .mark_hash_unverified(&CheckoutId::new("ck1"), &p("/src/d/x"))
        .unwrap();
    a.request_rescan("ck1").unwrap();
    a.request_rescan("ck2").unwrap();
    let crawl_msgs = a.crawl_step().unwrap();
    let _ = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, crawl_msgs);

    fs::remove_dir_all(local1.join("d")).unwrap();
    let saved_ck2 = local2.with_extension("saved");
    fs::rename(&local2, &saved_ck2).unwrap();
    fs::write(&local2, b"not-a-directory").unwrap();

    let err = a.finish_crawl();
    assert!(err.is_err(), "ENOTDIR on ck2 must fail finish_crawl: {err:?}");
    assert!(
        a.meta("ck1", &p("/src/d")).unwrap().is_some()
            && a.meta("ck1", &p("/src/d/x")).unwrap().is_some(),
        "rollback must preserve both /src/d and /src/d/x in ck1 META"
    );

    // Repair `ck2`, retry `Removed("/src/d")` -> must emit `/src/d/x` then `/src/d` and Master accepts both.
    fs::remove_file(&local2).unwrap();
    fs::rename(&saved_ck2, &local2).unwrap();
    let emitted = a.note_local("ck1", LocalEvent::Removed(p("/src/d"))).unwrap();
    let delete_paths: Vec<String> = emitted
        .iter()
        .filter_map(|msg| match msg {
            ProtocolMessage::Delete { path, .. } => Some(path.as_str().to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(
        delete_paths,
        vec!["/src/d/x".to_string(), "/src/d".to_string()],
        "retry after failed multi-checkout crawl must emit descendant-first Deletes: {emitted:?}"
    );

    let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, emitted);
    assert!(results.iter().any(|r| {
        r.path == p("/src/d/x") && matches!(r.outcome, TransferOutcome::Accepted(None))
    }));
    assert!(results.iter().any(|r| {
        r.path == p("/src/d") && matches!(r.outcome, TransferOutcome::Accepted(None))
    }));
    assert!(!s.central_exists("src/d"));
    assert!(
        store
            .list_pending_outbound(&CheckoutId::new("ck1"))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn directory_delete_persists_across_reopen_and_recovers_full_subtree() {
    use arborsync_core::{
        DurableDeleteBasis, DurableOutboundOp,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();

    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/d` + `/src/d/x`, delete locally (committing META removal
    // and PENDING_OUTBOUND), then drop Slave + DB WITHOUT delivering to Master.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        sync_dir_and_child_from_master(
            &mut m,
            ALICE,
            &mut a,
            "src",
            "/src/d",
            "/src/d/x",
            b"persisted-child",
        );

        fs::remove_dir_all(local.join("d")).unwrap();
        let undelivered = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
        assert_eq!(undelivered.len(), 2);
        assert!(a.meta("src", &p("/src/d")).unwrap().is_none());
        assert!(a.meta("src", &p("/src/d/x")).unwrap().is_none());
        match store.get_pending_outbound(&ck, &p("/src/d")).unwrap() {
            Some(DurableOutboundOp::Delete(dir_delete)) => {
                assert_eq!(dir_delete.path(), &p("/src/d"));
                assert!(matches!(
                    dir_delete.basis(),
                    DurableDeleteBasis::Directory { .. }
                ));
            }
            other => panic!("expected persisted dir PendingDelete, got {other:?}"),
        }
        match store.get_pending_outbound(&ck, &p("/src/d/x")).unwrap() {
            Some(DurableOutboundOp::Delete(child_delete)) => {
                assert_eq!(child_delete.path(), &p("/src/d/x"));
                assert!(matches!(child_delete.basis(), DurableDeleteBasis::Leaf(_)));
            }
            other => panic!("expected persisted child PendingDelete, got {other:?}"),
        }
    }

    // Session 2: reopen on-disk redb database, retry `Removed("/src/d")`, deliver to Master.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        assert!(a.meta("src", &p("/src/d")).unwrap().is_none());
        assert!(a.meta("src", &p("/src/d/x")).unwrap().is_none());

        let recovered = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
        let delete_paths: Vec<String> = recovered
            .iter()
            .filter_map(|msg| match msg {
                ProtocolMessage::Delete { path, .. } => Some(path.as_str().to_string()),
                _ => None,
            })
            .collect();
        assert_eq!(
            delete_paths,
            vec!["/src/d/x".to_string(), "/src/d".to_string()],
            "reopened Slave must recover full descendant-first Deletes from PENDING_OUTBOUND: {recovered:?}"
        );

        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, recovered);
        assert!(results.iter().any(|r| {
            r.path == p("/src/d/x") && matches!(r.outcome, TransferOutcome::Accepted(None))
        }));
        assert!(results.iter().any(|r| {
            r.path == p("/src/d") && matches!(r.outcome, TransferOutcome::Accepted(None))
        }));
        assert!(!s.central_exists("src/d/x"));
        assert!(!s.central_exists("src/d"));
        assert!(
            store.list_pending_outbound(&ck).unwrap().is_empty(),
            "settlement must clear PENDING_OUTBOUND across reopen"
        );
    }
}

#[test]
fn verification_receipt_never_certifies_excluded_master_recovery_prefix() {
    use arborsync_core::storage::{CheckoutId, RedbStorage, VerificationPolicy, VerificationScopes};

    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::master();
    let rec_dir = dir_meta();
    let rec_file = file_meta(b"recovery-protected");
    let sib_dir = dir_meta();
    let sib_file = file_meta(b"sibling-allowed");

    store
        .write_batch(|batch| {
            batch.put_meta(&ck, &p("/src"), &rec_dir)?;
            batch.put_meta(&ck, &p("/src/rec"), &rec_dir)?;
            batch.put_meta(&ck, &p("/src/rec/a.txt"), &rec_file)?;
            batch.put_meta(&ck, &p("/src/sib"), &sib_dir)?;
            batch.put_meta(&ck, &p("/src/sib/b.txt"), &sib_file)?;
            Ok(())
        })
        .unwrap();

    let mut policy = VerificationPolicy::for_root(p("/"));
    policy.exclude_prefix(p("/src/rec"));

    let mut scopes = VerificationScopes::default();
    scopes.add_subtree(p("/src"));
    let receipt = scopes
        .persist_for_checkout(&store, &ck, policy.clone())
        .unwrap();

    // Excluded recovery prefix must NOT be marked in UNVERIFIED_HASHES or certified.
    assert!(!store.is_hash_unverified(&ck, &p("/src/rec/a.txt")).unwrap());
    assert!(store.is_hash_unverified(&ck, &p("/src/sib/b.txt")).unwrap());

    assert!(!receipt.covers_entry(&ck, &p("/src/rec")));
    assert!(!receipt.covers_entry(&ck, &p("/src/rec/a.txt")));
    assert!(!receipt.covers_subtree(&ck, &p("/src/rec")));
    assert!(
        !receipt.covers_subtree(&ck, &p("/src")),
        "subtree overlapping excluded recovery prefix must not be certified"
    );
    assert!(receipt.covers_entry(&ck, &p("/src/sib/b.txt")));
    assert!(receipt.covers_subtree(&ck, &p("/src/sib")));
}

#[test]
fn deferred_index_queue_handles_many_sibling_deletes_in_single_txn() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    const COUNT: usize = 512;

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let ck = CheckoutId::new("src");

    for i in 0..COUNT {
        let name = format!("/src/f{i:03}");
        a.seed_remote_file("src", &name, format!("body-{i}").as_bytes());
    }
    for i in 0..COUNT {
        fs::remove_file(local.join(format!("f{i:03}"))).unwrap();
    }

    store.reset_write_txn_count();
    let events = (0..COUNT).map(|i| LocalEvent::Removed(p(&format!("/src/f{i:03}"))));
    let plan = a.plan_local_batch("src", events).unwrap();
    let write_txns = store.write_txn_count();

    let delete_count = plan
        .send
        .iter()
        .filter(|m| matches!(m, ProtocolMessage::Delete { .. }))
        .count();
    assert_eq!(
        delete_count, COUNT,
        "all {COUNT} sibling deletes must be emitted"
    );
    assert!(
        write_txns <= 2,
        "512 sibling deletes must commit in O(1) write transactions (1 marker txn + 1 publish txn), got {write_txns}"
    );
    for i in 0..COUNT {
        let path = p(&format!("/src/f{i:03}"));
        assert!(
            a.meta("src", &path).unwrap().is_none(),
            "{} must be deleted from META",
            path.as_str()
        );
    }
    assert_eq!(
        store.list_pending_outbound(&ck).unwrap().len(),
        COUNT,
        "all {COUNT} sibling deletes must be durably recorded in PENDING_OUTBOUND"
    );
}

#[test]
fn reconnect_reconcile_does_not_resurrect_locally_deleted_file() {
    use arborsync_core::{
        merkle::DirChild,
        path::EntryName,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();

    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/x`, delete locally, drop Slave BEFORE delivering `Delete`.
    let synced_meta = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let meta = m.seed_file(ALICE, "src", "/src/x", b"keep-deleted");
        a.offer(b"keep-deleted");
        a.send(announce("src", "/src/x", meta.clone(), None));
        assert_eq!(fs::read(local.join("x")).unwrap(), b"keep-deleted");

        fs::remove_file(local.join("x")).unwrap();
        let undelivered = a.note_local("src", LocalEvent::Removed(p("/src/x"))).unwrap();
        assert!(matches!(
            &undelivered[..],
            [ProtocolMessage::Delete { path, .. }] if path == &p("/src/x")
        ));
        assert!(a.meta("src", &p("/src/x")).unwrap().is_none());
        assert!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_some());
        meta
    };

    // Session 2: reopen persistent DB, process SubscribeAck + rescan, then
    // supply a master DirListResponse still containing `/src/x`.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let replayed_deletes: Vec<ProtocolMessage> = reconnect_msgs
            .iter()
            .filter(|msg| matches!(msg, ProtocolMessage::Delete { path, .. } if path == &p("/src/x")))
            .cloned()
            .collect();
        assert_eq!(
            replayed_deletes.len(),
            1,
            "reconnect SubscribeAck must replay Delete(/src/x): {reconnect_msgs:?}"
        );

        // Even if master's DirListResponse arrives before master sees the Delete,
        // slave must NOT issue DirListRequest(/src/x) or resurrect `/src/x`.
        let dir_reply = a.send(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: vec![DirChild::File {
                name: EntryName::parse("x").unwrap(),
                node: file_node(&synced_meta),
            }],
            more: false,
        });
        assert!(
            !dir_reply.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::DirListRequest { path, .. } if path == &p("/src/x")
            )),
            "slave must not pull pending-deleted /src/x during reconcile: {dir_reply:?}"
        );
        assert!(
            !local.join("x").exists(),
            "locally deleted /src/x must not be resurrected"
        );

        // Delivering the replayed Delete to master settles and converges cleanly.
        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, replayed_deletes);
        assert!(results.iter().any(|r| {
            r.path == p("/src/x") && matches!(r.outcome, TransferOutcome::Accepted(None))
        }));
        assert!(!s.central_exists("src/x"));
        assert!(!local.join("x").exists());
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

#[test]
fn reconcile_dir_list_replays_pending_delete_without_subscribe_ack() {
    use arborsync_core::{
        merkle::DirChild,
        path::EntryName,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/x`, delete locally, drop Slave undelivered.
    let synced_meta = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let meta = a.seed_remote_file("src", "/src/x", b"dir-list-replay");
        fs::remove_file(local.join("x")).unwrap();
        let undelivered = a.note_local("src", LocalEvent::Removed(p("/src/x"))).unwrap();
        assert_eq!(undelivered.len(), 1);
        assert!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_some());
        meta
    };

    // Session 2: reopen WITHOUT SubscribeAck and deliver DirListResponse directly.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store,
            MemoryContent::new(),
        );

        let reply = a.send(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: vec![DirChild::File {
                name: EntryName::parse("x").unwrap(),
                node: file_node(&synced_meta),
            }],
            more: false,
        });
        assert!(
            reply.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::Delete { path, basis, .. }
                    if path == &p("/src/x") && *basis == file_node(&synced_meta)
            )),
            "WalkAction::ReplayPending must emit Delete(/src/x): {reply:?}"
        );
        assert!(
            !reply.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::DirListRequest { path, .. } if path == &p("/src/x")
            )),
            "WalkAction::ReplayPending must never pull /src/x: {reply:?}"
        );
        assert!(!local.join("x").exists());
    }
}

#[test]
fn recreating_deleted_directory_preserves_pending_child_deletions() {
    use arborsync_core::{
        DurableOutboundOp,
        merkle::DirChild,
        path::EntryName,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/d` + `/src/d/x`, delete `/src/d` recursively undelivered.
    let child_meta = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        a.seed_remote_dir("src", "/src/d");
        let child = a.seed_remote_file("src", "/src/d/x", b"child-bytes");

        fs::remove_dir_all(local.join("d")).unwrap();
        let undelivered = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
        assert_eq!(undelivered.len(), 2);
        assert!(store.get_pending_outbound(&ck, &p("/src/d")).unwrap().is_some());
        assert!(store.get_pending_outbound(&ck, &p("/src/d/x")).unwrap().is_some());
        child
    };

    // Session 2: reopen, recreate `/src/d` as empty directory.
    // 1) Local `Changed("/src/d")` BEFORE `SubscribeAck` must be blocked by unsettled
    //    `PendingDelete("/src/d")` (Round 24 Finding 6) without cancelling the journal.
    // 2) An inbound directory announcement `FileAnnounce("/src/d", Dir)` cancels ONLY
    //    `/src/d` while preserving `/src/d/x` (Round 20 Finding 2), and explicit
    //    `Removed("/src/d/x")` still emits `Delete("/src/d/x")`.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        fs::create_dir(local.join("d")).unwrap();
        let blocked = a.note_local("src", LocalEvent::Changed(p("/src/d"))).unwrap();
        assert!(
            blocked.is_empty(),
            "local Changed(/src/d) before SubscribeAck must be blocked by unsettled PendingDelete(/src/d): {blocked:?}"
        );
        assert!(
            matches!(
                store.get_pending_outbound(&ck, &p("/src/d")).unwrap(),
                Some(DurableOutboundOp::Delete(_))
            ),
            "blocked local Changed(/src/d) must preserve PendingDelete(/src/d)"
        );
        assert!(
            matches!(
                store.get_pending_outbound(&ck, &p("/src/d/x")).unwrap(),
                Some(DurableOutboundOp::Delete(_))
            ),
            "blocked local Changed(/src/d) must preserve PendingDelete(/src/d/x)"
        );

        let dir_meta = dir_meta_at(MTIME, 0o755);
        a.send(announce("src", "/src/d", dir_meta, None));

        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d")).unwrap(),
            None,
            "inbound directory replacement of /src/d cancels only /src/d"
        );
        assert!(
            matches!(
                store.get_pending_outbound(&ck, &p("/src/d/x")).unwrap(),
                Some(DurableOutboundOp::Delete(_))
            ),
            "inbound directory replacement of /src/d must preserve pending child delete /src/d/x"
        );

        let explicit_del = a.note_local("src", LocalEvent::Removed(p("/src/d/x"))).unwrap();
        assert!(
            matches!(
                &explicit_del[..],
                [ProtocolMessage::Delete { path, basis, .. }]
                    if path == &p("/src/d/x") && *basis == file_node(&child_meta)
            ),
            "explicit Removed(/src/d/x) must emit Delete(/src/d/x): {explicit_del:?}"
        );
    }

    // Session 3: reopen with clean in-memory claims and verify DirListResponse(/src/d)
    // also replays Delete(/src/d/x) without resurrecting it.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store,
            MemoryContent::new(),
        );
        let dir_reply = a.send(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src/d"),
            after: None,
            entries: vec![DirChild::File {
                name: EntryName::parse("x").unwrap(),
                node: file_node(&child_meta),
            }],
            more: false,
        });
        assert!(
            dir_reply.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::Delete { path, basis, .. }
                    if path == &p("/src/d/x") && *basis == file_node(&child_meta)
            )),
            "DirListResponse(/src/d) must replay Delete(/src/d/x): {dir_reply:?}"
        );
        assert!(
            !dir_reply.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::DirListRequest { path, .. } if path == &p("/src/d/x")
            )),
            "DirListResponse(/src/d) must not pull /src/d/x: {dir_reply:?}"
        );
        assert!(!local.join("d/x").exists());
    }
}

#[test]
fn replayed_rename_detects_same_stat_edit_before_replay_and_converges() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();

    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/x` = "old", rename `x -> y` locally, drop undelivered.
    let old_mtime = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let meta = m.seed_file(ALICE, "src", "/src/x", b"old");
        a.offer(b"old");
        a.send(announce("src", "/src/x", meta, None));

        let y_host = local.join("y");
        fs::rename(local.join("x"), &y_host).unwrap();
        let mtime = filetime::FileTime::from_last_modification_time(&fs::metadata(&y_host).unwrap());
        let undelivered = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/x"),
                    to: p("/src/y"),
                },
            )
            .unwrap();
        assert!(matches!(
            &undelivered[..],
            [ProtocolMessage::Rename { from, to, .. }]
                if from == &p("/src/x") && to == &p("/src/y")
        ));
        assert!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_some());
        mtime
    };

    // Replace `/src/y` with same-length "new" while preserving exact mtime.
    let y_host = local.join("y");
    fs::write(&y_host, b"new").unwrap();
    filetime::set_file_mtime(&y_host, old_mtime).unwrap();

    // Session 2: reopen persistent DB and retry LocalEvent::Renamed { from: x, to: y }.
    // Remote-first immutable replay MUST emit the original immutable Rename(x -> y)
    // FIRST, let Master accept it, and then post-settlement FORCED_SUBTREE(/src/y)
    // detects the same-stat edit "new" and emits FileAnnounce(/src/y, new, basis=Some(old)).
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        let msgs = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/x"),
                    to: p("/src/y"),
                },
            )
            .unwrap();
        let (replayed_to_node, rename_msg) = match &msgs[..] {
            [msg @ ProtocolMessage::Rename { from, to, to_new, .. }]
                if from == &p("/src/x")
                    && to == &p("/src/y")
                    && to_new.content_hash() == hash_bytes(b"old") =>
            {
                (file_node(to_new), msg.clone())
            }
            other => panic!(
                "remote-first replay must emit immutable Rename(/src/x -> /src/y) with original old payload first, got {other:?}"
            ),
        };

        // Step 1: Master accepts immutable Rename(/src/x -> /src/y).
        let master_reply = match m.handle(ALICE, rename_msg).unwrap() {
            arborsync_core::master::Reply::Send(msg) => {
                assert!(matches!(
                    &msg,
                    ProtocolMessage::TransferResult(TransferResult {
                        path,
                        outcome: TransferOutcome::Accepted(Some(got)),
                        ..
                    }) if *path == p("/src/y") && *got == replayed_to_node
                ));
                msg
            }
            other => panic!("expected Master Accepted for Rename, got {other:?}"),
        };

        // Step 2: Settling Rename triggers post-settlement FORCED_SUBTREE(/src/y),
        // which detects the same-stat edit "new" and emits FileAnnounce(/src/y, new, basis=Some(old)).
        let follow_up = a.send_and_drain(master_reply);
        assert!(
            follow_up.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p("/src/y")
                        && new.content_hash() == hash_bytes(b"new")
                        && *basis == Some(replayed_to_node)
            )),
            "post-settlement FORCED_SUBTREE must emit FileAnnounce(/src/y, new, basis=Some(old)): {follow_up:?}"
        );

        // Step 3: Deliver FileAnnounce(/src/y, new) to Master and verify convergence.
        m.offer(b"new");
        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, follow_up);
        assert!(results.iter().any(|r| {
            r.path == p("/src/y") && matches!(r.outcome, TransferOutcome::Accepted(Some(_)))
        }));
        assert!(!s.central_exists("src/x"));
        assert_eq!(fs::read(s.central_root().join("src/y")).unwrap(), b"new");
        assert_eq!(fs::read(&y_host).unwrap(), b"new");
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

#[test]
fn replayed_rename_schedules_forced_rediscovery_on_settlement() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/x` = "old", rename `x -> y` locally, drop undelivered.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        a.seed_remote_file("src", "/src/x", b"old");
        fs::rename(local.join("x"), local.join("y")).unwrap();
        let undelivered = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/x"),
                    to: p("/src/y"),
                },
            )
            .unwrap();
        assert_eq!(undelivered.len(), 1);
        assert!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_some());
    }

    // Session 2: reopen, replay rename via SubscribeAck, then replace `/src/y`
    // with same-size/same-mtime "new" BEFORE CasAccept settles the rename.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        let ack_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let (tid, to_new) = ack_msgs
            .iter()
            .find_map(|msg| match msg {
                ProtocolMessage::Rename {
                    transfer_id,
                    from,
                    to,
                    to_new,
                    ..
                } if from == &p("/src/x") && to == &p("/src/y") => {
                    Some((*transfer_id, to_new.clone()))
                }
                _ => None,
            })
            .unwrap_or_else(|| {
                panic!("SubscribeAck must replay Rename(/src/x -> /src/y), got {ack_msgs:?}")
            });
        assert_eq!(to_new.content_hash(), hash_bytes(b"old"));
        assert!(
            store.is_hash_unverified(&ck, &p("/src/y")).unwrap(),
            "replayed rename must durably mark destination unverified in the publish txn"
        );

        let y_host = local.join("y");
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&y_host).unwrap());
        fs::write(&y_host, b"new").unwrap();
        filetime::set_file_mtime(&y_host, orig_mtime).unwrap();

        let settled = a.send_and_drain(cas_accept(
            tid,
            "src",
            "/src/y",
            Some(file_node(&to_new)),
        ));
        assert!(
            settled.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/y") && new.content_hash() == hash_bytes(b"new")
            )),
            "settling replayed rename must immediately rediscover same-stat edit on /src/y: {settled:?}"
        );
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

#[test]
fn settling_directory_delete_removes_individual_rows_without_rewriting_siblings() {
    use std::collections::HashMap;

    use arborsync_core::storage::{CheckoutId, RedbStorage};

    const CHILDREN: usize = 512;
    const TOTAL: usize = CHILDREN + 1;

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let ck = CheckoutId::new("src");

    a.seed_remote_dir("src", "/src/big");
    for i in 0..CHILDREN {
        let name = format!("/src/big/c{i:03}");
        a.seed_remote_file("src", &name, format!("child-{i}").as_bytes());
    }

    fs::remove_dir_all(local.join("big")).unwrap();
    let deletes = a.note_local("src", LocalEvent::Removed(p("/src/big"))).unwrap();
    assert_eq!(deletes.len(), TOTAL);

    let initial_rows: HashMap<_, _> = store
        .list_pending_outbound(&ck)
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(
        initial_rows.len(),
        TOTAL,
        "all {TOTAL} deleted entries must be stored as individual PENDING_OUTBOUND rows"
    );

    let mut settled_count = 0usize;
    for (idx, msg) in deletes.iter().enumerate() {
        let ProtocolMessage::Delete {
            transfer_id, path, ..
        } = msg
        else {
            panic!("expected Delete message, got {msg:?}");
        };
        a.send(cas_accept(*transfer_id, "src", path.as_str(), None));
        settled_count += 1;

        assert_eq!(
            store.get_pending_outbound(&ck, path).unwrap(),
            None,
            "settled row {} must be removed",
            path.as_str()
        );
        let remaining = store.list_pending_outbound(&ck).unwrap();
        assert_eq!(
            remaining.len(),
            TOTAL - settled_count,
            "pending count must decrease by exactly 1 on each CasAccept"
        );
        if let Some(ProtocolMessage::Delete {
            path: next_sibling, ..
        }) = deletes.get(idx + 1)
        {
            assert_eq!(
                store.get_pending_outbound(&ck, next_sibling).unwrap().as_ref(),
                initial_rows.get(next_sibling),
                "unsettled sibling {} must remain intact",
                next_sibling.as_str()
            );
        }
    }
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
}

#[test]
fn replayed_already_accepted_rename_does_not_resurrect_source_file() {
    use arborsync_core::{
        master::Reply as MasterReply,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
    m.sub_both();
    let _ = m.poll(ALICE);
    let _ = m.poll(BACKUP);

    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");
    let payload = b"rename-ledger-payload";

    // Session 1: sync `/src/x`, rename to `/src/y`, master accepts rename,
    // then slave disconnects/crashes BEFORE receiving master's CasAccept.
    let (orig_op_id, committed_to_node) = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let synced_meta = m.seed_file(ALICE, "src", "/src/x", payload);
        let _ = m.poll(BACKUP);
        a.offer(payload);
        a.send(announce("src", "/src/x", synced_meta, None));

        fs::rename(local.join("x"), local.join("y")).unwrap();
        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/x"),
                    to: p("/src/y"),
                },
            )
            .unwrap();
        let rename_msg = match &out[..] {
            [msg @ ProtocolMessage::Rename { op_id, from, to, .. }]
                if from == &p("/src/x") && to == &p("/src/y") =>
            {
                assert!(op_id.is_some(), "durable rename must carry Some(op_id)");
                (*op_id, msg.clone())
            }
            other => panic!("expected single Rename message, got {other:?}"),
        };

        let committed_node = match m.handle(ALICE, rename_msg.1).unwrap() {
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                path,
                outcome: TransferOutcome::Accepted(Some(node)),
                ..
            })) if path == p("/src/y") => node,
            other => panic!("expected Master Accepted(Some(to_node)), got {other:?}"),
        };
        assert!(!s.central_exists("src/x"));
        assert_eq!(fs::read(s.central_root().join("src/y")).unwrap(), payload);
        let _ = m.poll(BACKUP);

        // Simulate disconnect before delivering Master's ACK to Slave.
        m.disconnect(ALICE);
        assert!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_some());
        (rename_msg.0, committed_node)
    };

    // Session 2: reopen Slave with persistent DB, reconnect, subscribe & replay.
    m.sub_alice();
    let _ = m.poll(ALICE);
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let replayed_renames: Vec<ProtocolMessage> = reconnect_msgs
            .iter()
            .filter(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Rename { op_id, from, to, .. }
                        if *op_id == orig_op_id && from == &p("/src/x") && to == &p("/src/y")
                )
            })
            .cloned()
            .collect();
        assert_eq!(
            replayed_renames.len(),
            1,
            "SubscribeAck must replay Rename with durable op_id: {reconnect_msgs:?}"
        );

        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, replayed_renames);
        assert!(
            results.iter().any(|r| {
                r.path == p("/src/y")
                    && r.outcome == TransferOutcome::Accepted(Some(committed_to_node))
            }),
            "master must idempotently return Accepted(Some(committed_to_node)), got {results:?}"
        );
        assert!(
            !results
                .iter()
                .any(|r| matches!(r.outcome, TransferOutcome::Rejected(_))),
            "replayed already-accepted rename must never be rejected: {results:?}"
        );
        assert!(
            m.poll(BACKUP).is_empty(),
            "idempotent replay must not emit duplicate fanout"
        );
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
        assert_eq!(a.last_synced("src", &p("/src/x")).unwrap(), None);
        assert_eq!(
            a.last_synced("src", &p("/src/y")).unwrap(),
            Some(committed_to_node)
        );

        assert!(!s.central_exists("src/x"), "master must NOT resurrect /src/x");
        assert_eq!(fs::read(s.central_root().join("src/y")).unwrap(), payload);
        assert!(!local.join("x").exists(), "slave must NOT resurrect /src/x");
        assert_eq!(fs::read(local.join("y")).unwrap(), payload);
    }
}

#[test]
fn replayed_already_accepted_rename_with_drifted_dest_mtime_converges() {
    use arborsync_core::{
        master::Reply as MasterReply,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
    m.sub_alice();

    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");
    let payload = b"mtime-drift-payload";

    // Session 1: sync `/src/x`, rename to `/src/y`, master accepts rename with N1,
    // disconnect before delivering ACK.
    let (orig_op_id, orig_to_node, orig_mtime) = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let synced_meta = m.seed_file(ALICE, "src", "/src/x", payload);
        a.offer(payload);
        a.send(announce("src", "/src/x", synced_meta, None));

        let y_host = local.join("y");
        fs::rename(local.join("x"), &y_host).unwrap();
        let orig_mtime =
            filetime::FileTime::from_last_modification_time(&fs::metadata(&y_host).unwrap());
        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/x"),
                    to: p("/src/y"),
                },
            )
            .unwrap();
        let (op_id, rename_msg) = match &out[..] {
            [msg @ ProtocolMessage::Rename { op_id, from, to, .. }]
                if from == &p("/src/x") && to == &p("/src/y") =>
            {
                (*op_id, msg.clone())
            }
            other => panic!("expected Rename, got {other:?}"),
        };

        let committed_node = match m.handle(ALICE, rename_msg).unwrap() {
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                path,
                outcome: TransferOutcome::Accepted(Some(node)),
                ..
            })) if path == p("/src/y") => node,
            other => panic!("expected Master Accepted(Some(to_node)), got {other:?}"),
        };
        m.disconnect(ALICE);
        (op_id, committed_node, orig_mtime)
    };

    // Touch `/src/y`'s mtime while keeping identical content before Slave reopens.
    let drifted_mtime =
        filetime::FileTime::from_unix_time(orig_mtime.unix_seconds() + 10, orig_mtime.nanoseconds());
    filetime::set_file_mtime(local.join("y"), drifted_mtime).unwrap();

    // Session 2: reopen Slave, subscribe/replay, settle with original N1, and converge mtime.
    m.sub_alice();
    m.offer(payload);
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let replayed_rename = reconnect_msgs
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Rename { op_id, from, to, to_new, .. }
                        if *op_id == orig_op_id
                            && from == &p("/src/x")
                            && to == &p("/src/y")
                            && file_node(to_new) == orig_to_node
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("expected replayed Rename with immutable orig_to_node payload: {reconnect_msgs:?}")
            });

        // Step 1: Master returns original committed `orig_to_node` (N1) from ledger.
        let master_reply = match m.handle(ALICE, replayed_rename).unwrap() {
            MasterReply::Send(msg) => {
                assert!(
                    matches!(
                        &msg,
                        ProtocolMessage::TransferResult(TransferResult {
                            path,
                            outcome: TransferOutcome::Accepted(Some(got)),
                            ..
                        }) if *path == p("/src/y") && *got == orig_to_node
                    ),
                    "expected Master Accepted(Some(orig_to_node)), got {msg:?}"
                );
                msg
            }
            other => panic!("expected Master Accepted(Some(orig_to_node)), got {other:?}"),
        };

        // Step 2: Slave accepts N1 via `replay_to_node`, clears `PENDING_OUTBOUND`,
        // and post-settlement FORCED_SUBTREE emits FileAnnounce(/src/y) for the drifted mtime.
        let follow_up = a.send_and_drain(master_reply);
        assert!(
            store.list_pending_outbound(&ck).unwrap().is_empty(),
            "settling replayed rename must clear PENDING_OUTBOUND"
        );
        assert!(
            follow_up.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, basis, new, .. }
                    if path == &p("/src/y")
                        && *basis == Some(orig_to_node)
                        && new.content_hash() == hash_bytes(payload)
                        && file_node(new) != orig_to_node
            )),
            "post-settlement FORCED_SUBTREE must announce drifted mtime for /src/y: {follow_up:?}"
        );

        // Step 3: Deliver follow-up FileAnnounce to Master and verify full convergence.
        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, follow_up);
        assert!(
            results.iter().any(|r| {
                r.path == p("/src/y") && matches!(r.outcome, TransferOutcome::Accepted(Some(_)))
            }),
            "master must accept mtime update for /src/y: {results:?}"
        );

        assert!(!s.central_exists("src/x"), "master must NOT resurrect /src/x");
        assert!(!local.join("x").exists(), "slave must NOT resurrect /src/x");
        assert_eq!(fs::read(s.central_root().join("src/y")).unwrap(), payload);
        assert_eq!(fs::read(local.join("y")).unwrap(), payload);
        let master_y = m.meta(&p("/src/y")).unwrap().expect("master /src/y indexed");
        let slave_y = a.meta("src", &p("/src/y")).unwrap().expect("slave /src/y indexed");
        assert_eq!(master_y, slave_y, "master and slave must converge on drifted mtime");
        assert_eq!(
            a.last_synced("src", &p("/src/y")).unwrap(),
            Some(file_node(&master_y))
        );
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

#[test]
fn replayed_already_accepted_delete_is_idempotent_on_master() {
    use arborsync_core::{
        master::Reply as MasterReply,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");
    let payload = b"delete-ledger-payload";

    // Session 1: sync `/src/x`, delete locally, master accepts delete,
    // disconnect before ACK, AND restart Master to verify persistent ledger.
    let orig_op_id = {
        let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_both();
        let _ = m.poll(ALICE);
        let _ = m.poll(BACKUP);

        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let synced_meta = m.seed_file(ALICE, "src", "/src/x", payload);
        let _ = m.poll(BACKUP);
        a.offer(payload);
        a.send(announce("src", "/src/x", synced_meta, None));

        fs::remove_file(local.join("x")).unwrap();
        let out = a.note_local("src", LocalEvent::Removed(p("/src/x"))).unwrap();
        let (op_id, del_msg) = match &out[..] {
            [msg @ ProtocolMessage::Delete { op_id, path, .. }] if path == &p("/src/x") => {
                assert!(op_id.is_some(), "durable delete must carry Some(op_id)");
                (*op_id, msg.clone())
            }
            other => panic!("expected Delete(/src/x), got {other:?}"),
        };

        assert!(matches!(
            m.handle(ALICE, del_msg).unwrap(),
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                path,
                outcome: TransferOutcome::Accepted(None),
                ..
            })) if path == p("/src/x")
        ));
        assert!(!s.central_exists("src/x"));
        assert!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_some());
        assert!(a.last_synced("src", &p("/src/x")).unwrap().is_some());
        op_id
    };

    // Session 2: reopen BOTH persistent Master and persistent Slave, replay pending delete.
    let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
    m.sub_both();
    let _ = m.poll(ALICE);
    let _ = m.poll(BACKUP);

    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let replayed_deletes: Vec<ProtocolMessage> = reconnect_msgs
            .iter()
            .filter(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Delete { op_id, path, .. }
                        if *op_id == orig_op_id && path == &p("/src/x")
                )
            })
            .cloned()
            .collect();
        assert_eq!(
            replayed_deletes.len(),
            1,
            "SubscribeAck must replay Delete(/src/x) with durable op_id: {reconnect_msgs:?}"
        );

        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, replayed_deletes);
        assert!(
            results.iter().any(|r| {
                r.path == p("/src/x") && r.outcome == TransferOutcome::Accepted(None)
            }),
            "master must return Accepted(None) idempotently via COMMITTED_OPERATIONS: {results:?}"
        );
        assert!(
            !results
                .iter()
                .any(|r| matches!(r.outcome, TransferOutcome::Rejected(_))),
            "replayed already-accepted delete must not be rejected: {results:?}"
        );
        assert!(
            m.poll(BACKUP).is_empty(),
            "idempotent delete replay must not emit duplicate fanout"
        );
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
        assert_eq!(a.last_synced("src", &p("/src/x")).unwrap(), None);
        assert!(!s.central_exists("src/x"));
        assert!(!local.join("x").exists());
    }
}

#[test]
fn diverged_directory_rename_emits_complete_descendant_first_deletes() {
    use arborsync_core::{
        DurableDeleteBasis, DurableOutboundOp, PendingRename,
        master::Reply as MasterReply,
        storage::{CheckoutId, RedbStorage},
    };

    // Part (a): Master ACCEPTS Rename(d -> e) while `e` was deleted offline (and an
    // offline rescan ran before SubscribeAck) -> post-settlement FORCED_SUBTREE(e)
    // emits Delete(/src/e/x) strictly BEFORE Delete(/src/e), and Master deletes both.
    {
        let s = SyncSandbox::new();
        let cfg_path = two_slave_master_config(&s);
        let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_alice();

        let local = s.add_checkout("dev-alice", "src");
        let db_path = s.slave_db("dev-alice");
        let ck = CheckoutId::new("src");

        {
            let store = RedbStorage::open(&db_path).unwrap();
            let mut a = s.open_slave_with_store(
                "dev-alice",
                &[("src", "/src", &local)],
                store.clone(),
                MemoryContent::new(),
            );
            sync_dir_and_child_from_master(
                &mut m,
                ALICE,
                &mut a,
                "src",
                "/src/d",
                "/src/d/x",
                b"child-bytes",
            );

            fs::rename(local.join("d"), local.join("e")).unwrap();
            let out = a
                .note_local(
                    "src",
                    LocalEvent::Renamed {
                        from: p("/src/d"),
                        to: p("/src/e"),
                    },
                )
                .unwrap();
            assert!(matches!(
                &out[..],
                [ProtocolMessage::Rename { from, to, .. }]
                    if from == &p("/src/d") && to == &p("/src/e")
            ));
            assert!(matches!(
                store.get_pending_outbound(&ck, &p("/src/d")).unwrap(),
                Some(DurableOutboundOp::Rename(PendingRename::Subtree(_)))
            ));
        }

        // Disconnect, delete `e` offline, and run an offline rescan BEFORE SubscribeAck.
        fs::remove_dir_all(local.join("e")).unwrap();
        {
            let store = RedbStorage::open(&db_path).unwrap();
            let mut a = s.open_slave_with_store(
                "dev-alice",
                &[("src", "/src", &local)],
                store.clone(),
                MemoryContent::new(),
            );
            let _ = a.rescan("src").unwrap();
            // Offline rescan MUST NOT prune unsettled PendingRename destination META/LAST_SYNCED!
            assert!(
                a.meta("src", &p("/src/e")).unwrap().is_some(),
                "rescan must defer pruning unsettled PendingRename destination /src/e"
            );
            assert!(
                a.meta("src", &p("/src/e/x")).unwrap().is_some(),
                "rescan must defer pruning unsettled PendingRename descendant /src/e/x"
            );

            let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
                checkouts: Vec::new(),
            });
            reconnect_msgs.extend(a.finish_crawl().unwrap());

            let replayed_rename = reconnect_msgs
                .iter()
                .find(|msg| {
                    matches!(
                        msg,
                        ProtocolMessage::Rename { op_id, from, to, .. }
                            if op_id.is_some() && from == &p("/src/d") && to == &p("/src/e")
                    )
                })
                .cloned()
                .unwrap_or_else(|| {
                    panic!("SubscribeAck must replay immutable Rename(d -> e): {reconnect_msgs:?}")
                });

            let master_accept = match m.handle(ALICE, replayed_rename).unwrap() {
                MasterReply::Send(msg) => {
                    assert!(matches!(
                        &msg,
                        ProtocolMessage::TransferResult(TransferResult {
                            path,
                            outcome: TransferOutcome::Accepted(Some(_)),
                            ..
                        }) if *path == p("/src/e")
                    ));
                    msg
                }
                other => panic!("expected Master Accepted for Rename(d -> e), got {other:?}"),
            };

            let follow_up = a.send_and_drain(master_accept);
            let del_ex_pos = follow_up
                .iter()
                .position(|msg| {
                    matches!(
                        msg,
                        ProtocolMessage::Delete { op_id, path, .. }
                            if op_id.is_some() && path == &p("/src/e/x")
                    )
                })
                .unwrap_or_else(|| panic!("expected Delete(/src/e/x) after Rename accept: {follow_up:?}"));
            let del_e_pos = follow_up
                .iter()
                .position(|msg| {
                    matches!(
                        msg,
                        ProtocolMessage::Delete { op_id, path, .. }
                            if op_id.is_some() && path == &p("/src/e")
                    )
                })
                .unwrap_or_else(|| panic!("expected Delete(/src/e) after Rename accept: {follow_up:?}"));
            assert!(
                del_ex_pos < del_e_pos,
                "Delete(/src/e/x) must be emitted strictly BEFORE Delete(/src/e): {follow_up:?}"
            );

            let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, follow_up);
            assert!(results.iter().any(|r| {
                r.path == p("/src/e/x") && r.outcome == TransferOutcome::Accepted(None)
            }));
            assert!(results.iter().any(|r| {
                r.path == p("/src/e") && r.outcome == TransferOutcome::Accepted(None)
            }));
            assert!(!s.central_exists("src/d"));
            assert!(!s.central_exists("src/e"));
            assert!(!s.central_exists("src/e/x"));
            assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
        }
    }

    // Part (b): Master REJECTS Rename(d -> e) because another slave created `/src/e` on
    // Master while `e` was deleted offline -> Slave authoritatively expands
    // SubtreeFallback::Complete into Delete(/src/d/x) strictly BEFORE Delete(/src/d)
    // with DirCasBasis, Master deletes both while preserving `/src/e`.
    {
        let s = SyncSandbox::new();
        let cfg_path = two_slave_master_config(&s);
        let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
        m.sub_both();
        let _ = m.poll(ALICE);
        let _ = m.poll(BACKUP);

        let local = s.add_checkout("dev-alice", "src");
        let db_path = s.slave_db("dev-alice");
        let ck = CheckoutId::new("src");

        {
            let store = RedbStorage::open(&db_path).unwrap();
            let mut a = s.open_slave_with_store(
                "dev-alice",
                &[("src", "/src", &local)],
                store.clone(),
                MemoryContent::new(),
            );
            sync_dir_and_child_from_master(
                &mut m,
                ALICE,
                &mut a,
                "src",
                "/src/d",
                "/src/d/x",
                b"child-bytes",
            );

            fs::rename(local.join("d"), local.join("e")).unwrap();
            let out = a
                .note_local(
                    "src",
                    LocalEvent::Renamed {
                        from: p("/src/d"),
                        to: p("/src/e"),
                    },
                )
                .unwrap();
            assert!(matches!(
                &out[..],
                [ProtocolMessage::Rename { from, to, .. }]
                    if from == &p("/src/d") && to == &p("/src/e")
            ));
        }

        // Another slave creates `/src/e` on Master while Alice is offline and deletes `e`.
        let _ = m.seed_file(BACKUP, "bak", "/src/e", b"remote-e-content");
        let _ = m.poll(ALICE);
        fs::remove_dir_all(local.join("e")).unwrap();

        {
            let store = RedbStorage::open(&db_path).unwrap();
            let mut a = s.open_slave_with_store(
                "dev-alice",
                &[("src", "/src", &local)],
                store.clone(),
                MemoryContent::new(),
            );
            let _ = a.rescan("src").unwrap();

            let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
                checkouts: Vec::new(),
            });
            reconnect_msgs.extend(a.finish_crawl().unwrap());

            let replayed_rename = reconnect_msgs
                .iter()
                .find(|msg| {
                    matches!(
                        msg,
                        ProtocolMessage::Rename { op_id, from, to, .. }
                            if op_id.is_some() && from == &p("/src/d") && to == &p("/src/e")
                    )
                })
                .cloned()
                .unwrap_or_else(|| {
                    panic!("SubscribeAck must replay immutable Rename(d -> e): {reconnect_msgs:?}")
                });

            let master_reject = match m.handle(ALICE, replayed_rename).unwrap() {
                MasterReply::Send(msg) => {
                    assert!(matches!(
                        &msg,
                        ProtocolMessage::TransferResult(TransferResult {
                            path,
                            outcome: TransferOutcome::Rejected(Some(_)),
                            ..
                        }) if *path == p("/src/e")
                    ));
                    msg
                }
                other => panic!("expected Master Rejected(/src/e) for Rename(d -> e), got {other:?}"),
            };

            let follow_up = a.send_and_drain(master_reject);
            let del_x_pos = follow_up
                .iter()
                .position(|msg| {
                    matches!(
                        msg,
                        ProtocolMessage::Delete { op_id, path, .. }
                            if op_id.is_some() && path == &p("/src/d/x")
                    )
                })
                .unwrap_or_else(|| {
                    panic!("missing fallback Delete(/src/d/x) on Rename reject: {follow_up:?}")
                });
            let del_d_pos = follow_up
                .iter()
                .position(|msg| {
                    matches!(
                        msg,
                        ProtocolMessage::Delete { op_id, path, .. }
                            if op_id.is_some() && path == &p("/src/d")
                    )
                })
                .unwrap_or_else(|| {
                    panic!("missing fallback Delete(/src/d) on Rename reject: {follow_up:?}")
                });
            assert!(
                del_x_pos < del_d_pos,
                "Delete(/src/d/x) must be emitted strictly BEFORE Delete(/src/d): {follow_up:?}"
            );
            assert!(
                matches!(
                    store.get_pending_outbound(&ck, &p("/src/d")).unwrap(),
                    Some(DurableOutboundOp::Delete(ref del))
                        if matches!(del.basis(), DurableDeleteBasis::Directory { .. })
                ),
                "fallback Delete(/src/d) must retain valid DurableDeleteBasis::Directory"
            );

            let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, follow_up);
            assert!(
                results.iter().any(|r| {
                    r.path == p("/src/d/x") && r.outcome == TransferOutcome::Accepted(None)
                }),
                "master must accept Delete(/src/d/x): {results:?}"
            );
            assert!(
                results.iter().any(|r| {
                    r.path == p("/src/d") && r.outcome == TransferOutcome::Accepted(None)
                }),
                "master must accept Delete(/src/d): {results:?}"
            );
            assert!(!s.central_exists("src/d/x"));
            assert!(!s.central_exists("src/d"));
            assert_eq!(m.meta(&p("/src/d/x")).unwrap(), None);
            assert_eq!(m.meta(&p("/src/d")).unwrap(), None);
            assert_eq!(
                fs::read(s.central_root().join("src/e")).unwrap(),
                b"remote-e-content"
            );
            assert_eq!(fs::read(local.join("e")).unwrap(), b"remote-e-content");
            assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
        }
    }
}

#[test]
fn legacy_grouped_pending_outbound_reopens_and_replays_cleanly_on_subscribe() {
    use arborsync_core::{
        CanonicalPath, DurableDeleteBasis, DurableOutboundOp, FileMetadata, FileNode,
        storage::{CheckoutId, RedbStorage},
    };
    use redb::{Database, ReadableTable, TableDefinition};
    use serde::Serialize;

    #[derive(Serialize)]
    #[allow(dead_code)]
    enum LegacyDeleteBasis40e65e6 {
        Leaf(FileNode),
        Directory { basis: FileNode, mode: u32 },
    }

    #[derive(Serialize)]
    struct LegacyDeleteEntry40e65e6 {
        path: CanonicalPath,
        basis: LegacyDeleteBasis40e65e6,
    }

    #[derive(Serialize)]
    #[allow(dead_code)]
    enum LegacyPendingOutboundGrouped {
        Delete {
            root: CanonicalPath,
            entries: Vec<LegacyDeleteEntry40e65e6>,
        },
        Rename {
            from: CanonicalPath,
            to: CanonicalPath,
            from_basis: FileNode,
            from_dir_mode: Option<u32>,
            to_new: FileMetadata,
        },
    }

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
    m.sub_alice();

    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Step 1: seed `/src/d` + `/src/d/x` on Master and Slave, then remove locally.
    let (dir_meta, child_meta) = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        sync_dir_and_child_from_master(&mut m, ALICE, &mut a, "src", "/src/d", "/src/d/x", b"legacy-child");
        let dir_meta = a.meta("src", &p("/src/d")).unwrap().unwrap();
        let child_meta = a.meta("src", &p("/src/d/x")).unwrap().unwrap();
        fs::remove_dir_all(local.join("d")).unwrap();
        let _ = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
        (dir_meta, child_meta)
    };

    // Step 2: rewrite PENDING_OUTBOUND to the exact legacy `40e65e6` grouped
    // Delete row at `(src, /src/d)` and clear `pending_outbound_schema_version`.
    {
        const SCHEMA_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("schema_meta");
        const PENDING_OUTBOUND: TableDefinition<&[u8], &[u8]> =
            TableDefinition::new("pending_outbound");

        let db = Database::open(&db_path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut schema = txn.open_table(SCHEMA_META).unwrap();
            schema.remove(b"pending_outbound_schema_version".as_slice()).unwrap();
        }
        {
            let mut pending = txn.open_table(PENDING_OUTBOUND).unwrap();
            let existing: Vec<Vec<u8>> = pending
                .iter()
                .unwrap()
                .map(|row| row.unwrap().0.value().to_vec())
                .collect();
            for key in existing {
                pending.remove(key.as_slice()).unwrap();
            }

            let legacy_row = LegacyPendingOutboundGrouped::Delete {
                root: p("/src/d"),
                entries: vec![
                    LegacyDeleteEntry40e65e6 {
                        path: p("/src/d/x"),
                        basis: LegacyDeleteBasis40e65e6::Leaf(file_node(&child_meta)),
                    },
                    LegacyDeleteEntry40e65e6 {
                        path: p("/src/d"),
                        basis: LegacyDeleteBasis40e65e6::Directory {
                            basis: file_node(&dir_meta),
                            mode: dir_meta.mode(),
                        },
                    },
                ],
            };
            let mut key = b"src".to_vec();
            key.push(0);
            key.extend_from_slice(b"/src/d");
            let val = bincode::serde::encode_to_vec(&legacy_row, bincode::config::standard()).unwrap();
            pending.insert(key.as_slice(), val.as_slice()).unwrap();
        }
        txn.commit().unwrap();
    }

    // Step 3: reopen RedbStorage + Slave; migration must expand rows cleanly,
    // and SubscribeAck must replay Delete(/src/d/x) then Delete(/src/d).
    {
        let store = RedbStorage::open(&db_path).unwrap();
        assert!(matches!(
            store.get_pending_outbound(&ck, &p("/src/d/x")).unwrap(),
            Some(DurableOutboundOp::Delete(_))
        ));
        assert!(matches!(
            store.get_pending_outbound(&ck, &p("/src/d")).unwrap(),
            Some(DurableOutboundOp::Delete(ref del))
                if matches!(del.basis(), DurableDeleteBasis::Directory { .. })
        ));

        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let del_x_pos = reconnect_msgs
            .iter()
            .position(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Delete { op_id, path, .. }
                        if op_id.is_some() && path == &p("/src/d/x")
                )
            })
            .unwrap_or_else(|| panic!("expected replayed Delete(/src/d/x): {reconnect_msgs:?}"));
        let del_d_pos = reconnect_msgs
            .iter()
            .position(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Delete { op_id, path, .. }
                        if op_id.is_some() && path == &p("/src/d")
                )
            })
            .unwrap_or_else(|| panic!("expected replayed Delete(/src/d): {reconnect_msgs:?}"));
        assert!(
            del_x_pos < del_d_pos,
            "migrated legacy deletes must replay /src/d/x before /src/d: {reconnect_msgs:?}"
        );

        let delete_msgs: Vec<ProtocolMessage> = reconnect_msgs
            .into_iter()
            .filter(|msg| matches!(msg, ProtocolMessage::Delete { .. }))
            .collect();
        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, delete_msgs);
        assert!(results.iter().any(|r| {
            r.path == p("/src/d/x") && r.outcome == TransferOutcome::Accepted(None)
        }));
        assert!(results.iter().any(|r| {
            r.path == p("/src/d") && r.outcome == TransferOutcome::Accepted(None)
        }));
        assert!(!s.central_exists("src/d/x"));
        assert!(!s.central_exists("src/d"));
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

/// Round 21 Finding 4: `ApplyMetaJob` and `ApplyMetaOutcome` carry an RAII
/// `MetaJobGuard` so dropping either before `Slave::finish_apply_meta`
/// immediately releases its liveness token and allows retries and local edits
/// without orphaning `CheckoutLockTrie` locks.
#[test]
fn dropped_apply_meta_job_and_outcome_immediately_allow_retry_and_unblock_local() {
    use arborsync_core::slave::{Reply as SlaveReply, SlaveStep};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());

    // 1. Seed a local file `/src/x` whose bytes match an unbased incoming
    // FileAnnounce with a newer mtime so `step` yields `SlaveStep::ApplyMeta`.
    let x_host = a.local("src").join("x");
    fs::write(&x_host, b"same-bytes").unwrap();
    set_mtime_ns(&x_host, 1_700_000_000_000_000_000);
    let incoming_x = announce(
        "src",
        "/src/x",
        file_meta_at(b"same-bytes", 1_700_000_123_000_000_000, 0o100644),
        None,
    );

    let SlaveStep::ApplyMeta { job: job1, .. } = a.step(incoming_x.clone()).unwrap() else {
        panic!("expected SlaveStep::ApplyMeta for byte-matching local file");
    };

    // While `job1` is live, identical retry is deduplicated and local edits are locked.
    match a.step(incoming_x.clone()).unwrap() {
        SlaveStep::Reply(SlaveReply::Send(msgs)) => assert!(msgs.is_empty()),
        other => panic!("expected deduplicated empty Reply while job1 live, got {other:?}"),
    }
    let blocked_local = a.note_local("src", LocalEvent::Changed(p("/src/x"))).unwrap();
    assert!(
        blocked_local.is_empty(),
        "live ApplyMetaJob must hold path lock against concurrent local announce: {blocked_local:?}"
    );

    // 2. Drop `job1` without calling `run()` or `finish_apply_meta()`.
    drop(job1);

    // 3. Immediately resend the identical FileAnnounce: MUST produce a fresh
    // `SlaveStep::ApplyMeta` rather than being swallowed as a duplicate.
    let SlaveStep::ApplyMeta { job: job2, .. } = a.step(incoming_x.clone()).unwrap() else {
        panic!("dropped ApplyMetaJob must immediately allow a fresh retry");
    };

    // 4. Run `job2` into `outcome2` (which transfers `MetaJobGuard`), verify
    // deduplication still holds while `outcome2` is alive, then drop `outcome2`
    // without calling `finish_apply_meta()`.
    let outcome2 = job2.run();
    match a.step(incoming_x.clone()).unwrap() {
        SlaveStep::Reply(SlaveReply::Send(msgs)) => assert!(msgs.is_empty()),
        other => panic!("expected deduplicated empty Reply while outcome2 live, got {other:?}"),
    }
    drop(outcome2);

    // 5. Immediately send a local edit on `/src/x`: its `CheckoutLockTrie`
    // lock must be reaped automatically so the edit emits a FileAnnounce right away.
    fs::write(&x_host, b"local-edit-after-drop").unwrap();
    let local_msgs = a.note_local("src", LocalEvent::Changed(p("/src/x"))).unwrap();
    assert!(
        local_msgs.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/x")
                    && new.content_hash() == hash_bytes(b"local-edit-after-drop")
        )),
        "dropping ApplyMetaOutcome must reap its lock and unblock local edits immediately: {local_msgs:?}"
    );

    // 6. Also verify repeating an identical FileAnnounce after dropping an
    // `ApplyMetaOutcome` spawns a fresh job whose `finish_apply_meta` commits cleanly.
    let y_host = a.local("src").join("y");
    fs::write(&y_host, b"y-bytes").unwrap();
    set_mtime_ns(&y_host, 1_700_000_000_000_000_000);
    let incoming_y = announce(
        "src",
        "/src/y",
        file_meta_at(b"y-bytes", 1_700_000_555_000_000_000, 0o100644),
        None,
    );
    let SlaveStep::ApplyMeta { job: job_y1, .. } = a.step(incoming_y.clone()).unwrap() else {
        panic!("expected SlaveStep::ApplyMeta for /src/y");
    };
    let outcome_y1 = job_y1.run();
    drop(outcome_y1);

    let SlaveStep::ApplyMeta { job: job_y2, .. } = a.step(incoming_y).unwrap() else {
        panic!("dropped ApplyMetaOutcome must immediately allow fresh ApplyMetaJob on retry");
    };
    let outcome_y2 = job_y2.run();
    let settled = a.finish_apply_meta(outcome_y2).unwrap();
    assert!(matches!(settled, SlaveStep::Reply(SlaveReply::Send(_))));
    let indexed_y = a.meta("src", &p("/src/y")).unwrap().unwrap();
    assert_eq!(indexed_y.content_hash(), hash_bytes(b"y-bytes"));
    assert_eq!(indexed_y.mtime_ns(), 1_700_000_555_000_000_000);
}

/// Round 22 Finding 1: A durable `PendingRename` replays its exact immutable
/// wire payload (`N1`) across arbitrarily many reconnects even as the local
/// destination's mtime changes (`N1 -> N2 -> N3`), so once Master commits `N1`
/// and drops the ACK, Session 3 still matches `N1` and settles with 0 pending
/// renames before syncing `N3` via follow-up `FileAnnounce`.
#[test]
fn rename_survives_three_reconnects_with_distinct_dest_mtimes() {
    use arborsync_core::{
        master::Reply as MasterReply,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
    m.sub_alice();

    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");
    let payload = b"three-reconnects-payload";

    // Session 1: sync `/src/x`, rename `x -> y` (captures immutable N1), drop undelivered.
    let (orig_op_id, n1_node, mtime1) = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let synced_meta = m.seed_file(ALICE, "src", "/src/x", payload);
        a.offer(payload);
        a.send(announce("src", "/src/x", synced_meta, None));

        let y_host = local.join("y");
        fs::rename(local.join("x"), &y_host).unwrap();
        let t1 = filetime::FileTime::from_last_modification_time(&fs::metadata(&y_host).unwrap());
        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/x"),
                    to: p("/src/y"),
                },
            )
            .unwrap();
        let (op_id, to_node) = match &out[..] {
            [ProtocolMessage::Rename {
                op_id,
                from,
                to,
                to_new,
                ..
            }] if from == &p("/src/x") && to == &p("/src/y") => (*op_id, file_node(to_new)),
            other => panic!("expected Rename(x -> y), got {other:?}"),
        };
        m.disconnect(ALICE);
        (op_id, to_node, t1)
    };

    // Touch `/src/y` to distinct mtime T2 (producing N2 != N1).
    let mtime2 = filetime::FileTime::from_unix_time(mtime1.unix_seconds() + 10, 0);
    filetime::set_file_mtime(local.join("y"), mtime2).unwrap();

    // Session 2: reopen Slave, replay immutable N1 -> Master commits N1, ACK lost!
    m.sub_alice();
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let replayed = reconnect_msgs
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Rename { op_id, from, to, to_new, .. }
                        if *op_id == orig_op_id
                            && from == &p("/src/x")
                            && to == &p("/src/y")
                            && file_node(to_new) == n1_node
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("Session 2 must replay immutable N1 payload (not N2): {reconnect_msgs:?}")
            });

        // Master commits N1, then Slave disconnects BEFORE receiving Accepted(N1).
        match m.handle(ALICE, replayed).unwrap() {
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                path,
                outcome: TransferOutcome::Accepted(Some(got)),
                ..
            })) if path == p("/src/y") && got == n1_node => {}
            other => panic!("expected Master Accepted(Some(N1)), got {other:?}"),
        }
        m.disconnect(ALICE);
    }

    // Touch `/src/y` again to distinct mtime T3 (producing N3 != N1, N2).
    let mtime3 = filetime::FileTime::from_unix_time(mtime1.unix_seconds() + 25, 0);
    filetime::set_file_mtime(local.join("y"), mtime3).unwrap();

    // Session 3: reopen Slave, replay immutable N1 -> Master replays Accepted(N1),
    // Slave settles with 0 pending renames, and follow-up FileAnnounce syncs T3 cleanly.
    m.sub_alice();
    m.offer(payload);
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let replayed = reconnect_msgs
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Rename { op_id, from, to, to_new, .. }
                        if *op_id == orig_op_id
                            && from == &p("/src/x")
                            && to == &p("/src/y")
                            && file_node(to_new) == n1_node
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("Session 3 must still replay immutable N1 payload (not N3): {reconnect_msgs:?}")
            });

        let master_reply = match m.handle(ALICE, replayed).unwrap() {
            MasterReply::Send(msg) => {
                assert!(matches!(
                    &msg,
                    ProtocolMessage::TransferResult(TransferResult {
                        path,
                        outcome: TransferOutcome::Accepted(Some(got)),
                        ..
                    }) if *path == p("/src/y") && *got == n1_node
                ));
                msg
            }
            other => panic!("expected Master idempotent Accepted(Some(N1)), got {other:?}"),
        };

        let follow_up = a.send_and_drain(master_reply);
        assert!(
            store.list_pending_outbound(&ck).unwrap().is_empty(),
            "Session 3 settlement must leave 0 pending outbound renames"
        );
        assert!(
            follow_up.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, basis, new, .. }
                    if path == &p("/src/y")
                        && *basis == Some(n1_node)
                        && new.content_hash() == hash_bytes(payload)
                        && new.mtime_ns() == mtime3.unix_seconds() * 1_000_000_000
            )),
            "post-settlement FORCED_SUBTREE must announce T3 mtime for /src/y: {follow_up:?}"
        );

        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, follow_up);
        assert!(results.iter().any(|r| {
            r.path == p("/src/y") && matches!(r.outcome, TransferOutcome::Accepted(Some(_)))
        }));

        let master_y = m.meta(&p("/src/y")).unwrap().expect("master /src/y indexed");
        let slave_y = a.meta("src", &p("/src/y")).unwrap().expect("slave /src/y indexed");
        assert_eq!(master_y, slave_y);
        assert_eq!(master_y.mtime_ns(), mtime3.unix_seconds() * 1_000_000_000);
        assert!(!s.central_exists("src/x"));
        assert!(!local.join("x").exists());
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

/// Round 22 Finding 2: Editing the destination `/src/y` to new content after
/// Master committed `Rename(x -> y)` with a lost ACK MUST replay `Rename` first,
/// receive `Accepted(old)` from Master's ledger, and follow up with
/// `FileAnnounce(y, new, basis=Some(old))` so live `/src/y` is `new` on BOTH
/// Master and Slave with ZERO conflict sidecars.
#[test]
fn destination_edit_after_lost_rename_ack_preserves_new_content_without_conflict() {
    use arborsync_core::{
        master::Reply as MasterReply,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
    m.sub_alice();

    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/x` = "old", rename `x -> y`, Master commits Rename,
    // disconnect BEFORE delivering ACK.
    let (orig_op_id, committed_old_node) = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let synced_meta = m.seed_file(ALICE, "src", "/src/x", b"old");
        a.offer(b"old");
        a.send(announce("src", "/src/x", synced_meta, None));

        fs::rename(local.join("x"), local.join("y")).unwrap();
        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/x"),
                    to: p("/src/y"),
                },
            )
            .unwrap();
        let (op_id, rename_msg) = match &out[..] {
            [msg @ ProtocolMessage::Rename { op_id, from, to, .. }]
                if from == &p("/src/x") && to == &p("/src/y") =>
            {
                (*op_id, msg.clone())
            }
            other => panic!("expected Rename(x -> y), got {other:?}"),
        };

        let committed_node = match m.handle(ALICE, rename_msg).unwrap() {
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                path,
                outcome: TransferOutcome::Accepted(Some(node)),
                ..
            })) if path == p("/src/y") => node,
            other => panic!("expected Master Accepted(Some(old_node)), got {other:?}"),
        };
        m.disconnect(ALICE);
        (op_id, committed_node)
    };

    // Edit `/src/y` offline to completely new content (different length & hash).
    fs::write(local.join("y"), b"brand-new-edited-content").unwrap();

    // Session 2: reopen Slave, reconnect, replay immutable Rename -> Master replays
    // Accepted(old) -> Slave emits FileAnnounce(y, new, basis=Some(old)) -> Master accepts.
    m.sub_alice();
    m.offer(b"brand-new-edited-content");
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let replayed_rename = reconnect_msgs
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Rename { op_id, from, to, to_new, .. }
                        if *op_id == orig_op_id
                            && from == &p("/src/x")
                            && to == &p("/src/y")
                            && file_node(to_new) == committed_old_node
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("expected immutable Rename replay before local edit sync: {reconnect_msgs:?}")
            });

        let master_reply = match m.handle(ALICE, replayed_rename).unwrap() {
            MasterReply::Send(msg) => {
                assert!(matches!(
                    &msg,
                    ProtocolMessage::TransferResult(TransferResult {
                        path,
                        outcome: TransferOutcome::Accepted(Some(got)),
                        ..
                    }) if *path == p("/src/y") && *got == committed_old_node
                ));
                msg
            }
            other => panic!("expected Master Accepted(Some(old)), got {other:?}"),
        };

        let follow_up = a.send_and_drain(master_reply);
        assert!(
            follow_up.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, basis, new, .. }
                    if path == &p("/src/y")
                        && *basis == Some(committed_old_node)
                        && new.content_hash() == hash_bytes(b"brand-new-edited-content")
            )),
            "expected FileAnnounce(/src/y, new, basis=Some(old)), got {follow_up:?}"
        );

        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, follow_up);
        assert!(results.iter().any(|r| {
            r.path == p("/src/y") && matches!(r.outcome, TransferOutcome::Accepted(Some(_)))
        }));

        assert_eq!(
            fs::read(s.central_root().join("src/y")).unwrap(),
            b"brand-new-edited-content"
        );
        assert_eq!(fs::read(local.join("y")).unwrap(), b"brand-new-edited-content");
        assert!(!s.central_exists("src/x"));
        assert!(!local.join("x").exists());

        // ZERO conflict sidecars anywhere in local or central `/src`.
        let local_names: Vec<String> = fs::read_dir(&local)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with(".arborsync"))
            .collect();
        let central_names: Vec<String> = fs::read_dir(s.central_root().join("src"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with(".arborsync"))
            .collect();
        assert_eq!(local_names, vec!["y".to_string()]);
        assert_eq!(central_names, vec!["y".to_string()]);
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

/// Round 22 Finding 3: A committed operation in `COMMITTED_OPERATIONS` MUST
/// survive > 4,096 subsequent commits for the same checkout while the slave's
/// `settled_op_seq` remains below it, replay `Accepted` cleanly on reconnect,
/// and then be reclaimed once the slave advances and sends `OpWatermark`.
#[test]
fn committed_operation_survives_over_4096_subsequent_commits_until_watermark_advances() {
    use arborsync_core::{
        master::Reply as MasterReply,
        protocol::{JournalPosition, OperationId},
        storage::{CheckoutId, CommittedOpOutcome, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (master_store, mut m) = open_persistent_master(&s, &cfg_path);
    m.sub_alice();

    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");
    let payload = b"survives-4100-commits";

    // Session 1: sync `/src/x`, rename `x -> y` (seq=1), Master commits Rename,
    // disconnect before ACK so `settled_op_seq == 0`.
    let (orig_op_id, committed_node) = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let synced_meta = m.seed_file(ALICE, "src", "/src/x", payload);
        a.offer(payload);
        a.send(announce("src", "/src/x", synced_meta, None));

        fs::rename(local.join("x"), local.join("y")).unwrap();
        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/x"),
                    to: p("/src/y"),
                },
            )
            .unwrap();
        let (op_id, rename_msg) = match &out[..] {
            [msg @ ProtocolMessage::Rename { op_id, from, to, .. }]
                if from == &p("/src/x") && to == &p("/src/y") =>
            {
                let id = op_id.expect("durable rename must carry Some(op_id)");
                let pos = id.position().expect("fresh rename must be Positioned");
                assert_eq!(pos.seq_u64(), 1, "first durable op must have seq == 1");
                (id, msg.clone())
            }
            other => panic!("expected Rename(x -> y), got {other:?}"),
        };

        let node = match m.handle(ALICE, rename_msg).unwrap() {
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                path,
                outcome: TransferOutcome::Accepted(Some(node)),
                ..
            })) if path == p("/src/y") => node,
            other => panic!("expected Master Accepted, got {other:?}"),
        };
        m.disconnect(ALICE);
        (op_id, node)
    };

    // Commit 4,100 subsequent operations for ("dev-alice", "src") in the same
    // generation while `seq = 1` remains unsettled (`settled_op_seq == 0`).
    const EXTRA_OPS: u64 = 4_100;
    let total_seq = 1 + EXTRA_OPS;
    let orig_gen = orig_op_id.position().unwrap().generation_u64();
    master_store
        .write_batch(|batch| {
            for seq in 2..=total_seq {
                let op = OperationId::from_position(JournalPosition::new(orig_gen, seq).unwrap());
                batch.put_committed_operation(
                    "dev-alice",
                    "src",
                    op,
                    &CommittedOpOutcome::DeleteAccepted {
                        path: p(&format!("/src/bulk-{seq}")),
                    },
                )?;
            }
            Ok(())
        })
        .unwrap();
    // Advance slave's monotonic op_seq counter past 4,101 (simulating 4,100 later
    // ops that settled while seq=1 stayed pending so watermark stays 0 until seq=1 settles).
    {
        let store = RedbStorage::open(&db_path).unwrap();
        store
            .write_batch(|batch| {
                let tmp = p("/src/bulk-settled");
                let basis = arborsync_core::DurableDeleteBasis::Leaf(
                    arborsync_core::FileNode::from_bytes([0u8; 32]),
                );
                for _ in 2..=total_seq {
                    let del = batch.enqueue_pending_delete(&ck, tmp.clone(), basis)?;
                    batch.settle_pending_delete(&ck, &tmp, del.op_id())?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap(),
            arborsync_core::CheckoutWatermark {
                generation: orig_gen,
                settled_seq: 0,
                legacy_ops_settled: true,
            },
            "watermark must stay at 0 while seq=1 is unsettled"
        );
    }
    assert_eq!(
        master_store
            .count_committed_operations("dev-alice", "src")
            .unwrap(),
        total_seq as usize
    );

    // Session 2: reopen Slave, subscribe (carrying settled_op_seq == 0), replay seq=1.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let sub_msg = a.subscribe();
        match &sub_msg {
            ProtocolMessage::Subscribe { checkouts, .. } => {
                assert_eq!(checkouts.len(), 1);
                assert_eq!(checkouts[0].op_generation, orig_gen);
                assert_eq!(checkouts[0].settled_op_seq, 0);
                assert!(checkouts[0].legacy_ops_settled);
            }
            other => panic!("expected Subscribe, got {other:?}"),
        }
        let ack = match m.handle(ALICE, sub_msg).unwrap() {
            MasterReply::Send(ack @ ProtocolMessage::SubscribeAck { .. }) => ack,
            other => panic!("expected SubscribeAck, got {other:?}"),
        };
        assert_eq!(
            master_store
                .count_committed_operations("dev-alice", "src")
                .unwrap(),
            total_seq as usize,
            "Subscribe with settled_op_seq == 0 must not evict any entries"
        );

        let mut reconnect_msgs = a.send(ack);
        reconnect_msgs.extend(a.finish_crawl().unwrap());
        let replayed_rename = reconnect_msgs
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Rename { op_id, from, to, .. }
                        if *op_id == Some(orig_op_id)
                            && from == &p("/src/x")
                            && to == &p("/src/y")
                )
            })
            .cloned()
            .unwrap_or_else(|| panic!("expected replayed Rename(seq=1): {reconnect_msgs:?}"));

        // Master MUST still replay Accepted(Some(committed_node)) without resurrecting `/src/x`!
        let master_accept = match m.handle(ALICE, replayed_rename).unwrap() {
            MasterReply::Send(msg) => {
                assert!(matches!(
                    &msg,
                    ProtocolMessage::TransferResult(TransferResult {
                        path,
                        outcome: TransferOutcome::Accepted(Some(got)),
                        ..
                    }) if *path == p("/src/y") && *got == committed_node
                ));
                msg
            }
            other => panic!("expected Master Accepted(Some(committed_node)), got {other:?}"),
        };

        // Settling seq=1 advances watermark from 0 to 4,101 (>= OP_WATERMARK_BATCH),
        // emitting ProtocolMessage::OpWatermark!
        let follow_up = a.send_and_drain(master_accept);
        let watermark_msg = follow_up
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::OpWatermark {
                        checkout_id,
                        generation,
                        settled_seq,
                        legacy_ops_settled,
                    } if checkout_id == "src"
                        && *generation == orig_gen
                        && *settled_seq == total_seq
                        && *legacy_ops_settled
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("expected OpWatermark(settled_seq={total_seq}) after settling seq=1: {follow_up:?}")
            });

        assert!(matches!(
            m.handle(ALICE, watermark_msg).unwrap(),
            MasterReply::Quiet
        ));
        assert_eq!(
            master_store
                .count_committed_operations("dev-alice", "src")
                .unwrap(),
            0,
            "Master must reclaim all 4,101 ledger entries once OpWatermark advances"
        );
        assert!(!s.central_exists("src/x"));
        assert_eq!(fs::read(s.central_root().join("src/y")).unwrap(), payload);
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());

        // Also verify abandoned stale generations are reclaimed on Subscribe.
        let stale_gen = orig_gen.wrapping_add(1).max(1);
        master_store
            .put_committed_operation(
                "dev-alice",
                "src",
                OperationId::from_position(JournalPosition::new(stale_gen, 1).unwrap()),
                &CommittedOpOutcome::DeleteAccepted {
                    path: p("/src/stale"),
                },
            )
            .unwrap();
        assert_eq!(
            master_store
                .count_committed_operations("dev-alice", "src")
                .unwrap(),
            1
        );
        let resub = a.subscribe();
        assert!(matches!(
            m.handle(ALICE, resub).unwrap(),
            MasterReply::Send(ProtocolMessage::SubscribeAck { .. })
        ));
        assert_eq!(
            master_store
                .count_committed_operations("dev-alice", "src")
                .unwrap(),
            0,
            "Subscribe must reclaim abandoned operation generations"
        );
    }
}

/// Round 22 Finding 4: A legacy database fixture containing a directory
/// `PendingRename(/src/d -> /src/e)` whose moved descendants live under the
/// destination namespace (`LAST_SYNCED[/src/e/x]`, `LAST_SYNCED[/src/e/sub]` +
/// `META[/src/e/sub]` with mode `0o750`) migrates cleanly on reopen, and when
/// `e` is removed offline and Master rejects the rename due to a `/src/e`
/// conflict, Slave emits `/src/d/x`, `/src/d/sub` (preserving `DirCasBasis`
/// mode `0o750`), and `/src/d` in deepest-first order and Master deletes all
/// three cleanly.
#[test]
fn migrated_legacy_directory_rename_recovers_destination_descendants_on_rejection() {
    use arborsync_core::{
        CanonicalPath, DurableDeleteBasis, DurableOutboundOp, FileMetadata, FileNode,
        PendingRename, SubtreeFallback,
        master::Reply as MasterReply,
        storage::{CheckoutId, RedbStorage},
    };
    use redb::{Database, ReadableTable, TableDefinition};
    use serde::Serialize;

    #[derive(Serialize)]
    #[allow(dead_code)]
    enum LegacyDeleteBasis40e65e6 {
        Leaf(FileNode),
        Directory { basis: FileNode, mode: u32 },
    }

    #[derive(Serialize)]
    struct LegacyDeleteEntry40e65e6 {
        path: CanonicalPath,
        basis: LegacyDeleteBasis40e65e6,
    }

    #[derive(Serialize)]
    #[allow(dead_code)]
    enum LegacyPendingOutboundGrouped {
        Delete {
            root: CanonicalPath,
            entries: Vec<LegacyDeleteEntry40e65e6>,
        },
        Rename {
            from: CanonicalPath,
            to: CanonicalPath,
            from_basis: FileNode,
            from_dir_mode: Option<u32>,
            to_new: FileMetadata,
        },
    }

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
    m.sub_both();
    let _ = m.poll(ALICE);
    let _ = m.poll(BACKUP);

    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Step 1: seed `/src/d`, `/src/d/x`, and `/src/d/sub` (mode 0o750) on Master
    // and Slave, then rename `d -> e` locally leaving Rename undelivered.
    let (dir_meta, moved_dir_meta) = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        sync_dir_and_child_from_master(
            &mut m,
            ALICE,
            &mut a,
            "src",
            "/src/d",
            "/src/d/x",
            b"migrated-child-bytes",
        );
        let sub_meta = FileMetadata::directory(1_700_000_000_000_000_000, 0o040750);
        m.expect_cas_accept(ALICE, announce("src", "/src/d/sub", sub_meta.clone(), None));
        let _ = a.send(announce("src", "/src/d/sub", sub_meta, None));
        let _ = m.poll(BACKUP);

        let dir_meta = a.meta("src", &p("/src/d")).unwrap().unwrap();
        assert_eq!(
            a.meta("src", &p("/src/d/sub")).unwrap().unwrap().mode() & 0o777,
            0o750
        );

        fs::rename(local.join("d"), local.join("e")).unwrap();
        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/d"),
                    to: p("/src/e"),
                },
            )
            .unwrap();
        let to_new = match &out[..] {
            [ProtocolMessage::Rename {
                from, to, to_new, ..
            }] if from == &p("/src/d") && to == &p("/src/e") => to_new.clone(),
            other => panic!("expected Rename(d -> e), got {other:?}"),
        };
        // Verify destination-namespace metadata & last_synced exist for `/src/e/x` and `/src/e/sub`.
        assert!(a.last_synced("src", &p("/src/e/x")).unwrap().is_some());
        assert!(a.last_synced("src", &p("/src/e/sub")).unwrap().is_some());
        assert_eq!(
            a.meta("src", &p("/src/e/sub")).unwrap().unwrap().mode() & 0o777,
            0o750
        );
        (dir_meta, to_new)
    };

    // Step 2: rewrite `PENDING_OUTBOUND` to the legacy `40e65e6` grouped Rename row
    // and clear `pending_outbound_schema_version` to simulate upgrading from a legacy DB.
    {
        const SCHEMA_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("schema_meta");
        const PENDING_OUTBOUND: TableDefinition<&[u8], &[u8]> =
            TableDefinition::new("pending_outbound");

        let db = Database::open(&db_path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut schema = txn.open_table(SCHEMA_META).unwrap();
            schema
                .remove(b"pending_outbound_schema_version".as_slice())
                .unwrap();
        }
        {
            let mut pending = txn.open_table(PENDING_OUTBOUND).unwrap();
            let existing: Vec<Vec<u8>> = pending
                .iter()
                .unwrap()
                .map(|row| row.unwrap().0.value().to_vec())
                .collect();
            for key in existing {
                pending.remove(key.as_slice()).unwrap();
            }

            let legacy_row = LegacyPendingOutboundGrouped::Rename {
                from: p("/src/d"),
                to: p("/src/e"),
                from_basis: file_node(&dir_meta),
                from_dir_mode: Some(dir_meta.mode()),
                to_new: moved_dir_meta,
            };
            let mut key = b"src".to_vec();
            key.push(0);
            key.extend_from_slice(b"/src/d");
            let val =
                bincode::serde::encode_to_vec(&legacy_row, bincode::config::standard()).unwrap();
            pending.insert(key.as_slice(), val.as_slice()).unwrap();
        }
        txn.commit().unwrap();
    }

    // Step 3: remove `e` offline, and let BACKUP create `/src/e` on Master so
    // Alice's replayed Rename(/src/d -> /src/e) will be rejected!
    fs::remove_dir_all(local.join("e")).unwrap();
    let _ = m.seed_file(BACKUP, "bak", "/src/e", b"conflict-at-e");
    let _ = m.poll(ALICE);

    // Step 4: reopen Slave (runs ASPO v3 destination-namespace migration),
    // subscribe, Master rejects Rename, and Slave emits `/src/d/x`, `/src/d/sub`
    // (with mode 0o750 DirCasBasis), and `/src/d` deepest-first.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        match store.get_pending_outbound(&ck, &p("/src/d")).unwrap() {
            Some(DurableOutboundOp::Rename(PendingRename::Subtree(ref sub))) => {
                match sub.fallback() {
                    SubtreeFallback::Complete(specs) => {
                        let paths: Vec<CanonicalPath> =
                            specs.iter().map(|s| s.path().clone()).collect();
                        assert!(paths.contains(&p("/src/d/x")));
                        assert!(paths.contains(&p("/src/d/sub")));
                        assert_eq!(paths.last(), Some(&p("/src/d")));
                        let sub_spec = specs
                            .iter()
                            .find(|s| s.path() == &p("/src/d/sub"))
                            .expect("/src/d/sub fallback spec");
                        assert!(matches!(
                            sub_spec.basis(),
                            DurableDeleteBasis::Directory { mode, .. } if mode & 0o777 == 0o750
                        ));
                    }
                    other => panic!("expected Complete fallback after migration, got {other:?}"),
                }
            }
            other => panic!("expected migrated PendingRename::Subtree, got {other:?}"),
        }

        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let replayed_rename = reconnect_msgs
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Rename { op_id, from, to, .. }
                        if op_id.is_some() && from == &p("/src/d") && to == &p("/src/e")
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("expected migrated Rename(/src/d -> /src/e) replay: {reconnect_msgs:?}")
            });

        let master_reject = match m.handle(ALICE, replayed_rename).unwrap() {
            MasterReply::Send(msg) => {
                assert!(matches!(
                    &msg,
                    ProtocolMessage::TransferResult(TransferResult {
                        path,
                        outcome: TransferOutcome::Rejected(Some(_)),
                        ..
                    }) if *path == p("/src/e")
                ));
                msg
            }
            other => panic!("expected Master Rejected(/src/e), got {other:?}"),
        };

        let follow_up = a.send_and_drain(master_reject);
        let del_x_pos = follow_up
            .iter()
            .position(|msg| matches!(msg, ProtocolMessage::Delete { path, .. } if path == &p("/src/d/x")))
            .unwrap_or_else(|| panic!("missing Delete(/src/d/x): {follow_up:?}"));
        let del_sub_pos = follow_up
            .iter()
            .position(|msg| matches!(msg, ProtocolMessage::Delete { path, .. } if path == &p("/src/d/sub")))
            .unwrap_or_else(|| panic!("missing Delete(/src/d/sub): {follow_up:?}"));
        let del_d_pos = follow_up
            .iter()
            .position(|msg| matches!(msg, ProtocolMessage::Delete { path, .. } if path == &p("/src/d")))
            .unwrap_or_else(|| panic!("missing Delete(/src/d): {follow_up:?}"));
        assert!(
            del_x_pos < del_d_pos && del_sub_pos < del_d_pos,
            "descendants /src/d/x and /src/d/sub must be emitted strictly BEFORE /src/d: {follow_up:?}"
        );
        assert!(matches!(
            store.get_pending_outbound(&ck, &p("/src/d/sub")).unwrap(),
            Some(DurableOutboundOp::Delete(ref del))
                if matches!(del.basis(), DurableDeleteBasis::Directory { mode, .. } if mode & 0o777 == 0o750)
        ));

        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, follow_up);
        for target in ["/src/d/x", "/src/d/sub", "/src/d"] {
            assert!(
                results
                    .iter()
                    .any(|r| r.path == p(target) && r.outcome == TransferOutcome::Accepted(None)),
                "Master must delete {target}: {results:?}"
            );
        }
        assert!(!s.central_exists("src/d/x"));
        assert!(!s.central_exists("src/d/sub"));
        assert!(!s.central_exists("src/d"));
        assert_eq!(
            fs::read(s.central_root().join("src/e")).unwrap(),
            b"conflict-at-e"
        );
        assert_eq!(fs::read(local.join("e")).unwrap(), b"conflict-at-e");
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

/// Round 22 Finding 5: `Slave::take_status()` MUST be strictly observational
/// and never swallow an unblocked outbound pump after an `ApplyMetaJob` is
/// dropped; calling `take_status()` after dropping an `ApplyMetaJob` must
/// report `pending == 0` while leaving `reap_dead_inbound_meta()` able to pump
/// the previously blocked local edit.
#[test]
fn take_status_after_dropped_apply_meta_job_does_not_swallow_unblocked_pump() {
    use arborsync_core::slave::{LinkState, SlaveStep};

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());

    // 1. Start an ApplyMetaJob on `/src/x`.
    let x_host = a.local("src").join("x");
    fs::write(&x_host, b"same-bytes").unwrap();
    set_mtime_ns(&x_host, 1_700_000_000_000_000_000);
    let incoming_x = announce(
        "src",
        "/src/x",
        file_meta_at(b"same-bytes", 1_700_000_123_000_000_000, 0o100644),
        None,
    );
    let SlaveStep::ApplyMeta { job, .. } = a.step(incoming_x).unwrap() else {
        panic!("expected SlaveStep::ApplyMeta for byte-matching local file");
    };
    assert_eq!(a.take_status(LinkState::offline(0)).queues.pending, 1);

    // 2. Queue a local edit blocked by the live InboundMeta claim.
    fs::write(&x_host, b"local-edit-blocked-by-meta").unwrap();
    let blocked = a.note_local("src", LocalEvent::Changed(p("/src/x"))).unwrap();
    assert!(
        blocked.is_empty(),
        "live ApplyMetaJob must block local edit: {blocked:?}"
    );

    // 3. Drop the ApplyMetaJob abnormally.
    drop(job);

    // 4. Call take_status(): must report pending == 0 observationally without
    // swallowing the unblocked pump.
    let status = a.take_status(LinkState::offline(0));
    assert_eq!(
        status.queues.pending, 0,
        "dropped ApplyMetaJob must report pending == 0 in take_status()"
    );

    // 5. Call reap_dead_inbound_meta() + drain queued hashes: MUST emit FileAnnounce
    // for the previously blocked local edit!
    let mut pumped = a.reap_dead_inbound_meta().unwrap();
    pumped.extend(a.finish_crawl().unwrap());
    assert!(
        pumped.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/x")
                    && new.content_hash() == hash_bytes(b"local-edit-blocked-by-meta")
        )),
        "reap_dead_inbound_meta() after take_status() must pump blocked local edit: {pumped:?}"
    );
}

/// Round 22 Finding 5 (companion): Even when another actor call (such as an
/// unrelated `RootAck` step or `reuse_matching_inbound_meta` on a dropped
/// claim) reaps a dead `InboundMeta` claim before `reap_dead_inbound_meta()`
/// runs, `OperationRegistry::needs_pump` stays set until
/// `pump_outbound_batch_into` drains the unblocked dirty path.
#[test]
fn intervening_step_after_dropped_apply_meta_job_preserves_needs_pump() {
    use arborsync_core::{
        hash::SubtreeRoot,
        slave::{Reply as SlaveReply, SlaveStep},
    };

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());

    // Case A: Intervening unrelated `RootAck { matched: true }` step runs after drop.
    let x_host = a.local("src").join("x");
    fs::write(&x_host, b"same-bytes-x").unwrap();
    set_mtime_ns(&x_host, 1_700_000_000_000_000_000);
    let incoming_x = announce(
        "src",
        "/src/x",
        file_meta_at(b"same-bytes-x", 1_700_000_123_000_000_000, 0o100644),
        None,
    );
    let SlaveStep::ApplyMeta { job: job_x, .. } = a.step(incoming_x).unwrap() else {
        panic!("expected SlaveStep::ApplyMeta for /src/x");
    };

    fs::write(&x_host, b"unblocked-after-root-ack").unwrap();
    assert!(
        a.note_local("src", LocalEvent::Changed(p("/src/x")))
            .unwrap()
            .is_empty()
    );

    drop(job_x);

    // Unrelated RootAck runs `step_message_inner`, which calls
    // `self.outbound.reap_dead_inbound_meta()` without pumping outbound.
    let ack_step = a
        .step(ProtocolMessage::RootAck {
            checkout_id: "src".into(),
            path: p("/src"),
            matched: true,
            master_root: SubtreeRoot::ZERO,
        })
        .unwrap();
    assert!(matches!(ack_step, SlaveStep::Reply(SlaveReply::Send(ref v)) if v.is_empty()));

    // `needs_pump` must still be true so `reap_dead_inbound_meta()` pumps `/src/x`!
    let mut pumped_x = a.reap_dead_inbound_meta().unwrap();
    pumped_x.extend(a.finish_crawl().unwrap());
    assert!(
        pumped_x.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/x")
                    && new.content_hash() == hash_bytes(b"unblocked-after-root-ack")
        )),
        "reap_dead_inbound_meta() must still pump after intervening RootAck step: {pumped_x:?}"
    );

    // Case B: Intervening retry on `/src/y` hits `reuse_matching_inbound_meta`
    // while `/src/y` is dropped and another path `/src/z` is blocked on `/src/y`
    // (or `/src/y` itself is edited on disk with a different length so retry falls
    // back to a different step / blocked edit on `/src/y`).
    let y_host = a.local("src").join("y");
    fs::write(&y_host, b"same-bytes-y").unwrap();
    set_mtime_ns(&y_host, 1_700_000_000_000_000_000);
    let incoming_y = announce(
        "src",
        "/src/y",
        file_meta_at(b"same-bytes-y", 1_700_000_222_000_000_000, 0o100644),
        None,
    );
    let SlaveStep::ApplyMeta { job: job_y, .. } = a.step(incoming_y).unwrap() else {
        panic!("expected SlaveStep::ApplyMeta for /src/y");
    };
    fs::write(&y_host, b"unblocked-after-outcome-drop").unwrap();
    assert!(
        a.note_local("src", LocalEvent::Changed(p("/src/y")))
            .unwrap()
            .is_empty()
    );
    let outcome_y = job_y.run();
    drop(outcome_y);

    // Another unrelated RootAck reaps `outcome_y` before `reap_dead_inbound_meta()`.
    let _ = a
        .step(ProtocolMessage::RootAck {
            checkout_id: "src".into(),
            path: p("/src"),
            matched: true,
            master_root: SubtreeRoot::ZERO,
        })
        .unwrap();

    let mut pumped_y = a.reap_dead_inbound_meta().unwrap();
    pumped_y.extend(a.finish_crawl().unwrap());
    assert!(
        pumped_y.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, .. }
                if path == &p("/src/y")
                    && new.content_hash() == hash_bytes(b"unblocked-after-outcome-drop")
        )),
        "reap_dead_inbound_meta() must pump after dropped ApplyMetaOutcome + intervening RootAck: {pumped_y:?}"
    );
}

/// Round 23 Finding 1: Upgrading an on-disk ASPO v2 Slave DB and ASCO v1 Master
/// DB for a committed rename `/src/x -> /src/y` whose ACK was lost must preserve
/// the 16-byte `OperationId::Legacy` identity across both upgrades, report
/// `CheckoutRef.legacy_ops_settled == false` on `Subscribe` so Master retains
/// its migrated `0x03` legacy row, replay `Accepted(Some(to_node))` without
/// resurrecting `/src/x`, and emit `OpWatermark { legacy_ops_settled: true }` on
/// settlement so Master reclaims the `0x03` legacy ledger row.
#[test]
fn upgraded_aspo_v2_slave_and_asco_v1_master_preserve_rename_identity_and_reclaim_legacy() {
    use arborsync_core::{
        CanonicalPath, CommittedOpOutcome, DurableOutboundOp, FileNode, OperationId, RenameEvidence,
        master::Reply as MasterReply,
        protocol::CheckoutRef,
        storage::{CheckoutId, RedbStorage},
    };
    use redb::{Database, ReadableTable, TableDefinition};
    use serde::Serialize;

    #[derive(Serialize)]
    struct LegacyLeafRenameV2 {
        op_id: [u8; 16],
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        expected_to_node: FileNode,
        evidence: RenameEvidence,
    }

    #[derive(Serialize)]
    enum LegacyPendingOutboundV2 {
        #[allow(dead_code)]
        Delete(()),
        LeafRename(LegacyLeafRenameV2),
    }

    #[derive(Serialize)]
    struct LegacyAscoV1 {
        seq: u64,
        outcome: CommittedOpOutcome,
    }

    const SCHEMA_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("schema_meta");
    const PENDING_OUTBOUND: TableDefinition<&[u8], &[u8]> = TableDefinition::new("pending_outbound");
    const PENDING_OUTBOUND_SEQ: TableDefinition<&[u8], &[u8]> =
        TableDefinition::new("pending_outbound_seq");
    const COMMITTED_OPERATIONS: TableDefinition<&[u8], &[u8]> =
        TableDefinition::new("committed_operations");

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let local = s.add_checkout("dev-alice", "src");
    let slave_db_path = s.slave_db("dev-alice");
    let master_db_path = s.master_db();
    let ck = CheckoutId::new("src");
    let legacy_raw_id = [0x42u8; 16];
    let legacy_op_id = OperationId::legacy(legacy_raw_id).unwrap();
    let payload = b"round23-legacy-rename-payload";

    // Step 1: Create initial synced state `/src/x`, rename `/src/x -> /src/y` on
    // Slave, commit the rename on Master, and drop the ACK before Slave sees it.
    let (from_basis, committed_to_node, to_meta) = {
        let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
        let slave_store = RedbStorage::open(&slave_db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            slave_store,
            MemoryContent::new(),
        );
        let sub = a.subscribe();
        let ack = match m.handle(ALICE, sub).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected SubscribeAck, got {other:?}"),
        };
        let _ = a.send(ack);
        let _ = a.finish_crawl().unwrap();

        let x_meta = m.seed_file(ALICE, "src", "/src/x", payload);
        a.offer(payload);
        a.send(announce("src", "/src/x", x_meta.clone(), None));
        let from_basis = file_node(&x_meta);

        fs::rename(local.join("x"), local.join("y")).unwrap();
        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/x"),
                    to: p("/src/y"),
                },
            )
            .unwrap();
        let (rename_msg, to_meta) = match &out[..] {
            [msg @ ProtocolMessage::Rename { from, to, to_new, .. }]
                if from == &p("/src/x") && to == &p("/src/y") =>
            {
                (msg.clone(), to_new.clone())
            }
            other => panic!("expected Rename(/src/x -> /src/y), got {other:?}"),
        };
        let committed_to_node = match m.handle(ALICE, rename_msg).unwrap() {
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                path,
                outcome: TransferOutcome::Accepted(Some(node)),
                ..
            })) if path == p("/src/y") => node,
            other => panic!("expected Master Accepted(Some(node)), got {other:?}"),
        };
        assert!(!s.central_exists("src/x"));
        assert_eq!(fs::read(s.central_root().join("src/y")).unwrap(), payload);
        (from_basis, committed_to_node, to_meta)
    };

    // Step 2: Downgrade Slave DB's PENDING_OUTBOUND to on-disk ASPO v2 with
    // 16-byte `legacy_raw_id`, and downgrade Master DB's COMMITTED_OPERATIONS
    // to on-disk ASCO v1 (`0x00` row + legacy `0x01`/`0x02` FIFO rows).
    {
        let db = Database::open(&slave_db_path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut schema = txn.open_table(SCHEMA_META).unwrap();
            schema
                .insert(
                    b"pending_outbound_schema_version".as_slice(),
                    2u16.to_le_bytes().as_slice(),
                )
                .unwrap();
            let _ = schema.remove(b"outbound_op_seq\0src".as_slice()).unwrap();
        }
        {
            let mut pending = txn.open_table(PENDING_OUTBOUND).unwrap();
            let existing: Vec<Vec<u8>> = pending
                .iter()
                .unwrap()
                .map(|r| r.unwrap().0.value().to_vec())
                .collect();
            for key in existing {
                pending.remove(key.as_slice()).unwrap();
            }
            let mut key = b"src".to_vec();
            key.push(0);
            key.extend_from_slice(b"/src/x");
            let mut val = Vec::new();
            val.extend_from_slice(b"ASPO");
            val.extend_from_slice(&2u16.to_le_bytes());
            let body = bincode::serde::encode_to_vec(
                LegacyPendingOutboundV2::LeafRename(LegacyLeafRenameV2 {
                    op_id: legacy_raw_id,
                    from: p("/src/x"),
                    to: p("/src/y"),
                    from_basis,
                    expected_to_node: committed_to_node,
                    evidence: RenameEvidence::from_metadata(&to_meta),
                }),
                bincode::config::standard(),
            )
            .unwrap();
            val.extend_from_slice(&body);
            pending.insert(key.as_slice(), val.as_slice()).unwrap();
        }
        {
            let mut seq_tbl = txn.open_table(PENDING_OUTBOUND_SEQ).unwrap();
            let existing: Vec<Vec<u8>> = seq_tbl
                .iter()
                .unwrap()
                .map(|r| r.unwrap().0.value().to_vec())
                .collect();
            for key in existing {
                seq_tbl.remove(key.as_slice()).unwrap();
            }
        }
        txn.commit().unwrap();
    }
    {
        let db = Database::open(&master_db_path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut schema = txn.open_table(SCHEMA_META).unwrap();
            let _ = schema
                .remove(b"committed_ops_schema_version".as_slice())
                .unwrap();
        }
        {
            let mut committed = txn.open_table(COMMITTED_OPERATIONS).unwrap();
            let existing: Vec<Vec<u8>> = committed
                .iter()
                .unwrap()
                .map(|r| r.unwrap().0.value().to_vec())
                .collect();
            for key in existing {
                committed.remove(key.as_slice()).unwrap();
            }
            let mut key = vec![0x00];
            key.extend_from_slice(b"dev-alice\0src\0");
            key.extend_from_slice(&legacy_raw_id);
            let mut val = Vec::new();
            val.extend_from_slice(b"ASCO");
            val.extend_from_slice(&1u16.to_le_bytes());
            let body = bincode::serde::encode_to_vec(
                LegacyAscoV1 {
                    seq: 1,
                    outcome: CommittedOpOutcome::RenameAccepted {
                        from: p("/src/x"),
                        to: p("/src/y"),
                        to_node: committed_to_node,
                    },
                },
                bincode::config::standard(),
            )
            .unwrap();
            val.extend_from_slice(&body);
            committed.insert(key.as_slice(), val.as_slice()).unwrap();
            committed
                .insert(
                    b"\x01dev-alice\0src\0\0\0\0\0\0\0\0\x01".as_slice(),
                    legacy_raw_id.as_slice(),
                )
                .unwrap();
            committed
                .insert(
                    b"\x02dev-alice\0src".as_slice(),
                    2u64.to_le_bytes().as_slice(),
                )
                .unwrap();
        }
        txn.commit().unwrap();
    }

    // Step 3: Reopen both Master and Slave (atomic ASCO v3 and ASPO v4 upgrades),
    // subscribe, replay legacy Rename, settle, and reclaim legacy ledger entry.
    {
        let (master_store, mut m) = open_persistent_master(&s, &cfg_path);
        assert_eq!(
            master_store
                .count_committed_operations("dev-alice", "src")
                .unwrap(),
            1,
            "ASCO v1 row must migrate to 0x03 ASCO v3"
        );
        let slave_store = RedbStorage::open(&slave_db_path).unwrap();
        assert!(matches!(
            slave_store.get_pending_outbound(&ck, &p("/src/x")).unwrap(),
            Some(DurableOutboundOp::Rename(ref ren)) if ren.op_id() == legacy_op_id
        ));

        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            slave_store.clone(),
            MemoryContent::new(),
        );
        let sub = a.subscribe();
        assert!(
            matches!(
                &sub,
                ProtocolMessage::Subscribe { checkouts, .. }
                    if matches!(
                        &checkouts[..],
                        [CheckoutRef { id, legacy_ops_settled: false, .. }] if id == "src"
                    )
            ),
            "Subscribe must advertise legacy_ops_settled == false while legacy op is pending: {sub:?}"
        );
        let sub_ack = match m.handle(ALICE, sub).unwrap() {
            MasterReply::Send(msg @ ProtocolMessage::SubscribeAck { .. }) => msg,
            other => panic!("expected SubscribeAck, got {other:?}"),
        };
        assert_eq!(
            master_store
                .count_committed_operations("dev-alice", "src")
                .unwrap(),
            1,
            "Master MUST retain migrated 0x03 legacy row while legacy_ops_settled == false"
        );

        let mut reconnect_msgs = a.send(sub_ack);
        reconnect_msgs.extend(a.finish_crawl().unwrap());
        let replayed_rename = reconnect_msgs
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Rename { op_id, from, to, .. }
                        if *op_id == Some(legacy_op_id)
                            && from == &p("/src/x")
                            && to == &p("/src/y")
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("expected replayed legacy Rename({legacy_op_id:?}): {reconnect_msgs:?}")
            });

        let master_accept = match m.handle(ALICE, replayed_rename).unwrap() {
            MasterReply::Send(msg) => {
                assert!(matches!(
                    &msg,
                    ProtocolMessage::TransferResult(TransferResult {
                        path,
                        outcome: TransferOutcome::Accepted(Some(got)),
                        ..
                    }) if *path == p("/src/y") && *got == committed_to_node
                ));
                msg
            }
            other => panic!("expected Master Accepted(Some(committed_to_node)), got {other:?}"),
        };

        let follow_up = a.send_and_drain(master_accept);
        let watermark = follow_up
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::OpWatermark {
                        checkout_id,
                        legacy_ops_settled: true,
                        ..
                    } if checkout_id == "src"
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("expected OpWatermark(legacy_ops_settled: true) after settling legacy op: {follow_up:?}")
            });

        assert!(matches!(
            m.handle(ALICE, watermark).unwrap(),
            MasterReply::Quiet
        ));
        assert_eq!(
            master_store
                .count_committed_operations("dev-alice", "src")
                .unwrap(),
            0,
            "Master must reclaim 0x03 legacy row once OpWatermark reports legacy_ops_settled == true"
        );
        assert!(!s.central_exists("src/x"));
        assert!(!local.join("x").exists());
        assert_eq!(fs::read(s.central_root().join("src/y")).unwrap(), payload);
        assert_eq!(fs::read(local.join("y")).unwrap(), payload);
        assert!(slave_store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

/// Round 23 Finding 2: Recreating `/src/x = new` offline after Master already
/// committed `Delete(/src/x)` (whose ACK was lost) must replay `Delete(/src/x)`
/// FIRST on reconnect, settle Master's idempotent `Accepted(None)`, and then
/// announce `/src/x = new` with `basis: None` without any conflict sidecar.
#[test]
fn recreating_file_after_lost_delete_ack_announces_creation_without_conflict() {
    use arborsync_core::{
        master::Reply as MasterReply,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
    let local = s.add_checkout("dev-alice", "src");
    let slave_db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/x = old`, delete `/src/x`, deliver Delete to Master
    // so Master commits it, then disconnect BEFORE Slave receives Accepted(None).
    let orig_op_id = {
        let store = RedbStorage::open(&slave_db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let sub = a.subscribe();
        let ack = match m.handle(ALICE, sub).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected SubscribeAck, got {other:?}"),
        };
        let _ = a.send(ack);
        let _ = a.finish_crawl().unwrap();

        let old_meta = m.seed_file(ALICE, "src", "/src/x", b"old");
        a.offer(b"old");
        a.send(announce("src", "/src/x", old_meta, None));

        fs::remove_file(local.join("x")).unwrap();
        let del_msgs = a.note_local("src", LocalEvent::Removed(p("/src/x"))).unwrap();
        let (del_msg, op_id) = match &del_msgs[..] {
            [msg @ ProtocolMessage::Delete { path, op_id: Some(op_id), .. }]
                if path == &p("/src/x") =>
            {
                (msg.clone(), *op_id)
            }
            other => panic!("expected Delete(/src/x) with op_id, got {other:?}"),
        };
        assert!(matches!(
            m.handle(ALICE, del_msg).unwrap(),
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                path,
                outcome: TransferOutcome::Accepted(None),
                ..
            })) if path == p("/src/x")
        ));
        assert!(!s.central_exists("src/x"));
        assert!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_some());
        op_id
    };

    // Offline: recreate `/src/x = new` on disk.
    fs::write(local.join("x"), b"new").unwrap();

    // Session 2: reopen Slave, verify pre-SubscribeAck rescan does NOT cancel
    // PendingDelete(/src/x), then reconnect -> Slave replays Delete(/src/x)
    // FIRST -> Master returns Accepted(None) -> Slave emits FileAnnounce(x, new, None).
    {
        let store = RedbStorage::open(&slave_db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        let _ = a.rescan("src").unwrap();
        assert!(
            store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_some(),
            "offline rescan before SubscribeAck must not prematurely cancel PendingDelete(/src/x)"
        );

        let sub = a.subscribe();
        let sub_ack = match m.handle(ALICE, sub).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected SubscribeAck, got {other:?}"),
        };
        let mut reconnect_msgs = a.send(sub_ack);
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        assert!(
            !reconnect_msgs.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/x")
            )),
            "FileAnnounce(/src/x) must be blocked behind replayed Delete(/src/x): {reconnect_msgs:?}"
        );
        let replayed_delete = reconnect_msgs
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Delete { path, op_id, .. }
                        if path == &p("/src/x") && *op_id == Some(orig_op_id)
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("expected replayed Delete(/src/x, {orig_op_id:?}): {reconnect_msgs:?}")
            });

        let master_accept = match m.handle(ALICE, replayed_delete).unwrap() {
            MasterReply::Send(msg) => {
                assert!(matches!(
                    &msg,
                    ProtocolMessage::TransferResult(TransferResult {
                        path,
                        outcome: TransferOutcome::Accepted(None),
                        ..
                    }) if *path == p("/src/x")
                ));
                msg
            }
            other => panic!("expected Master idempotent Accepted(None), got {other:?}"),
        };

        let follow_up = a.send_and_drain(master_accept);
        assert!(
            follow_up.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p("/src/x")
                        && new.content_hash() == hash_bytes(b"new")
                        && basis.is_none()
            )),
            "post-settlement FORCED_SUBTREE must emit FileAnnounce(/src/x, new, basis=None): {follow_up:?}"
        );

        m.offer(b"new");
        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, follow_up);
        assert!(results.iter().any(|r| {
            r.path == p("/src/x") && matches!(r.outcome, TransferOutcome::Accepted(Some(_)))
        }));
        assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), b"new");
        assert_eq!(fs::read(local.join("x")).unwrap(), b"new");
        let conflicts_dir = local.join(".arborsync-conflicts");
        assert!(
            !conflicts_dir.exists()
                || fs::read_dir(&conflicts_dir).unwrap().next().is_none(),
            "conflict directory must remain empty"
        );
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

/// Round 23 Finding 3 (Delete): A directory mtime-drift CAS retry on Delete must
/// allocate a fresh `OperationId`, persist `(Op B, N2, retried: true)` atomically
/// in `PENDING_OUTBOUND`, replay `(Op B, N2)` after reopen, and refuse a second
/// retry on a subsequent mtime-only `CasReject`.
#[test]
fn directory_delete_mtime_cas_retry_allocates_fresh_op_id_and_persists_retried_budget() {
    use arborsync_core::{
        DurableDeleteBasis, DurableOutboundOp,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/d`, delete `/src/d` (Op A, N1), receive mtime-only
    // CasReject(N2) -> must retry with Op B != Op A and N2, persisting retried=true.
    let (op_a, op_b, n1, n2, dir_mode) = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let d_meta = a.seed_remote_dir("src", "/src/d");
        let n1 = file_node(&d_meta);
        let dir_mode = d_meta.mode();

        fs::remove_dir(local.join("d")).unwrap();
        let out = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
        let (tid_a, op_a) = match &out[..] {
            [ProtocolMessage::Delete {
                transfer_id,
                op_id: Some(op_id),
                path,
                basis,
                ..
            }] if path == &p("/src/d") && *basis == n1 => (*transfer_id, *op_id),
            other => panic!("expected Delete(/src/d, N1), got {other:?}"),
        };

        let dir_n2 = dir_meta_at(MTIME + 10_000_000_000, dir_mode);
        let n2 = file_node(&dir_n2);
        assert_ne!(n1, n2);

        let retry_msgs = a.send(cas_reject(tid_a, "src", "/src/d", Some(dir_n2)));
        let op_b = match &retry_msgs[..] {
            [ProtocolMessage::Delete {
                op_id: Some(op_id),
                path,
                basis,
                ..
            }] if path == &p("/src/d") && *basis == n2 => *op_id,
            other => panic!("expected retried Delete(/src/d, N2), got {other:?}"),
        };
        assert_ne!(op_b, op_a, "dir-mtime CAS retry must allocate a fresh OperationId");

        match store.get_pending_outbound(&ck, &p("/src/d")).unwrap() {
            Some(DurableOutboundOp::Delete(ref del)) => {
                assert_eq!(del.op_id(), op_b);
                assert_eq!(
                    del.basis(),
                    DurableDeleteBasis::Directory {
                        basis: n2,
                        mode: dir_mode,
                        retried: true,
                    }
                );
            }
            other => panic!("expected persisted retried PendingDelete, got {other:?}"),
        }
        (op_a, op_b, n1, n2, dir_mode)
    };

    // Session 2: reopen Slave, reconnect -> must replay (Op B, N2), NOT (Op A, N1),
    // and a second mtime-only CasReject(N3) must NOT retry a second time.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let tid_replayed = reconnect_msgs
            .iter()
            .find_map(|msg| match msg {
                ProtocolMessage::Delete {
                    transfer_id,
                    op_id,
                    path,
                    basis,
                    ..
                } if path == &p("/src/d") => {
                    assert_eq!(*op_id, Some(op_b), "reconnect must replay Op B, not Op A ({op_a:?})");
                    assert_eq!(*basis, n2, "reconnect must replay N2, not N1 ({n1:?})");
                    Some(*transfer_id)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected replayed Delete(/src/d, Op B): {reconnect_msgs:?}"));

        let dir_n3 = dir_meta_at(MTIME + 20_000_000_000, dir_mode);
        let second_reject = a.send(cas_reject(tid_replayed, "src", "/src/d", Some(dir_n3)));
        assert!(
            !second_reject.iter().any(|msg| matches!(msg, ProtocolMessage::Delete { .. })),
            "persisted retried=true budget must prevent a second retry after reopen: {second_reject:?}"
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d")).unwrap(),
            None,
            "terminal rejection must settle PendingDelete(/src/d)"
        );
    }
}

/// Round 23 Finding 3 (Rename): A directory mtime-drift CAS retry on Rename must
/// allocate a fresh `OperationId`, persist `(Op B, N2, retried: true)` atomically
/// in `PENDING_OUTBOUND`, replay `(Op B, N2)` after reopen, and refuse a second
/// retry on a subsequent mtime-only `CasReject`.
#[test]
fn directory_rename_mtime_cas_retry_allocates_fresh_op_id_and_persists_retried_budget() {
    use arborsync_core::{
        DurableOutboundOp,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/d`, rename `d -> e` (Op A, N1), receive mtime-only
    // CasReject(N2) at `/src/d` -> must retry with Op B != Op A and N2, persisting retried=true.
    let (op_a, op_b, n1, n2, dir_mode) = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let d_meta = a.seed_remote_dir("src", "/src/d");
        let n1 = file_node(&d_meta);
        let dir_mode = d_meta.mode();

        fs::rename(local.join("d"), local.join("e")).unwrap();
        let out = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/d"),
                    to: p("/src/e"),
                },
            )
            .unwrap();
        let (tid_a, op_a) = match &out[..] {
            [ProtocolMessage::Rename {
                transfer_id,
                op_id: Some(op_id),
                from,
                to,
                from_basis,
                ..
            }] if from == &p("/src/d") && to == &p("/src/e") && *from_basis == n1 => {
                (*transfer_id, *op_id)
            }
            other => panic!("expected Rename(/src/d -> /src/e, N1), got {other:?}"),
        };

        let dir_n2 = dir_meta_at(MTIME + 10_000_000_000, dir_mode);
        let n2 = file_node(&dir_n2);
        assert_ne!(n1, n2);

        let retry_msgs = a.send(cas_reject(tid_a, "src", "/src/d", Some(dir_n2)));
        let op_b = match &retry_msgs[..] {
            [ProtocolMessage::Rename {
                op_id: Some(op_id),
                from,
                to,
                from_basis,
                ..
            }] if from == &p("/src/d") && to == &p("/src/e") && *from_basis == n2 => *op_id,
            other => panic!("expected retried Rename(/src/d -> /src/e, N2), got {other:?}"),
        };
        assert_ne!(op_b, op_a, "dir-mtime CAS retry must allocate a fresh OperationId");

        match store.get_pending_outbound(&ck, &p("/src/d")).unwrap() {
            Some(DurableOutboundOp::Rename(ref ren)) => {
                assert_eq!(ren.op_id(), op_b);
                assert_eq!(ren.from_basis(), n2);
                assert!(ren.retried(), "retried flag must be persisted on PendingRename");
            }
            other => panic!("expected persisted retried PendingRename, got {other:?}"),
        }
        (op_a, op_b, n1, n2, dir_mode)
    };

    // Session 2: reopen Slave, reconnect -> must replay (Op B, N2), NOT (Op A, N1),
    // and a second mtime-only CasReject(N3) must NOT retry a second time.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let mut reconnect_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let tid_replayed = reconnect_msgs
            .iter()
            .find_map(|msg| match msg {
                ProtocolMessage::Rename {
                    transfer_id,
                    op_id,
                    from,
                    to,
                    from_basis,
                    ..
                } if from == &p("/src/d") && to == &p("/src/e") => {
                    assert_eq!(*op_id, Some(op_b), "reconnect must replay Op B, not Op A ({op_a:?})");
                    assert_eq!(*from_basis, n2, "reconnect must replay N2, not N1 ({n1:?})");
                    Some(*transfer_id)
                }
                _ => None,
            })
            .unwrap_or_else(|| {
                panic!("expected replayed Rename(/src/d -> /src/e, Op B): {reconnect_msgs:?}")
            });

        let dir_n3 = dir_meta_at(MTIME + 20_000_000_000, dir_mode);
        let second_reject = a.send(cas_reject(tid_replayed, "src", "/src/d", Some(dir_n3)));
        assert!(
            !second_reject
                .iter()
                .any(|msg| matches!(msg, ProtocolMessage::Rename { .. })),
            "persisted retried=true budget must prevent a second retry after reopen: {second_reject:?}"
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d")).unwrap(),
            None,
            "terminal rejection must settle PendingRename(/src/d)"
        );
    }
}

/// Round 23 Finding 4: Settling 1,000 pending deletes one-by-one must scale in
/// O(N) `PENDING_OUTBOUND` decodes (never O(N²) ~500,000), and querying
/// `store.checkout_op_watermark(&ck)` directly while 500 ops remain must perform
/// zero `PENDING_OUTBOUND` decodes via the `PENDING_OUTBOUND_SEQ` secondary index.
#[test]
fn watermark_settlement_of_1000_deletes_performs_zero_pending_outbound_decodes() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    const N: usize = 1_000;
    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );

    // 1. Create and sync 1,000 files under `/src/many`.
    let _ = a.seed_remote_dir("src", "/src/many");
    let many_dir = local.join("many");
    let paths: Vec<arborsync_core::CanonicalPath> = (0..N)
        .map(|i| p(&format!("/src/many/f{i:04}")))
        .collect();
    for i in 0..N {
        fs::write(many_dir.join(format!("f{i:04}")), format!("v{i}")).unwrap();
    }
    let announce_msgs = a
        .note_local_batch("src", paths.iter().cloned().map(LocalEvent::Changed))
        .unwrap();
    assert_eq!(announce_msgs.len(), N);
    for msg in announce_msgs {
        match msg {
            ProtocolMessage::FileAnnounce {
                transfer_id,
                path,
                new,
                ..
            } => {
                a.send(cas_accept(
                    transfer_id,
                    "src",
                    path.as_str(),
                    Some(file_node(&new)),
                ));
            }
            other => panic!("expected FileAnnounce, got {other:?}"),
        }
    }

    // 2. Delete all 1,000 files (producing 1,000 PendingDelete rows).
    for i in 0..N {
        fs::remove_file(many_dir.join(format!("f{i:04}"))).unwrap();
    }
    let _undelivered = a
        .note_local_batch("src", paths.iter().cloned().map(LocalEvent::Removed))
        .unwrap();

    // 3. Subscribe and replay all 1,000 deletes.
    let _ = a.subscribe();
    let mut ack_msgs = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    ack_msgs.extend(a.finish_crawl().unwrap());

    let deletes: Vec<_> = ack_msgs
        .into_iter()
        .filter_map(|msg| match msg {
            ProtocolMessage::Delete {
                transfer_id, path, ..
            } => Some((transfer_id, path)),
            _ => None,
        })
        .collect();
    assert_eq!(deletes.len(), N);

    // 4. Settle all 1,000 Delete CasAccepts one-by-one and verify strictly O(N)
    //    total PENDING_OUTBOUND decodes and 0 decodes for checkout_op_watermark().
    let before = store.pending_outbound_decode_count();
    for (idx, (tid, path)) in deletes.into_iter().enumerate() {
        let _ = a.send(cas_accept(tid, "src", path.as_str(), None));
        if idx + 1 == N / 2 {
            let wm_before = store.pending_outbound_decode_count();
            let wm = store.checkout_op_watermark(&ck).unwrap();
            assert_eq!(
                store.pending_outbound_decode_count() - wm_before,
                0,
                "checkout_op_watermark must perform 0 PENDING_OUTBOUND decodes while 500 ops remain"
            );
            assert_ne!(wm.generation, 0);
            assert!(wm.legacy_ops_settled);
            assert!(wm.settled_seq < N as u64);
        }
    }
    let total_decodes = store.pending_outbound_decode_count() - before;
    assert!(
        total_decodes <= 2_000,
        "settling {N} deletes must be strictly O(N) <= 2,000 PENDING_OUTBOUND decodes, got {total_decodes}"
    );
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
}

/// Round 24 Finding 1: When a local directory deletion (seq 1) is superseded by an
/// intervening inbound `Delete` that clears its `PENDING_OUTBOUND` row, a delayed
/// mtime-only `CasReject` for the original outbound delete MUST NOT fabricate or
/// transmit an unjournaled retry delete, and MUST NOT allocate seq 2 or advance
/// the watermark past seq 1.
#[test]
fn directory_delete_cas_retry_superseded_by_inbound_delete_is_not_sent() {
    use arborsync_core::{
        protocol::TransferId,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );

    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    let d_meta = a.seed_remote_dir("src", "/src/d");
    let n1 = file_node(&d_meta);
    let dir_mode = d_meta.mode();

    // Local directory delete allocates seq 1 and persists PendingDelete(/src/d).
    fs::remove_dir(local.join("d")).unwrap();
    let out = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
    let tid_1 = match &out[..] {
        [ProtocolMessage::Delete {
            transfer_id,
            op_id: Some(_),
            path,
            basis,
            ..
        }] if path == &p("/src/d") && *basis == n1 => *transfer_id,
        other => panic!("expected Delete(/src/d, N1), got {other:?}"),
    };
    assert!(store.get_pending_outbound(&ck, &p("/src/d")).unwrap().is_some());
    let seq_before = store.outbound_op_seq(&ck).unwrap().expect("op_seq allocated");
    assert_eq!(seq_before.1, 2, "seq 1 should leave next_seq == 2");

    // Intervening inbound Delete clears the journal row.
    a.send(ProtocolMessage::Delete {
        transfer_id: TransferId(999),
        op_id: None,
        checkout_id: "src".into(),
        path: p("/src/d"),
        basis: n1,
    });
    assert_eq!(
        store.get_pending_outbound(&ck, &p("/src/d")).unwrap(),
        None,
        "inbound Delete must clear PendingDelete(/src/d)"
    );
    let wm_before = store.checkout_op_watermark(&ck).unwrap();
    assert_eq!(wm_before.settled_seq, 1);

    // Delayed mtime-only CasReject for the original outbound delete must NOT emit
    // any retry, must leave PENDING_OUTBOUND empty, and must not advance op_seq/watermark.
    let dir_n2 = dir_meta_at(MTIME + 10_000_000_000, dir_mode);
    let reply = a.send(cas_reject(tid_1, "src", "/src/d", Some(dir_n2)));
    assert!(
        !reply.iter().any(|m| matches!(m, ProtocolMessage::Delete { .. })),
        "superseded dir delete must never emit an unjournaled CAS retry: {reply:?}"
    );
    assert!(
        store.list_pending_outbound(&ck).unwrap().is_empty(),
        "journal must remain empty after superseded CasReject"
    );
    assert_eq!(
        store.outbound_op_seq(&ck).unwrap(),
        Some(seq_before),
        "superseded CasReject must not allocate an unjournaled seq 2"
    );
    assert_eq!(
        store.checkout_op_watermark(&ck).unwrap(),
        wm_before,
        "watermark must not advance past seq 1"
    );
}

/// Round 24 Finding 2 (Delete Accepted): After an inbound `FileAnnounce(x, fresh)`
/// supersedes an in-flight outbound `Delete(x)` (setting `LAST_SYNCED[x] = fresh`
/// and clearing `PendingDelete(x)`), a delayed `CasAccept(None)` for the original
/// delete MUST preserve disk (`fresh`), `META[x]` (`fresh`), AND `LAST_SYNCED[x]`!
#[test]
fn stale_delete_acceptance_after_inbound_replacement_preserves_last_synced() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );

    let _old = a.seed_remote_file("src", "/src/x", b"old");

    fs::remove_file(local.join("x")).unwrap();
    let out = a.note_local("src", LocalEvent::Removed(p("/src/x"))).unwrap();
    let tid_del = match &out[..] {
        [ProtocolMessage::Delete {
            transfer_id,
            op_id: Some(_),
            path,
            ..
        }] if path == &p("/src/x") => *transfer_id,
        other => panic!("expected Delete(/src/x), got {other:?}"),
    };
    assert!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_some());

    // Inbound FileAnnounce(x, fresh) supersedes PendingDelete(x) and updates LAST_SYNCED[x].
    let fresh_meta = file_meta_at(b"fresh", MTIME + 5_000_000_000, 0o644);
    a.offer(b"fresh");
    a.send(announce("src", "/src/x", fresh_meta.clone(), None));
    assert_eq!(fs::read(local.join("x")).unwrap(), b"fresh");
    assert_eq!(a.meta("src", &p("/src/x")).unwrap(), Some(fresh_meta.clone()));
    assert_eq!(
        store.get_last_synced(&ck, &p("/src/x")).unwrap(),
        Some(file_node(&fresh_meta))
    );
    assert_eq!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap(), None);

    // Delayed CasAccept(None) for the superseded original Delete must NOT clear LAST_SYNCED[x].
    let _ = a.send(cas_accept(tid_del, "src", "/src/x", None));

    assert_eq!(fs::read(local.join("x")).unwrap(), b"fresh");
    assert_eq!(a.meta("src", &p("/src/x")).unwrap(), Some(fresh_meta.clone()));
    assert_eq!(
        store.get_last_synced(&ck, &p("/src/x")).unwrap(),
        Some(file_node(&fresh_meta)),
        "stale Delete acceptance after inbound replacement must preserve LAST_SYNCED[x]"
    );
}

/// Round 24 Finding 2 (Rename Rejected): After inbound changes supersede an
/// in-flight outbound `Rename(x -> y)` (clearing `PendingRename(x)`), a delayed
/// `CasReject` for the original rename MUST NOT run `undo_rename_disk`, MUST NOT
/// roll back `y -> x`, MUST NOT touch `LAST_SYNCED`, and MUST NOT apply stale
/// rejection `current`.
#[test]
fn stale_rename_rejection_after_supersedence_does_not_rollback_disk() {
    use arborsync_core::{
        protocol::TransferId,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );

    let old_meta = a.seed_remote_file("src", "/src/x", b"old");

    fs::rename(local.join("x"), local.join("y")).unwrap();
    let out = a
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/x"),
                to: p("/src/y"),
            },
        )
        .unwrap();
    let tid_ren = match &out[..] {
        [ProtocolMessage::Rename {
            transfer_id,
            op_id: Some(_),
            from,
            to,
            ..
        }] if from == &p("/src/x") && to == &p("/src/y") => *transfer_id,
        other => panic!("expected Rename(/src/x -> /src/y), got {other:?}"),
    };
    assert!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_some());

    // Supersede PendingRename(/src/x -> /src/y) via inbound Delete(/src/x) and
    // inbound FileAnnounce(/src/y, fresh_y).
    a.send(ProtocolMessage::Delete {
        transfer_id: TransferId(998),
        op_id: None,
        checkout_id: "src".into(),
        path: p("/src/x"),
        basis: file_node(&old_meta),
    });
    let fresh_y = file_meta_at(b"fresh_y", MTIME + 5_000_000_000, 0o644);
    a.offer(b"fresh_y");
    a.send(announce("src", "/src/y", fresh_y.clone(), None));
    assert_eq!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap(), None);
    assert!(!local.join("x").exists());
    assert_eq!(fs::read(local.join("y")).unwrap(), b"fresh_y");
    assert_eq!(
        store.get_last_synced(&ck, &p("/src/y")).unwrap(),
        Some(file_node(&fresh_y))
    );

    // Delayed CasReject for the superseded Rename must NOT roll back `y -> x` or
    // apply stale winner at `/src/x`.
    let stale_winner = file_meta_at(b"stale_winner", MTIME + 1_000_000_000, 0o644);
    let reply = a.send(cas_reject(tid_ren, "src", "/src/x", Some(stale_winner)));

    assert!(
        !local.join("x").exists(),
        "superseded Rename rejection must not undo rename back onto /src/x"
    );
    assert_eq!(
        fs::read(local.join("y")).unwrap(),
        b"fresh_y",
        "superseded Rename rejection must preserve live /src/y"
    );
    assert_eq!(
        store.get_last_synced(&ck, &p("/src/y")).unwrap(),
        Some(file_node(&fresh_y)),
        "superseded Rename rejection must preserve LAST_SYNCED[/src/y]"
    );
    assert_eq!(store.get_last_synced(&ck, &p("/src/x")).unwrap(), None);
    assert!(
        !reply.iter().any(|m| matches!(
            m,
            ProtocolMessage::SignatureRequest { path, .. }
                | ProtocolMessage::FileAnnounce { path, .. }
                if path == &p("/src/x")
        )),
        "superseded Rename rejection must not pull or announce /src/x: {reply:?}"
    );
}

/// Round 24 Finding 3: Replacing an offline-deleted directory `/src/d` (with
/// pending deletes for `/src/d/x` and `/src/d`) by a self-referential symlink
/// loop `d -> d` MUST NOT fail `SubscribeAck` with `ELOOP`; `SubscribeAck` must
/// replay `Delete(/src/d/x)` then `Delete(/src/d)`, and after Master accepts both,
/// Slave must announce symlink `/src/d` cleanly.
#[test]
fn symlink_loop_replacing_deleted_directory_does_not_fail_subscribe_ack() {
    use arborsync_core::{
        CanonicalPath,
        protocol::TransferId,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/d/x`, delete `/src/d` recursively undelivered.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        a.seed_remote_dir("src", "/src/d");
        a.seed_remote_file("src", "/src/d/x", b"child");

        fs::remove_dir_all(local.join("d")).unwrap();
        let undelivered = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
        assert_eq!(undelivered.len(), 2);
        assert!(store.get_pending_outbound(&ck, &p("/src/d/x")).unwrap().is_some());
        assert!(store.get_pending_outbound(&ck, &p("/src/d")).unwrap().is_some());
    }

    // Offline: replace `d` on disk with self-referential symlink `d -> d`.
    std::os::unix::fs::symlink("d", local.join("d")).unwrap();

    // Session 2: reopen Slave and process SubscribeAck -> must succeed (no ELOOP!).
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        let mut ack_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        ack_msgs.extend(a.finish_crawl().unwrap());

        let deletes: Vec<(TransferId, CanonicalPath)> = ack_msgs
            .iter()
            .filter_map(|m| match m {
                ProtocolMessage::Delete {
                    transfer_id, path, ..
                } => Some((*transfer_id, path.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            deletes.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>(),
            vec![p("/src/d/x"), p("/src/d")],
            "SubscribeAck must replay Delete(/src/d/x) then Delete(/src/d): {ack_msgs:?}"
        );
        assert!(
            !ack_msgs.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/d")
            )),
            "symlink /src/d must remain blocked behind Delete(/src/d) until settlement: {ack_msgs:?}"
        );

        // Settle child delete first; `/src/d` still blocked until dir delete settles.
        let after_x = a.send_and_drain(cas_accept(deletes[0].0, "src", "/src/d/x", None));
        assert!(
            !after_x.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/d")
            )),
            "symlink /src/d must stay blocked until Delete(/src/d) settles: {after_x:?}"
        );

        // Settle dir delete; Slave must now announce symlink `/src/d` with basis = None.
        let after_d = a.send_and_drain(cas_accept(deletes[1].0, "src", "/src/d", None));
        let (sym_tid, sym_meta) = after_d
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::FileAnnounce {
                    transfer_id,
                    path,
                    new,
                    basis,
                    ..
                } if path == &p("/src/d") && new.is_symlink() && basis.is_none() => {
                    Some((*transfer_id, new.clone()))
                }
                _ => None,
            })
            .unwrap_or_else(|| {
                panic!("expected FileAnnounce(/src/d, Symlink, basis=None): {after_d:?}")
            });
        assert_eq!(sym_meta.content_hash(), hash_bytes(b"d"));

        let _ = a.send(cas_accept(
            sym_tid,
            "src",
            "/src/d",
            Some(file_node(&sym_meta)),
        ));
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
        assert_eq!(a.meta("src", &p("/src/d")).unwrap(), Some(sym_meta));
    }
}

/// Round 24 Finding 6: Submitting `LocalEvent::Changed("/src/x")` BEFORE
/// `SubscribeAck` while `PendingDelete("/src/x")` is unsettled in
/// `PENDING_OUTBOUND` must emit NO `FileAnnounce` and preserve
/// `PendingDelete("/src/x")` so `SubscribeAck` replays `Delete("/src/x")` first,
/// Master returns idempotent `Accepted(None)`, and Slave then announces
/// `FileAnnounce("/src/x", new, basis = None)` with zero conflict.
#[test]
fn local_changed_before_subscribe_ack_is_blocked_by_unsettled_pending_delete() {
    use arborsync_core::{
        DurableOutboundOp,
        master::Reply as MasterReply,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
    let local = s.add_checkout("dev-alice", "src");
    let slave_db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/x = old`, delete `/src/x`, Master accepts Delete,
    // disconnect BEFORE Slave receives Accepted(None).
    let orig_op_id = {
        let store = RedbStorage::open(&slave_db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let sub = a.subscribe();
        let ack = match m.handle(ALICE, sub).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected SubscribeAck, got {other:?}"),
        };
        let _ = a.send(ack);
        let _ = a.finish_crawl().unwrap();

        let old_meta = m.seed_file(ALICE, "src", "/src/x", b"old");
        a.offer(b"old");
        a.send(announce("src", "/src/x", old_meta, None));

        fs::remove_file(local.join("x")).unwrap();
        let del_msgs = a.note_local("src", LocalEvent::Removed(p("/src/x"))).unwrap();
        let (del_msg, op_id) = match &del_msgs[..] {
            [msg @ ProtocolMessage::Delete {
                path,
                op_id: Some(op_id),
                ..
            }] if path == &p("/src/x") => (msg.clone(), *op_id),
            other => panic!("expected Delete(/src/x) with op_id, got {other:?}"),
        };
        assert!(matches!(
            m.handle(ALICE, del_msg).unwrap(),
            MasterReply::Send(ProtocolMessage::TransferResult(TransferResult {
                path,
                outcome: TransferOutcome::Accepted(None),
                ..
            })) if path == p("/src/x")
        ));
        assert!(!s.central_exists("src/x"));
        assert!(store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_some());
        op_id
    };

    // Offline: recreate `/src/x = new` on disk.
    fs::write(local.join("x"), b"new").unwrap();

    // Session 2: reopen Slave, deliver LocalEvent::Changed("/src/x") BEFORE SubscribeAck.
    {
        let store = RedbStorage::open(&slave_db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        let before_ack = a.note_local("src", LocalEvent::Changed(p("/src/x"))).unwrap();
        assert!(
            !before_ack.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/x")
            )),
            "Changed(/src/x) before SubscribeAck must not emit FileAnnounce: {before_ack:?}"
        );
        assert!(
            matches!(
                store.get_pending_outbound(&ck, &p("/src/x")).unwrap(),
                Some(DurableOutboundOp::Delete(ref del)) if del.op_id() == orig_op_id
            ),
            "Changed(/src/x) before SubscribeAck must preserve PendingDelete(/src/x)"
        );
        assert_eq!(
            a.meta("src", &p("/src/x")).unwrap(),
            None,
            "blocked Changed(/src/x) must not overwrite META"
        );

        // Now subscribe -> SubscribeAck replays Delete(/src/x) -> Master returns Accepted(None)
        // -> Slave announces FileAnnounce(/src/x, new, basis=None) -> Master accepts cleanly.
        let sub = a.subscribe();
        let sub_ack = match m.handle(ALICE, sub).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected SubscribeAck, got {other:?}"),
        };
        let mut reconnect_msgs = a.send(sub_ack);
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let replayed_delete = reconnect_msgs
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Delete { path, op_id, .. }
                        if path == &p("/src/x") && *op_id == Some(orig_op_id)
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("expected replayed Delete(/src/x, {orig_op_id:?}): {reconnect_msgs:?}")
            });

        let master_accept = match m.handle(ALICE, replayed_delete).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected Master Accepted(None), got {other:?}"),
        };

        let follow_up = a.send_and_drain(master_accept);
        assert!(
            follow_up.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p("/src/x")
                        && new.content_hash() == hash_bytes(b"new")
                        && basis.is_none()
            )),
            "post-settlement must emit FileAnnounce(/src/x, new, basis=None): {follow_up:?}"
        );

        m.offer(b"new");
        let results = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, follow_up);
        assert!(results.iter().any(|r| {
            r.path == p("/src/x") && matches!(r.outcome, TransferOutcome::Accepted(Some(_)))
        }));
        assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), b"new");
        assert_eq!(fs::read(local.join("x")).unwrap(), b"new");
        let conflicts_dir = local.join(".arborsync-conflicts");
        assert!(
            !conflicts_dir.exists()
                || fs::read_dir(&conflicts_dir).unwrap().next().is_none(),
            "conflict directory must remain empty"
        );
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

/// Round 24 Finding 7: `CheckoutWatermark::UNVERIFIED` must have
/// `{ generation: 0, settled_seq: 0, legacy_ops_settled: false }`, and passing
/// it in `Subscribe` to `Master` must NEVER reclaim `0x03` legacy entries in
/// `COMMITTED_OPERATIONS`.
#[test]
fn unverified_checkout_watermark_never_authorizes_legacy_reclamation() {
    use arborsync_core::{
        CheckoutWatermark, CommittedOpOutcome, LegacyOperationId, OperationId,
        master::Reply as MasterReply,
        protocol::CheckoutRef,
    };

    assert_eq!(
        CheckoutWatermark::UNVERIFIED,
        CheckoutWatermark {
            generation: 0,
            settled_seq: 0,
            legacy_ops_settled: false,
        }
    );

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (master_store, mut m) = open_persistent_master(&s, &cfg_path);

    let legacy_op = OperationId::Legacy(
        LegacyOperationId::from_bytes([
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x01,
        ])
        .unwrap(),
    );
    let expected_outcome = CommittedOpOutcome::DeleteAccepted {
        path: p("/src/legacy"),
    };
    master_store
        .put_committed_operation("dev-alice", "src", legacy_op, &expected_outcome)
        .unwrap();
    assert_eq!(
        master_store
            .get_committed_operation("dev-alice", "src", legacy_op)
            .unwrap(),
        Some(expected_outcome.clone())
    );

    // Subscribe with CheckoutWatermark::UNVERIFIED -> must NOT reclaim 0x03 legacy entry.
    let unverified = CheckoutWatermark::UNVERIFIED;
    let reply = m
        .handle(
            ALICE,
            ProtocolMessage::Subscribe {
                slave_id: "dev-alice".into(),
                checkouts: vec![CheckoutRef {
                    id: "src".into(),
                    central: p("/src"),
                    op_generation: unverified.generation,
                    settled_op_seq: unverified.settled_seq,
                    legacy_ops_settled: unverified.legacy_ops_settled,
                }],
            },
        )
        .unwrap();
    assert!(matches!(reply, MasterReply::Send(ProtocolMessage::SubscribeAck { .. })));
    assert_eq!(
        master_store
            .get_committed_operation("dev-alice", "src", legacy_op)
            .unwrap(),
        Some(expected_outcome),
        "CheckoutWatermark::UNVERIFIED must never authorize reclaiming legacy 0x03 committed ops"
    );

    // Sanity check: once a verified watermark reports `legacy_ops_settled: true`,
    // Master DOES reclaim the 0x03 legacy entry.
    let reply = m
        .handle(
            ALICE,
            ProtocolMessage::Subscribe {
                slave_id: "dev-alice".into(),
                checkouts: vec![CheckoutRef {
                    id: "src".into(),
                    central: p("/src"),
                    op_generation: 0,
                    settled_op_seq: 0,
                    legacy_ops_settled: true,
                }],
            },
        )
        .unwrap();
    assert!(matches!(reply, MasterReply::Send(ProtocolMessage::SubscribeAck { .. })));
    assert_eq!(
        master_store
            .get_committed_operation("dev-alice", "src", legacy_op)
            .unwrap(),
        None,
        "verified watermark with legacy_ops_settled=true should reclaim legacy 0x03 entry"
    );
}

/// Round 25 Finding 1: A `PendingDelete(/src/x)` recorded by a mid-session
/// `rescan` MUST NOT remain stranded behind a matching `RootAck(matched=true)`
/// or wedge a recreated `/src/x`:
/// 1. When Master independently deletes `/src/x` and replies `RootAck(matched=true)`,
///    `on_root_ack` dispatches unclaimed `PENDING_OUTBOUND` ops so `/src/x` settles
///    and a subsequent recreate announces cleanly (`basis = None`).
/// 2. Even BEFORE `RootAck` arrives on a subscribed slave, `LocalEvent::Changed`
///    for a recreated file immediately dispatches the blocking `PendingDelete`,
///    and once Master settles it, emits `FileAnnounce(..., basis = None)`.
#[test]
fn rescan_pending_delete_after_matching_root_ack_does_not_block_recreated_file() {
    use arborsync_core::{
        DurableOutboundOp,
        master::Reply as MasterReply,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );

    // Subscribe Alice against TestMaster.
    let sub = a.subscribe();
    let ack = match m.handle(ALICE, sub).unwrap() {
        MasterReply::Send(msg) => msg,
        other => panic!("expected SubscribeAck, got {other:?}"),
    };
    let _ = a.send(ack);
    let _ = a.finish_crawl().unwrap();

    // --- Subcase 1: Master independently deletes `/src/x` and returns matching RootAck ---
    let old_x = m.seed_file(ALICE, "src", "/src/x", b"old-x");
    a.offer(b"old-x");
    a.send(announce("src", "/src/x", old_x, None));

    // Delete `/src/x` on Slave disk without a watcher event, then rescan.
    fs::remove_file(local.join("x")).unwrap();
    let rescan_msgs = a.rescan("src").unwrap();
    let root_report = rescan_msgs
        .iter()
        .find(|msg| matches!(msg, ProtocolMessage::RootReport { checkout_id, .. } if checkout_id == "src"))
        .cloned()
        .unwrap_or_else(|| panic!("expected RootReport from rescan: {rescan_msgs:?}"));
    let dispatched_del = rescan_msgs
        .iter()
        .find(|msg| matches!(msg, ProtocolMessage::Delete { path, .. } if path == &p("/src/x")))
        .cloned()
        .unwrap_or_else(|| {
            panic!("subscribed rescan must immediately dispatch Delete(/src/x): {rescan_msgs:?}")
        });
    assert!(
        matches!(
            store.get_pending_outbound(&ck, &p("/src/x")).unwrap(),
            Some(DurableOutboundOp::Delete(_))
        ),
        "rescan must persist PendingDelete(/src/x)"
    );

    // Master independently deletes `/src/x` (do NOT deliver fan-out Delete to Slave).
    fs::remove_file(s.central_root().join("src/x")).unwrap();
    m.note_local(LocalEvent::Removed(p("/src/x"))).unwrap();
    let _ = m.poll(ALICE);

    // Master handles Slave's RootReport and returns matching RootAck(matched = true).
    let root_ack = match m.handle(ALICE, root_report).unwrap() {
        MasterReply::Send(msg @ ProtocolMessage::RootAck { matched: true, .. }) => msg,
        other => panic!("expected RootAck(matched=true), got {other:?}"),
    };

    // Matching RootAck must not duplicate the already-in-flight Delete(/src/x).
    let ack_out = a.send(root_ack);
    assert!(
        !ack_out.iter().any(|msg| matches!(msg, ProtocolMessage::Delete { path, .. } if path == &p("/src/x"))),
        "matching RootAck must not duplicate in-flight Delete(/src/x): {ack_out:?}"
    );

    let del_reply = match m.handle(ALICE, dispatched_del).unwrap() {
        MasterReply::Send(msg) => msg,
        other => panic!("expected TransferResult for Delete(/src/x), got {other:?}"),
    };
    let _ = a.send_and_drain(del_reply);
    assert_eq!(
        store.get_pending_outbound(&ck, &p("/src/x")).unwrap(),
        None,
        "PendingDelete(/src/x) must be settled after Master reply"
    );

    // Recreate `/src/x = new-x` and deliver LocalEvent::Changed -> must announce and converge!
    fs::write(local.join("x"), b"new-x").unwrap();
    let changed_x = a.note_local("src", LocalEvent::Changed(p("/src/x"))).unwrap();
    assert!(
        changed_x.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/x")
                    && new.content_hash() == hash_bytes(b"new-x")
                    && basis.is_none()
        )),
        "expected FileAnnounce(/src/x, new-x, basis=None): {changed_x:?}"
    );
    m.offer(b"new-x");
    let results_x = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, changed_x);
    assert!(results_x.iter().any(|r| {
        r.path == p("/src/x") && matches!(r.outcome, TransferOutcome::Accepted(Some(_)))
    }));
    assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), b"new-x");
    assert_eq!(fs::read(local.join("x")).unwrap(), b"new-x");
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());

    // --- Subcase 2: LocalEvent::Changed arrives BEFORE RootAck is even processed ---
    let old_y = m.seed_file(ALICE, "src", "/src/y", b"old-y");
    a.offer(b"old-y");
    a.send(announce("src", "/src/y", old_y, None));

    fs::remove_file(local.join("y")).unwrap();
    let rescan_y = a.rescan("src").unwrap();
    let del_y = rescan_y
        .iter()
        .find(|msg| matches!(msg, ProtocolMessage::Delete { path, .. } if path == &p("/src/y")))
        .cloned()
        .unwrap_or_else(|| {
            panic!("subscribed rescan must immediately dispatch Delete(/src/y): {rescan_y:?}")
        });
    assert!(
        matches!(
            store.get_pending_outbound(&ck, &p("/src/y")).unwrap(),
            Some(DurableOutboundOp::Delete(_))
        ),
        "rescan must persist PendingDelete(/src/y)"
    );

    // Without processing RootAck, recreate `/src/y = new-y` and deliver Changed.
    fs::write(local.join("y"), b"new-y").unwrap();
    let changed_y = a.note_local("src", LocalEvent::Changed(p("/src/y"))).unwrap();
    assert!(
        !changed_y.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/y")
        )),
        "recreated /src/y must not emit FileAnnounce until Delete(/src/y) settles: {changed_y:?}"
    );

    let del_y_reply = match m.handle(ALICE, del_y).unwrap() {
        MasterReply::Send(msg) => msg,
        other => panic!("expected Master TransferResult for Delete(/src/y), got {other:?}"),
    };
    let after_del_y = a.send_and_drain(del_y_reply);
    assert!(
        after_del_y.iter().any(|msg| matches!(
            msg,
            ProtocolMessage::FileAnnounce { path, new, basis, .. }
                if path == &p("/src/y")
                    && new.content_hash() == hash_bytes(b"new-y")
                    && basis.is_none()
        )),
        "settling Delete(/src/y) must emit FileAnnounce(/src/y, new-y, basis=None): {after_del_y:?}"
    );
    m.offer(b"new-y");
    let results_y = deliver_slave_msgs_to_master(&mut m, ALICE, &mut a, after_del_y);
    assert!(results_y.iter().any(|r| {
        r.path == p("/src/y") && matches!(r.outcome, TransferOutcome::Accepted(Some(_)))
    }));
    assert_eq!(fs::read(s.central_root().join("src/y")).unwrap(), b"new-y");
    assert_eq!(fs::read(local.join("y")).unwrap(), b"new-y");
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
}

/// Round 25 Finding 2: A local `Rename(y -> x)` onto a path with an unsettled
/// `PendingDelete(x)` MUST be blocked (never overwriting/stranding `PendingDelete(x)`)
/// in BOTH:
/// - Scenario A: Reopened checkout before `SubscribeAck`, then `SubscribeAck`
///   dispatches `Delete(x)`, Master settles, and Slave executes `Rename(y -> x)`.
/// - Scenario B: Within a single subscribed session after `rescan` records
///   `PendingDelete(a)`, `Renamed(b -> a)` immediately dispatches `Delete(a)`
///   (preserving `PendingDelete(a)` until settlement), then emits `Rename(b -> a)`.
#[test]
fn local_rename_onto_pending_delete_is_blocked_after_reopen_and_after_rescan() {
    use arborsync_core::{
        DurableOutboundOp,
        master::Reply as MasterReply,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let cfg_path = two_slave_master_config(&s);
    let (_master_store, mut m) = open_persistent_master(&s, &cfg_path);
    let local = s.add_checkout("dev-alice", "src");
    let slave_db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // === Scenario A: Reopened checkout before SubscribeAck ===
    let orig_del_op_id = {
        let store = RedbStorage::open(&slave_db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let sub = a.subscribe();
        let ack = match m.handle(ALICE, sub).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected SubscribeAck, got {other:?}"),
        };
        let _ = a.send(ack);
        let _ = a.finish_crawl().unwrap();

        let old_x = m.seed_file(ALICE, "src", "/src/x", b"old-x");
        a.offer(b"old-x");
        a.send(announce("src", "/src/x", old_x, None));
        let body_y = m.seed_file(ALICE, "src", "/src/y", b"body-y");
        a.offer(b"body-y");
        a.send(announce("src", "/src/y", body_y, None));

        // Delete `/src/x` undelivered to Master.
        fs::remove_file(local.join("x")).unwrap();
        let undelivered = a.note_local("src", LocalEvent::Removed(p("/src/x"))).unwrap();
        match &undelivered[..] {
            [ProtocolMessage::Delete {
                path,
                op_id: Some(op_id),
                ..
            }] if path == &p("/src/x") => *op_id,
            other => panic!("expected Delete(/src/x) with op_id, got {other:?}"),
        }
    };

    // Session 2: reopen Slave (`subscribed == false`), rename `y -> x`, deliver Renamed.
    {
        let store = RedbStorage::open(&slave_db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );

        fs::rename(local.join("y"), local.join("x")).unwrap();
        let before_ack = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/y"),
                    to: p("/src/x"),
                },
            )
            .unwrap();
        assert!(
            before_ack.is_empty(),
            "Renamed(y -> x) before SubscribeAck must be blocked by PendingDelete(x): {before_ack:?}"
        );
        assert!(
            matches!(
                store.get_pending_outbound(&ck, &p("/src/x")).unwrap(),
                Some(DurableOutboundOp::Delete(ref del)) if del.op_id() == orig_del_op_id
            ),
            "PendingDelete(/src/x) must remain intact when Rename(y -> x) is blocked"
        );
        assert!(
            a.meta("src", &p("/src/y")).unwrap().is_some(),
            "META[/src/y] must remain intact while Rename(y -> x) is blocked"
        );

        // SubscribeAck dispatches Delete(/src/x) first (NOT Rename(y -> x)).
        let sub = a.subscribe();
        let sub_ack = match m.handle(ALICE, sub).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected SubscribeAck, got {other:?}"),
        };
        let mut reconnect_msgs = a.send(sub_ack);
        reconnect_msgs.extend(a.finish_crawl().unwrap());

        let del_x = reconnect_msgs
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Delete { path, op_id, .. }
                        if path == &p("/src/x") && *op_id == Some(orig_del_op_id)
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("SubscribeAck must dispatch Delete(/src/x): {reconnect_msgs:?}")
            });
        assert!(
            !reconnect_msgs.iter().any(|msg| matches!(msg, ProtocolMessage::Rename { .. })),
            "Rename(y -> x) must wait until Delete(/src/x) settles: {reconnect_msgs:?}"
        );

        let del_x_reply = match m.handle(ALICE, del_x).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected Master Accepted(None) for Delete(/src/x), got {other:?}"),
        };
        let after_del = a.send_and_drain(del_x_reply);
        let ren_yx = after_del
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Rename { from, to, to_new, .. }
                        if from == &p("/src/y")
                            && to == &p("/src/x")
                            && to_new.content_hash() == hash_bytes(b"body-y")
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("settling Delete(/src/x) must execute Rename(/src/y -> /src/x): {after_del:?}")
            });

        let ren_reply = match m.handle(ALICE, ren_yx).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected Master Accepted for Rename(y -> x), got {other:?}"),
        };
        let _ = a.send_and_drain(ren_reply);

        assert_eq!(fs::read(s.central_root().join("src/x")).unwrap(), b"body-y");
        assert!(!s.central_exists("src/y"));
        assert_eq!(fs::read(local.join("x")).unwrap(), b"body-y");
        assert!(!local.join("y").exists());
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());

        // === Scenario B: Within a single subscribed session after rescan ===
        let old_a = m.seed_file(ALICE, "src", "/src/a", b"old-a");
        a.offer(b"old-a");
        a.send(announce("src", "/src/a", old_a, None));
        let body_b = m.seed_file(ALICE, "src", "/src/b", b"body-b");
        a.offer(b"body-b");
        a.send(announce("src", "/src/b", body_b, None));

        // Remove `/src/a` on disk and rescan (records and immediately dispatches PendingDelete(/src/a)).
        fs::remove_file(local.join("a")).unwrap();
        let rescan_a = a.rescan("src").unwrap();
        let rescan_del_op_id = match store.get_pending_outbound(&ck, &p("/src/a")).unwrap() {
            Some(DurableOutboundOp::Delete(del)) => del.op_id(),
            other => panic!("rescan must record PendingDelete(/src/a), got {other:?}"),
        };
        let del_a = rescan_a
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Delete { path, op_id, .. }
                        if path == &p("/src/a") && *op_id == Some(rescan_del_op_id)
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("subscribed rescan must immediately dispatch Delete(/src/a): {rescan_a:?}")
            });

        // Rename `b -> a` and deliver LocalEvent::Renamed on subscribed slave.
        fs::rename(local.join("b"), local.join("a")).unwrap();
        let on_ren = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/b"),
                    to: p("/src/a"),
                },
            )
            .unwrap();
        assert!(
            !on_ren.iter().any(|msg| matches!(msg, ProtocolMessage::Rename { .. })),
            "Rename(b -> a) must NOT be emitted before Delete(/src/a) settles: {on_ren:?}"
        );
        assert!(
            matches!(
                store.get_pending_outbound(&ck, &p("/src/a")).unwrap(),
                Some(DurableOutboundOp::Delete(ref del)) if del.op_id() == rescan_del_op_id
            ),
            "PendingDelete(/src/a) must stay intact until settlement"
        );

        let del_a_reply = match m.handle(ALICE, del_a).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected Master TransferResult for Delete(/src/a), got {other:?}"),
        };
        let after_del_a = a.send_and_drain(del_a_reply);
        let ren_ba = after_del_a
            .iter()
            .find(|msg| {
                matches!(
                    msg,
                    ProtocolMessage::Rename { from, to, to_new, .. }
                        if from == &p("/src/b")
                            && to == &p("/src/a")
                            && to_new.content_hash() == hash_bytes(b"body-b")
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("settling Delete(/src/a) must emit Rename(/src/b -> /src/a): {after_del_a:?}")
            });

        let ren_ba_reply = match m.handle(ALICE, ren_ba).unwrap() {
            MasterReply::Send(msg) => msg,
            other => panic!("expected Master Accepted for Rename(b -> a), got {other:?}"),
        };
        let _ = a.send_and_drain(ren_ba_reply);

        assert_eq!(fs::read(s.central_root().join("src/a")).unwrap(), b"body-b");
        assert!(!s.central_exists("src/b"));
        assert_eq!(fs::read(local.join("a")).unwrap(), b"body-b");
        assert!(!local.join("b").exists());
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
        let conflicts_dir = local.join(".arborsync-conflicts");
        assert!(
            !conflicts_dir.exists()
                || fs::read_dir(&conflicts_dir).unwrap().next().is_none(),
            "conflict directory must remain empty"
        );
    }
}

/// Round 25 Finding 3: Delivering `TransferOutcome::Rejected(None)` for a
/// pending child delete `/src/d/x` when `/src/d` has been replaced offline by a
/// self-referential symlink loop `d -> d` MUST succeed without `ELOOP`
/// (`FilesystemLoop`), settle `PendingDelete(/src/d/x)` cleanly, and allow
/// `/src/d` to settle and announce the symlink cleanly.
#[test]
fn delete_rejection_under_symlink_loop_succeeds_without_eloop() {
    use arborsync_core::{
        CanonicalPath,
        protocol::TransferId,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/d/x`, delete `/src/d` recursively undelivered.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        a.seed_remote_dir("src", "/src/d");
        a.seed_remote_file("src", "/src/d/x", b"child");

        fs::remove_dir_all(local.join("d")).unwrap();
        let undelivered = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
        assert_eq!(undelivered.len(), 2);
        assert!(store.get_pending_outbound(&ck, &p("/src/d/x")).unwrap().is_some());
        assert!(store.get_pending_outbound(&ck, &p("/src/d")).unwrap().is_some());
    }

    // Offline: replace `d` with self-referential symlink `d -> d`.
    std::os::unix::fs::symlink("d", local.join("d")).unwrap();

    // Session 2: reconnect & replay deletes, then deliver Rejected(None) for `/src/d/x`.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let mut ack_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        ack_msgs.extend(a.finish_crawl().unwrap());

        let deletes: Vec<(TransferId, CanonicalPath)> = ack_msgs
            .iter()
            .filter_map(|m| match m {
                ProtocolMessage::Delete {
                    transfer_id, path, ..
                } => Some((*transfer_id, path.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            deletes.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>(),
            vec![p("/src/d/x"), p("/src/d")],
            "SubscribeAck must replay Delete(/src/d/x) then Delete(/src/d): {ack_msgs:?}"
        );

        // Delivering Rejected(None) for `/src/d/x` under symlink loop `d -> d`
        // MUST succeed cleanly without `ELOOP` / `FilesystemLoop`!
        let step_x = a
            .step(cas_reject(deletes[0].0, "src", "/src/d/x", None))
            .expect("delete rejection under symlink loop must not fail with ELOOP");
        assert!(
            matches!(step_x, arborsync_core::slave::SlaveStep::Reply(_)),
            "expected normal Reply step, got {step_x:?}"
        );
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/d/x")).unwrap(),
            None,
            "PendingDelete(/src/d/x) must be settled after Rejected(None)"
        );
        assert!(
            store.get_pending_outbound(&ck, &p("/src/d")).unwrap().is_some(),
            "PendingDelete(/src/d) must remain active until its own settlement"
        );

        // Settle `/src/d` -> Slave announces symlink `/src/d` cleanly.
        let after_d = a.send_and_drain(cas_accept(deletes[1].0, "src", "/src/d", None));
        assert!(
            after_d.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p("/src/d")
                        && new.is_symlink()
                        && new.content_hash() == hash_bytes(b"d")
                        && basis.is_none()
            )),
            "settling Delete(/src/d) must announce symlink /src/d: {after_d:?}"
        );
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    }
}

/// Round 25 Finding 4: Inseparable transactional `enqueue_pending_delete` and
/// `enqueue_pending_rename` enforce strictly monotonic sequence allocation
/// (superseding a key allocates a fresh monotonic `op_id` rather than mutating
/// the previous `op_id`'s payload in place) and never regress
/// `CheckoutWatermark` across out-of-order settlements or DB reopens.
#[test]
fn enqueue_only_journal_prevents_payload_mutation_and_watermark_regression() {
    use arborsync_core::{
        DurableDeleteBasis, DurableOutboundOp, ImmutableRenamePayload, PendingRenameSpec,
        storage::{CheckoutId, JournalSettlement, RedbStorage},
    };

    let s = SyncSandbox::new();
    let db_path = s.slave_db("dev-alice");
    fs::create_dir_all(db_path.parent().unwrap()).unwrap();
    let ck = CheckoutId::new("src");
    let f1 = file_meta(b"v1");
    let f2 = file_meta(b"v2");
    let f3 = file_meta(b"v3");

    let generation = {
        let store = RedbStorage::open(&db_path).unwrap();

        let (d1, r2, d3) = store
            .write_batch(|tx| {
                let d1 = tx.enqueue_pending_delete(
                    &ck,
                    p("/src/a"),
                    DurableDeleteBasis::Leaf(file_node(&f1)),
                )?;
                let r2 = tx.enqueue_pending_rename(
                    &ck,
                    PendingRenameSpec::leaf(
                        p("/src/b"),
                        p("/src/c"),
                        file_node(&f2),
                        ImmutableRenamePayload::new(f2.clone()),
                    )
                    .unwrap(),
                )?;
                let d3 = tx.enqueue_pending_delete(
                    &ck,
                    p("/src/d"),
                    DurableDeleteBasis::Leaf(file_node(&f3)),
                )?;
                Ok((d1, r2, d3))
            })
            .unwrap();

        let generation = d1.position().generation().get();
        assert_ne!(generation, 0);
        assert_eq!(d1.position().seq().get(), 1);
        assert_eq!(r2.position().generation().get(), generation);
        assert_eq!(r2.position().seq().get(), 2);
        assert_eq!(d3.position().generation().get(), generation);
        assert_eq!(d3.position().seq().get(), 3);
        assert_eq!(store.outbound_op_seq(&ck).unwrap(), Some((generation, 4)));

        let wm0 = store.checkout_op_watermark(&ck).unwrap();
        assert_eq!(wm0.generation, generation);
        assert_eq!(wm0.settled_seq, 0);

        // Superseding `/src/a` via `enqueue_pending_delete` allocates a fresh
        // monotonic `op_id` (seq 4) rather than mutating `d1`'s payload under
        // seq 1; `d1`'s identity is retired and watermark advances monotonically
        // from 0 -> 1 without ever regressing.
        let d4 = store
            .enqueue_pending_delete(&ck, p("/src/a"), DurableDeleteBasis::Leaf(file_node(&f2)))
            .unwrap();
        assert_eq!(d4.position().generation().get(), generation);
        assert_eq!(d4.position().seq().get(), 4);
        assert_ne!(d4.op_id(), d1.op_id());
        assert_eq!(store.outbound_op_seq(&ck).unwrap(), Some((generation, 5)));
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/a")).unwrap(),
            Some(DurableOutboundOp::Delete(d4.clone()))
        );
        assert_eq!(
            store
                .settle_pending_delete_if_present(&ck, &p("/src/a"), d1.op_id())
                .unwrap(),
            JournalSettlement::Superseded,
            "retired op_id d1 must not settle replacement d4"
        );
        assert_eq!(
            store.checkout_op_watermark(&ck).unwrap().settled_seq,
            1,
            "retiring seq 1 advances contiguous watermark to 1 (held by seq 2)"
        );

        // Out-of-order settlement: settling seq 3 while seq 2 is unsettled holds watermark at 1.
        assert!(
            store
                .settle_pending_delete_if_present(&ck, &p("/src/d"), d3.op_id())
                .unwrap()
                .is_settled()
        );
        assert_eq!(store.checkout_op_watermark(&ck).unwrap().settled_seq, 1);

        // Settling seq 2 jumps contiguous watermark monotonically from 1 -> 3.
        assert!(
            store
                .settle_pending_rename_if_present(&ck, &p("/src/b"), r2.op_id())
                .unwrap()
                .is_settled()
        );
        assert_eq!(store.checkout_op_watermark(&ck).unwrap().settled_seq, 3);

        // Enqueueing seq 5 must NOT regress watermark and allocates strictly monotonic seq 5.
        let d5 = store
            .enqueue_pending_delete(&ck, p("/src/e"), DurableDeleteBasis::Leaf(file_node(&f1)))
            .unwrap();
        assert_eq!(d5.position().generation().get(), generation);
        assert_eq!(d5.position().seq().get(), 5);
        assert_eq!(store.checkout_op_watermark(&ck).unwrap().settled_seq, 3);

        // Settle seq 4 -> watermark 4; settle seq 5 -> watermark 5.
        assert!(
            store
                .settle_pending_delete_if_present(&ck, &p("/src/a"), d4.op_id())
                .unwrap()
                .is_settled()
        );
        assert_eq!(store.checkout_op_watermark(&ck).unwrap().settled_seq, 4);
        assert!(
            store
                .settle_pending_delete_if_present(&ck, &p("/src/e"), d5.op_id())
                .unwrap()
                .is_settled()
        );
        assert_eq!(store.checkout_op_watermark(&ck).unwrap().settled_seq, 5);

        generation
    };

    // Reopen from disk: watermark and next_seq must never regress.
    let reopened = RedbStorage::open(&db_path).unwrap();
    assert_eq!(
        reopened.outbound_op_seq(&ck).unwrap(),
        Some((generation, 6))
    );
    let wm_reopen = reopened.checkout_op_watermark(&ck).unwrap();
    assert_eq!(wm_reopen.generation, generation);
    assert_eq!(wm_reopen.settled_seq, 5);
    let d6 = reopened
        .enqueue_pending_delete(&ck, p("/src/f"), DurableDeleteBasis::Leaf(file_node(&f2)))
        .unwrap();
    assert_eq!(d6.position().generation().get(), generation);
    assert_eq!(d6.position().seq().get(), 6);
    assert_eq!(reopened.checkout_op_watermark(&ck).unwrap().settled_seq, 5);
}

/// Round 25 Finding 5: When `publish_retry_batch` rolls back an attached
/// directory-delete retry inside a grouped `Delete` claim (triggered by an
/// error during the trailing outbound pump), rollback removes ONLY the failed
/// retry transfer while preserving all sibling transfers in the grouped claim
/// and leaving no stranded transfer behind.
#[test]
fn delete_retry_batch_rollback_preserves_sibling_transfers() {
    use arborsync_core::{
        DurableOutboundOp,
        protocol::TransferId,
        slave::SlaveStep,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );

    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // Seed `/src/d`, `/src/d/sub` (subdir), and `/src/d/sib` (sibling file).
    let _d_meta = a.seed_remote_dir("src", "/src/d");
    let sub_meta = a.seed_remote_dir("src", "/src/d/sub");
    let _sib_meta = a.seed_remote_file("src", "/src/d/sib", b"sibling-body");

    // Delete `/src/d` recursively -> single grouped Delete claim with 3 transfers.
    fs::remove_dir_all(local.join("d")).unwrap();
    let del_msgs = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
    let mut tid_sub = None;
    let mut tid_sib = None;
    let mut tid_d = None;
    let mut orig_sub_op = None;
    for msg in &del_msgs {
        if let ProtocolMessage::Delete {
            transfer_id,
            op_id,
            path,
            ..
        } = msg
        {
            if path == &p("/src/d/sub") {
                tid_sub = Some(*transfer_id);
                orig_sub_op = *op_id;
            } else if path == &p("/src/d/sib") {
                tid_sib = Some(*transfer_id);
            } else if path == &p("/src/d") {
                tid_d = Some(*transfer_id);
            }
        }
    }
    let tid_sub = tid_sub.expect("Delete(/src/d/sub)");
    let tid_sib = tid_sib.expect("Delete(/src/d/sib)");
    let tid_d = tid_d.expect("Delete(/src/d)");
    let orig_sub_op = orig_sub_op.expect("op_id for /src/d/sub");

    // Stage an independent dirty path `/src/z/<overlong>` held behind an ApplyMeta guard
    // on `/src/z`, then replace file `z` with a real directory and drop the guard
    // so the next outbound pump (inside `publish_retry_batch`) fails with ENAMETOOLONG!
    let z_host = local.join("z");
    fs::write(&z_host, b"same-z").unwrap();
    set_mtime_ns(&z_host, 1_700_000_000_000_000_000);
    let incoming_z = announce(
        "src",
        "/src/z",
        file_meta_at(b"same-z", 1_700_000_555_000_000_000, 0o100644),
        None,
    );
    let SlaveStep::ApplyMeta { job: job_z, .. } = a.step(incoming_z).unwrap() else {
        panic!("expected SlaveStep::ApplyMeta for /src/z");
    };
    let z_overlong = p(&format!("/src/z/{}", "b".repeat(300)));
    assert!(
        a.note_local("src", LocalEvent::Changed(z_overlong))
            .unwrap()
            .is_empty(),
        "/src/z/<overlong> must sit blocked in dirty behind ApplyMeta guard"
    );
    fs::remove_file(&z_host).unwrap();
    fs::create_dir(&z_host).unwrap();
    drop(job_z);

    // Deliver mtime-only CasReject for `/src/d/sub`: persists retry in redb,
    // attaches retry transfer onto the grouped `/src/d` Delete claim, then hits
    // ENAMETOOLONG in `publish_retry_batch` and rolls back ONLY the retry transfer!
    let drifted_sub = dir_meta_at(MTIME + 10_000_000_000, sub_meta.mode());
    let err = a
        .step(cas_reject(tid_sub, "src", "/src/d/sub", Some(drifted_sub)))
        .expect_err("publish_retry_batch must fail on ENAMETOOLONG from /src/z/<overlong> and roll back");
    let _ = err;

    // Retry row IS persisted in PENDING_OUTBOUND with a fresh op_id (`retried = true`).
    let retry_op_id = match store.get_pending_outbound(&ck, &p("/src/d/sub")).unwrap() {
        Some(DurableOutboundOp::Delete(del)) => {
            assert_ne!(del.op_id(), orig_sub_op, "retry must allocate fresh op_id");
            assert!(del.basis().retried(), "retry basis must mark retried=true");
            del.op_id()
        }
        other => panic!("expected persisted retry PendingDelete(/src/d/sub), got {other:?}"),
    };

    // Clean up directory `z` so subsequent pumps succeed cleanly.
    fs::remove_dir(&z_host).unwrap();

    // Sibling transfers `tid_sib` and `tid_d` MUST STILL BE LIVE in the grouped
    // Delete claim and settle cleanly when accepted!
    let _ = a.send_and_drain(cas_accept(tid_sib, "src", "/src/d/sib", None));
    assert_eq!(
        store.get_pending_outbound(&ck, &p("/src/d/sib")).unwrap(),
        None,
        "sibling transfer tid_sib must remain intact and settle after retry rollback"
    );

    let after_d = a.send_and_drain(cas_accept(tid_d, "src", "/src/d", None));
    assert_eq!(
        store.get_pending_outbound(&ck, &p("/src/d")).unwrap(),
        None,
        "sibling transfer tid_d must remain intact and settle after retry rollback"
    );

    // No stranded transfer remains for the rolled-back retry: settling the last
    // sibling transfer immediately unblocks and replays the persisted retry
    // PendingDelete(/src/d/sub) (or a matching RootAck dispatches it if not yet sent).
    let mut replay_msgs = after_d;
    if !replay_msgs.iter().any(|msg| {
        matches!(
            msg,
            ProtocolMessage::Delete {
                op_id,
                path,
                ..
            } if path == &p("/src/d/sub") && *op_id == Some(retry_op_id)
        )
    }) {
        replay_msgs.extend(a.send(ProtocolMessage::RootAck {
            checkout_id: "src".into(),
            path: p("/src"),
            matched: true,
            master_root: arborsync_core::hash::SubtreeRoot::ZERO,
        }));
    }
    let replayed_tid: TransferId = replay_msgs
        .iter()
        .find_map(|msg| match msg {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p("/src/d/sub") && *op_id == Some(retry_op_id) => Some(*transfer_id),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!("rolled-back retry must leave no stranded transfer blocking replay: {replay_msgs:?}")
        });

    let _ = a.send_and_drain(cas_accept(replayed_tid, "src", "/src/d/sub", None));
    assert!(
        store.list_pending_outbound(&ck).unwrap().is_empty(),
        "all deletes including replayed retry must settle cleanly"
    );
}

/// Round 26 Finding 1: A durable journal operation (`PendingRename` or
/// `PendingDelete`) that fails with `TransferFailure::NoSession`,
/// `InvalidRename`, or `ReservedName` MUST NOT spin in an unbounded retry loop
/// on subsequent local events or outbound pumps. `NoSession` transitions the
/// op to `AwaitingSubscription` and replays it ONCE only after a fresh
/// `Subscribe` + `SubscribeAck`.
#[test]
fn failed_transfer_does_not_loop_retry_until_resubscribed() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );

    // Subscribe cleanly.
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // 1. NoSession failure on a durable Rename: must NOT retry immediately or
    //    on subsequent local events / pumps, and MUST replay ONCE after fresh
    //    Subscribe + SubscribeAck.
    let x_meta = a.seed_remote_file("src", "/src/x", b"hello-x");
    fs::rename(local.join("x"), local.join("y")).unwrap();
    let ren_msgs = a
        .note_local_batch(
            "src",
            [LocalEvent::Renamed {
                from: p("/src/x"),
                to: p("/src/y"),
            }],
        )
        .unwrap();
    let (tid1, op_a) = ren_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Rename {
                transfer_id,
                op_id: Some(op_id),
                from,
                to,
                ..
            } if from == &p("/src/x") && to == &p("/src/y") => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected Rename(/src/x -> /src/y), got {ren_msgs:?}"));

    let after_no_session = a.send_and_drain(transfer_failed(
        tid1,
        "src",
        "/src/x",
        TransferFailure::NoSession,
    ));
    assert!(
        after_no_session.is_empty(),
        "NoSession failure must NOT trigger an immediate retry: {after_no_session:?}"
    );

    let after_changed = a.note_local("src", LocalEvent::Changed(p("/src/y"))).unwrap();
    assert!(
        after_changed.is_empty(),
        "local event on blocked destination must NOT retry NoSession op: {after_changed:?}"
    );
    let after_pump = a.finish_crawl().unwrap();
    assert!(
        after_pump.is_empty(),
        "outbound pump must NOT retry NoSession op before resubscribe: {after_pump:?}"
    );

    // Fresh Subscribe + SubscribeAck clears AwaitingSubscription and replays
    // Rename(op_id = op_a) ONCE cleanly.
    let _ = a.subscribe();
    let mut resub_msgs = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    resub_msgs.extend(a.finish_crawl().unwrap());
    let replayed: Vec<_> = resub_msgs
        .iter()
        .filter_map(|m| match m {
            ProtocolMessage::Rename {
                transfer_id,
                op_id,
                from,
                to,
                ..
            } if from == &p("/src/x") && to == &p("/src/y") => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .collect();
    assert_eq!(
        replayed.len(),
        1,
        "fresh SubscribeAck must replay Rename(op_id=A) exactly once: {resub_msgs:?}"
    );
    assert_eq!(replayed[0].1, Some(op_a));
    let _ = a.send_and_drain(cas_accept(
        replayed[0].0,
        "src",
        "/src/y",
        Some(file_node(&x_meta)),
    ));
    assert!(
        store.list_pending_outbound(&ck).unwrap().is_empty(),
        "replayed Rename must settle cleanly after SubscribeAck"
    );

    // 2. Permanent structural failures (`InvalidRename`, `ReservedName`) on a
    //    subscribed checkout execute `RetireAndReconcile`: 0 retries of the
    //    refused op, permanently invalid journal rows are retired, and `/src/p2`
    //    progresses cleanly to `FileAnnounce`.
    let _p_meta = a.seed_remote_file("src", "/src/p", b"hello-p");
    fs::rename(local.join("p"), local.join("p2")).unwrap();
    let ren_p = a
        .note_local_batch(
            "src",
            [LocalEvent::Renamed {
                from: p("/src/p"),
                to: p("/src/p2"),
            }],
        )
        .unwrap();
    let tid_p = ren_p
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Rename {
                transfer_id, from, ..
            } if from == &p("/src/p") => Some(*transfer_id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected Rename(/src/p -> /src/p2), got {ren_p:?}"));

    let after_invalid = a.send_and_drain(transfer_failed(
        tid_p,
        "src",
        "/src/p",
        TransferFailure::InvalidRename,
    ));
    assert!(
        !after_invalid
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Rename { .. })),
        "InvalidRename must emit ZERO Rename retries: {after_invalid:?}"
    );
    assert!(
        after_invalid.iter().any(|m| matches!(
            m,
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/p2")
        )),
        "InvalidRename must retire the refused Rename and allow /src/p2 to progress to FileAnnounce: {after_invalid:?}"
    );
    assert!(
        !matches!(
            store.get_pending_outbound(&ck, &p("/src/p")).unwrap(),
            Some(arborsync_core::storage::DurableOutboundOp::Rename(_))
        ),
        "permanently invalid PendingRename(/src/p -> /src/p2) must be retired"
    );
    let after_p2_change = a.note_local("src", LocalEvent::Changed(p("/src/p2"))).unwrap();
    assert!(
        !after_p2_change
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Rename { .. })),
        "local event must NOT retry InvalidRename op: {after_p2_change:?}"
    );
    let after_p2_pump = a.finish_crawl().unwrap();
    assert!(
        !after_p2_pump
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Rename { .. })),
        "pump must NOT retry InvalidRename op: {after_p2_pump:?}"
    );

    let _q_meta = a.seed_remote_file("src", "/src/q", b"hello-q");
    fs::remove_file(local.join("q")).unwrap();
    let del_q = a.note_local("src", LocalEvent::Removed(p("/src/q"))).unwrap();
    let tid_q = del_q
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id, path, ..
            } if path == &p("/src/q") => Some(*transfer_id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected Delete(/src/q), got {del_q:?}"));

    let after_reserved = a.send_and_drain(transfer_failed(
        tid_q,
        "src",
        "/src/q",
        TransferFailure::ReservedName,
    ));
    assert!(
        after_reserved.is_empty(),
        "ReservedName must NOT trigger immediate retry loop: {after_reserved:?}"
    );
    assert!(
        store.get_pending_outbound(&ck, &p("/src/q")).unwrap().is_none(),
        "permanently invalid PendingDelete(/src/q) must be retired"
    );
    assert!(
        a.note_local("src", LocalEvent::Removed(p("/src/q")))
            .unwrap()
            .is_empty(),
        "local event must NOT retry ReservedName op"
    );
    assert!(
        a.finish_crawl().unwrap().is_empty(),
        "pump must NOT retry ReservedName op"
    );
}

/// Round 26 Finding 2: Delivering `TransferOutcome::Rejected(Some(winner))`
/// (File, Dir, or Symlink winner) for a pending child delete `/src/d/x` when
/// `/src/d` has been replaced offline by a self-referential symlink loop
/// `d -> d` MUST succeed without `ELOOP` (`FilesystemLoop`), settle
/// `PendingDelete(/src/d/x)`, and schedule ancestor `/src/d` for forced
/// reconciliation (waiting cleanly behind in-flight `Delete(/src/d)` and
/// announcing symlink `/src/d` once `Delete(/src/d)` settles).
#[test]
fn delete_rejection_with_live_winner_under_symlink_loop_schedules_ancestor_reconcile_without_eloop()
{
    use arborsync_core::{
        CanonicalPath,
        meta::FileMetadata,
        protocol::TransferId,
        slave::SlaveStep,
        storage::{CheckoutId, RedbStorage},
    };

    fn run_variant(label: &str, winner: FileMetadata) {
        let s = SyncSandbox::new();
        let local = s.add_checkout("dev-alice", "src");
        let db_path = s.slave_db("dev-alice");
        let ck = CheckoutId::new("src");

        // Session 1: sync `/src/d/x`, delete `/src/d` recursively undelivered.
        {
            let store = RedbStorage::open(&db_path).unwrap();
            let mut a = s.open_slave_with_store(
                "dev-alice",
                &[("src", "/src", &local)],
                store.clone(),
                MemoryContent::new(),
            );
            a.seed_remote_dir("src", "/src/d");
            a.seed_remote_file("src", "/src/d/x", b"child");

            fs::remove_dir_all(local.join("d")).unwrap();
            let undelivered = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
            assert_eq!(undelivered.len(), 2, "{label}: expected 2 deletes");
            assert!(
                store
                    .get_pending_outbound(&ck, &p("/src/d/x"))
                    .unwrap()
                    .is_some()
            );
            assert!(
                store
                    .get_pending_outbound(&ck, &p("/src/d"))
                    .unwrap()
                    .is_some()
            );
        }

        // Offline: replace `d` with self-referential symlink loop `d -> d`.
        std::os::unix::fs::symlink("d", local.join("d")).unwrap();

        // Session 2: reopen, process SubscribeAck (replaying Delete(d/x) and
        // Delete(d)), then deliver CasReject(Some(winner)) for `/src/d/x`.
        {
            let store = RedbStorage::open(&db_path).unwrap();
            let mut a = s.open_slave_with_store(
                "dev-alice",
                &[("src", "/src", &local)],
                store.clone(),
                MemoryContent::new(),
            );
            let mut ack_msgs = a.send(ProtocolMessage::SubscribeAck {
                checkouts: Vec::new(),
            });
            ack_msgs.extend(a.finish_crawl().unwrap());

            let deletes: Vec<(TransferId, CanonicalPath)> = ack_msgs
                .iter()
                .filter_map(|m| match m {
                    ProtocolMessage::Delete {
                        transfer_id, path, ..
                    } => Some((*transfer_id, path.clone())),
                    _ => None,
                })
                .collect();
            assert_eq!(
                deletes.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>(),
                vec![p("/src/d/x"), p("/src/d")],
                "{label}: SubscribeAck must replay Delete(/src/d/x) then Delete(/src/d): {ack_msgs:?}"
            );

            let step_x = a
                .step(cas_reject(deletes[0].0, "src", "/src/d/x", Some(winner)))
                .unwrap_or_else(|err| {
                    panic!("{label}: CasReject(Some(winner)) under symlink loop must not fail with ELOOP: {err:?}")
                });
            assert!(
                matches!(step_x, SlaveStep::Reply(_)),
                "{label}: expected SlaveStep::Reply (no ELOOP / no doomed ApplyMeta or Signature), got {step_x:?}"
            );
            assert_eq!(
                store.get_pending_outbound(&ck, &p("/src/d/x")).unwrap(),
                None,
                "{label}: PendingDelete(/src/d/x) must settle cleanly"
            );
            assert!(
                store
                    .get_pending_outbound(&ck, &p("/src/d"))
                    .unwrap()
                    .is_some(),
                "{label}: PendingDelete(/src/d) must remain active until its own settlement"
            );

            // Settle Delete(/src/d): ancestor `/src/d` was scheduled for forced
            // reconciliation and waited cleanly behind Delete(/src/d), so Slave
            // now announces symlink `/src/d`.
            let after_d = a.send_and_drain(cas_accept(deletes[1].0, "src", "/src/d", None));
            assert!(
                after_d.iter().any(|m| matches!(
                    m,
                    ProtocolMessage::FileAnnounce { path, new, basis, .. }
                        if path == &p("/src/d")
                            && new.is_symlink()
                            && new.content_hash() == hash_bytes(b"d")
                            && basis.is_none()
                )),
                "{label}: settling Delete(/src/d) must announce symlink /src/d: {after_d:?}"
            );
            assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
        }
    }

    run_variant("file-winner", file_meta(b"master-winner-file"));
    run_variant("dir-winner", dir_meta());
    run_variant("symlink-winner", symlink_meta(b"master-target"));
}

/// Round 26 Finding 3: Delivering `LocalEvent::Removed("/src/y")` on the
/// destination of an unsettled durable `PendingRename(/src/x -> /src/y)` BEFORE
/// `SubscribeAck` MUST be blocked by `OutboundIntent::Delete` admission:
/// `note_local` emits nothing, `PENDING_OUTBOUND[/src/x]` keeps the immutable
/// `PendingRename(x -> y)`, and `PENDING_OUTBOUND[/src/y]` stays `None`. Once
/// `SubscribeAck` replays `Rename(x -> y)` and Master accepts it, Slave
/// immediately emits `Delete(/src/y)` with the settled basis and both converge.
#[test]
fn local_removed_on_rename_dest_before_subscribe_ack_is_blocked_by_pending_rename() {
    use arborsync_core::{
        DurableOutboundOp,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let mut master = alice_master(&s, MemoryContent::new());
    master.sub_alice();
    let local = s.add_checkout("dev-alice", "src");
    let db_path = s.slave_db("dev-alice");
    let ck = CheckoutId::new("src");

    // Session 1: sync `/src/x`, rename `x -> y` locally without delivering to
    // Master, then disconnect.
    let (orig_op_id, x_meta) = {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        // Write `/src/x` locally and sync to Master so both sides share exact basis.
        fs::write(local.join("x"), b"hello-rename-dest").unwrap();
        let ann_msgs = a.note_local("src", LocalEvent::Changed(p("/src/x"))).unwrap();
        let (ann_tid, x_meta) = match &ann_msgs[..] {
            [ProtocolMessage::FileAnnounce {
                transfer_id,
                path,
                new,
                ..
            }] if path == &p("/src/x") => (*transfer_id, new.clone()),
            other => panic!("expected FileAnnounce(/src/x), got {other:?}"),
        };
        let (sig_id, _, _) = master.expect_sig_req(ALICE, ann_msgs[0].clone());
        assert_eq!(sig_id, ann_tid);
        let accept_x = master_send(
            master
                .apply_bulk(
                    ALICE,
                    whole_header_id(ann_tid, "src", "/src/x", b"hello-rename-dest"),
                    b"hello-rename-dest",
                )
                .unwrap(),
        );
        let _ = a.send_and_drain(accept_x);

        // Rename `x -> y` locally and leave the emitted Rename undelivered.
        fs::rename(local.join("x"), local.join("y")).unwrap();
        let ren_msgs = a
            .note_local_batch(
                "src",
                [LocalEvent::Renamed {
                    from: p("/src/x"),
                    to: p("/src/y"),
                }],
            )
            .unwrap();
        let orig_op_id = ren_msgs
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::Rename {
                    op_id: Some(op_id),
                    from,
                    to,
                    ..
                } if from == &p("/src/x") && to == &p("/src/y") => Some(*op_id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected Rename(/src/x -> /src/y), got {ren_msgs:?}"));
        (orig_op_id, x_meta)
    };

    // Offline: remove `y` on disk.
    fs::remove_file(local.join("y")).unwrap();

    // Session 2: reopen Slave, send Subscribe (awaiting SubscribeAck), and
    // deliver LocalEvent::Removed("/src/y") BEFORE SubscribeAck.
    {
        let store = RedbStorage::open(&db_path).unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let _ = a.subscribe();

        let before_ack = a.note_local("src", LocalEvent::Removed(p("/src/y"))).unwrap();
        assert!(
            before_ack.is_empty(),
            "LocalEvent::Removed(/src/y) before SubscribeAck must emit no premature Delete: {before_ack:?}"
        );
        match store.get_pending_outbound(&ck, &p("/src/x")).unwrap() {
            Some(DurableOutboundOp::Rename(ren)) => {
                assert_eq!(ren.op_id(), orig_op_id);
                assert_eq!(ren.from(), &p("/src/x"));
                assert_eq!(ren.to(), &p("/src/y"));
            }
            other => panic!(
                "PENDING_OUTBOUND[/src/x] must still hold PendingRename(x -> y), got {other:?}"
            ),
        }
        assert_eq!(
            store.get_pending_outbound(&ck, &p("/src/y")).unwrap(),
            None,
            "PENDING_OUTBOUND[/src/y] must remain None while PendingRename(x -> y) is unsettled"
        );

        // Process SubscribeAck: replays immutable Rename(x -> y) FIRST without
        // emitting any premature Delete(/src/y).
        let mut ack_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        ack_msgs.extend(a.finish_crawl().unwrap());
        assert!(
            !ack_msgs.iter().any(|m| matches!(
                m,
                ProtocolMessage::Delete { path, .. } if path == &p("/src/y")
            )),
            "SubscribeAck must NOT emit Delete(/src/y) before Rename(x -> y) settles: {ack_msgs:?}"
        );
        let rename_msg = ack_msgs
            .into_iter()
            .find(|m| {
                matches!(
                    m,
                    ProtocolMessage::Rename {
                        op_id,
                        from,
                        to,
                        ..
                    } if *op_id == Some(orig_op_id) && from == &p("/src/x") && to == &p("/src/y")
                )
            })
            .expect("SubscribeAck must replay immutable Rename(x -> y)");

        // Master accepts Rename(x -> y).
        let ren_accept = master_send(master.handle(ALICE, rename_msg).unwrap());
        assert!(
            matches!(
                ren_accept,
                ProtocolMessage::TransferResult(TransferResult {
                    outcome: TransferOutcome::Accepted(_),
                    ..
                })
            ),
            "Master must accept replayed Rename(x -> y): {ren_accept:?}"
        );
        assert!(s.central_exists("src/y"));
        assert!(!s.central_exists("src/x"));

        // Slave settles Rename(x -> y) and immediately emits Delete(/src/y)
        // with the settled basis.
        let after_ren = a.send_and_drain(ren_accept);
        let del_y_msg = after_ren
            .into_iter()
            .find(|m| {
                matches!(
                    m,
                    ProtocolMessage::Delete { path, basis, .. }
                        if path == &p("/src/y") && *basis == file_node(&x_meta)
                )
            })
            .expect("settling Rename(x -> y) must immediately emit Delete(/src/y) with settled basis");

        // Master deletes `/src/y`, Slave settles Delete(/src/y), both converge.
        let del_accept = master_send(master.handle(ALICE, del_y_msg).unwrap());
        let _ = a.send_and_drain(del_accept);

        assert!(!s.central_exists("src/x"));
        assert!(!s.central_exists("src/y"));
        assert!(!local.join("x").exists());
        assert!(!local.join("y").exists());
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
        let final_report = a
            .rescan("src")
            .unwrap()
            .into_iter()
            .find(|m| matches!(m, ProtocolMessage::RootReport { .. }))
            .expect("rescan emits RootReport");
        assert!(
            matches!(
                master.handle(ALICE, final_report).unwrap(),
                arborsync_core::master::Reply::Send(ProtocolMessage::RootAck { matched: true, .. })
            ),
            "Master and Slave subtree roots must converge after Rename then Delete"
        );
    }
}

/// Round 26 Finding 4:
/// 1. Subscribed rescan-only delete when Master has an extra unrelated file
///    (causing `RootAck(matched=false)`) MUST dispatch `Delete(/src/x)` at
///    rescan commit time alongside `RootReport` and converge cleanly.
/// 2. When a `PendingDelete(/src/x)` was created by an unsubscribed rescan,
///    then becomes `Ready` on a subscribed checkout without being covered by a
///    mismatching `RootAck(matched=false)` + `DirListResponse` (which lists
///    only `/src/other`), recreating `/src/x` locally without a watcher event
///    and running `rescan("src")` MUST cause `absorb_walked_into` to dispatch
///    `Delete(/src/x)` AND retain `DirtyMode::FORCED_SUBTREE(/src/x)` so that
///    once `Delete(/src/x)` settles, recreated `/src/x` is announced with
///    `basis = None` and both converge.
#[test]
fn rescan_only_delete_with_mismatching_root_ack_and_recreation_converges() {
    use arborsync_core::{
        DurableOutboundOp,
        storage::{CheckoutId, RedbStorage},
    };

    // --- Sub-variant 1: Subscribed rescan-only delete with mismatching RootAck ---
    {
        let s = SyncSandbox::new();
        let mut master = alice_master(&s, MemoryContent::new());
        master.sub_alice();
        let local = s.add_checkout("dev-alice", "src");
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("src");
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        // Sync `/src/x` between Slave and Master.
        fs::write(local.join("x"), b"orig-x").unwrap();
        let ann = a.note_local("src", LocalEvent::Changed(p("/src/x"))).unwrap();
        let (tid, _, _) = master.expect_sig_req(ALICE, ann[0].clone());
        let accept = master_send(
            master
                .apply_bulk(
                    ALICE,
                    whole_header_id(tid, "src", "/src/x", b"orig-x"),
                    b"orig-x",
                )
                .unwrap(),
        );
        let _ = a.send_and_drain(accept);

        // Master also has an unrelated extra file `/src/other` so RootAck will
        // return `matched = false`.
        let other_meta = master.seed_file(ALICE, "src", "/src/other", b"extra-other");
        let _ = other_meta;

        // Remove `/src/x` locally WITHOUT a watcher event and run rescan("src").
        fs::remove_file(local.join("x")).unwrap();
        let rescan_msgs = a.rescan("src").unwrap();
        let del_x = rescan_msgs
            .iter()
            .find(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p("/src/x")))
            .cloned()
            .unwrap_or_else(|| {
                panic!("subscribed rescan must immediately dispatch Delete(/src/x): {rescan_msgs:?}")
            });
        let report = rescan_msgs
            .iter()
            .find(|m| matches!(m, ProtocolMessage::RootReport { path, .. } if path == &p("/src")))
            .cloned()
            .unwrap_or_else(|| {
                panic!("subscribed rescan must emit RootReport(/src): {rescan_msgs:?}")
            });

        // Deliver Delete(/src/x) to Master and settle on Slave.
        let del_accept = master_send(master.handle(ALICE, del_x).unwrap());
        let _ = a.send_and_drain(del_accept);
        assert!(!s.central_exists("src/x"));
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());

        // Deliver RootReport -> RootAck(matched=false) -> DirListRequest ->
        // DirListResponse -> FileAnnounce(/src/other) -> SignatureRequest -> Bulk.
        let ack = master_send(master.handle(ALICE, report).unwrap());
        assert!(
            matches!(ack, ProtocolMessage::RootAck { matched: false, .. }),
            "expected mismatching RootAck due to /src/other, got {ack:?}"
        );
        let mut slave_out = a.send_and_drain(ack);
        while !slave_out.is_empty() {
            let mut next_slave_out = Vec::new();
            for msg in slave_out {
                match master.handle(ALICE, msg).unwrap() {
                    arborsync_core::master::Reply::Send(reply) => {
                        next_slave_out.extend(a.send_and_drain(reply));
                    }
                    arborsync_core::master::Reply::Bulk(bulk) => {
                        let body = fs::read(s.central_root().join("src/other")).unwrap();
                        let header = bulk.header.clone();
                        let reply = a.apply_bulk(header, &body).unwrap();
                        next_slave_out.extend(slave_send_and_drain(&mut a, reply));
                    }
                    arborsync_core::master::Reply::SendMany(replies) => {
                        for r in replies {
                            next_slave_out.extend(a.send_and_drain(r));
                        }
                    }
                    arborsync_core::master::Reply::Quiet => {}
                    other => panic!("unexpected master reply: {other:?}"),
                }
            }
            slave_out = next_slave_out;
        }
        assert!(!s.central_exists("src/x"));
        assert!(!local.join("x").exists());
        assert_eq!(fs::read(local.join("other")).unwrap(), b"extra-other");
        let final_report = a
            .rescan("src")
            .unwrap()
            .into_iter()
            .find(|m| matches!(m, ProtocolMessage::RootReport { .. }))
            .expect("rescan emits RootReport");
        assert!(
            matches!(
                master.handle(ALICE, final_report).unwrap(),
                arborsync_core::master::Reply::Send(ProtocolMessage::RootAck { matched: true, .. })
            ),
            "Sub-variant 1: Master and Slave must converge"
        );
    }

    // --- Sub-variant 2: Unsubscribed rescan PendingDelete + mismatching DirList + recreate ---
    {
        let s = SyncSandbox::new();
        let mut master = alice_master(&s, MemoryContent::new());
        master.sub_alice();
        let local = s.add_checkout("dev-alice", "src");
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("src");
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        // Sync `/src/x` (`b"v1"`) on both Slave and Master, and also seed
        // `/src/other` on Master.
        fs::write(local.join("x"), b"v1").unwrap();
        let ann = a.note_local("src", LocalEvent::Changed(p("/src/x"))).unwrap();
        let (tid, _, _) = master.expect_sig_req(ALICE, ann[0].clone());
        let accept = master_send(
            master
                .apply_bulk(ALICE, whole_header_id(tid, "src", "/src/x", b"v1"), b"v1")
                .unwrap(),
        );
        let _ = a.send_and_drain(accept);
        let other_meta = master.seed_file(ALICE, "src", "/src/other", b"only-other");

        // Disconnect (unsubscribed), remove `/src/x` locally without a watcher
        // event, and run `rescan("src")` -> persists `PendingDelete(/src/x)`
        // without dispatching any `Delete`.
        a.reset_session_state();
        fs::remove_file(local.join("x")).unwrap();
        let unsub_rescan = a.rescan("src").unwrap();
        assert!(
            !unsub_rescan
                .iter()
                .any(|m| matches!(m, ProtocolMessage::Delete { .. })),
            "unsubscribed rescan must not emit Delete: {unsub_rescan:?}"
        );
        let pending_op_id = match store.get_pending_outbound(&ck, &p("/src/x")).unwrap() {
            Some(DurableOutboundOp::Delete(del)) => del.op_id(),
            other => panic!("expected PendingDelete(/src/x) from unsubscribed rescan, got {other:?}"),
        };

        // Re-subscribe; simulate the replayed Delete hitting RecoveryInProgress
        // and recovery then clearing so Slave is subscribed with `PendingDelete(/src/x)`
        // Ready in redb but not yet dispatched (before the next RootAck), then
        // deliver a DirListResponse containing ONLY `/src/other` (missing `/src/x`).
        let _ = a.subscribe();
        let mut ack_msgs = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        ack_msgs.extend(a.finish_crawl().unwrap());
        let first_del_tid = ack_msgs
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::Delete {
                    transfer_id,
                    op_id,
                    path,
                    ..
                } if path == &p("/src/x") && *op_id == Some(pending_op_id) => Some(*transfer_id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected Delete(/src/x) on SubscribeAck: {ack_msgs:?}"));
        let _ = a.send_and_drain(transfer_failed(
            first_del_tid,
            "src",
            "/src/x",
            TransferFailure::RecoveryInProgress,
        ));
        let _ = a.send_and_drain(ProtocolMessage::RecoveryState {
            entries: vec![arborsync_core::recovery::RecoveryEntry::aborted(
                p("/src"),
                arborsync_core::recovery::EpochId::from_bytes([1; 16]),
                1,
            )],
        });
        let dl_out = a.send_and_drain(dir_list_resp(
            "src",
            "/src",
            None,
            vec![dir_file("other", &other_meta)],
            false,
        ));
        assert!(
            !dl_out
                .iter()
                .any(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p("/src/x"))),
            "DirListResponse with only /src/other does not replay /src/x: {dl_out:?}"
        );
        // Pull `/src/other` to completion so only `/src/x` remains.
        if let Some(ProtocolMessage::FileAnnounce { .. }) = dl_out.first() {
            unreachable!();
        }
        let other_ann = a.send_and_drain(announce("src", "/src/other", other_meta.clone(), None));
        let other_sig_tid = match &other_ann[..] {
            [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
            other => panic!("expected SignatureRequest for /src/other, got {other:?}"),
        };
        let _ = a
            .apply_bulk(
                whole_header_id(other_sig_tid, "src", "/src/other", b"only-other"),
                b"only-other",
            )
            .unwrap();
        assert!(
            store
                .get_pending_outbound(&ck, &p("/src/x"))
                .unwrap()
                .is_some(),
            "PendingDelete(/src/x) must still be persisted and undispatched"
        );

        // Recreate `/src/x` locally WITHOUT a watcher event, and run `rescan("src")`:
        // `absorb_walked_into` MUST dispatch `Delete(/src/x)` AND retain
        // `DirtyMode::FORCED_SUBTREE(/src/x)`.
        fs::write(local.join("x"), b"v2-recreated").unwrap();
        let rescan2 = a.rescan("src").unwrap();
        let del_x_msg = rescan2
            .iter()
            .find(|m| {
                matches!(
                    m,
                    ProtocolMessage::Delete { op_id, path, .. }
                        if path == &p("/src/x") && *op_id == Some(pending_op_id)
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!("rescan absorb_walked_into must dispatch PendingDelete(/src/x): {rescan2:?}")
            });
        assert!(
            !rescan2.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/x")
            )),
            "recreated /src/x must wait behind Delete(/src/x): {rescan2:?}"
        );

        // Deliver Delete(/src/x) to Master -> Master deletes `/src/x` ->
        // settling Delete(/src/x) on Slave immediately announces recreated
        // `/src/x` with `basis = None`!
        let del_accept = master_send(master.handle(ALICE, del_x_msg).unwrap());
        let after_del = a.send_and_drain(del_accept);
        let recreated_ann = after_del
            .iter()
            .find(|m| {
                matches!(
                    m,
                    ProtocolMessage::FileAnnounce { path, new, basis, .. }
                        if path == &p("/src/x")
                            && new.content_hash() == hash_bytes(b"v2-recreated")
                            && basis.is_none()
                )
            })
            .cloned()
            .unwrap_or_else(|| {
                panic!(
                    "settling Delete(/src/x) must immediately announce recreated /src/x with basis=None: {after_del:?}"
                )
            });

        // Drive recreated `/src/x` to Master and settle.
        let (recreate_tid, _, _) = master.expect_sig_req(ALICE, recreated_ann);
        let recreate_accept = master_send(
            master
                .apply_bulk(
                    ALICE,
                    whole_header_id(recreate_tid, "src", "/src/x", b"v2-recreated"),
                    b"v2-recreated",
                )
                .unwrap(),
        );
        let _ = a.send_and_drain(recreate_accept);

        assert_eq!(s.read_central("src/x"), b"v2-recreated");
        assert_eq!(fs::read(local.join("x")).unwrap(), b"v2-recreated");
        assert_eq!(fs::read(local.join("other")).unwrap(), b"only-other");
        assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
        let final_report = a
            .rescan("src")
            .unwrap()
            .into_iter()
            .find(|m| matches!(m, ProtocolMessage::RootReport { .. }))
            .expect("rescan emits RootReport");
        assert!(
            matches!(
                master.handle(ALICE, final_report).unwrap(),
                arborsync_core::master::Reply::Send(ProtocolMessage::RootAck { matched: true, .. })
            ),
            "Sub-variant 2: Master and Slave must converge with recreated /src/x"
        );
    }
}

/// Round 27 Finding 1:
/// Rescan must enforce `is_blocked` admission before deleting absent indexed
/// entries so a local delete occurring while a `FileAnnounce` is still
/// in-flight (withheld `CasAccept`) is deferred to `DirtyMode::CHANGED` rather
/// than emitting a stale `Delete(old)`. Once the withheld `CasAccept(updated)`
/// arrives, Slave immediately emits `Delete(/src/x, basis = file_node(updated))`
/// and both Master and Slave converge with `/src/x` removed.
#[test]
fn rescan_defers_delete_while_announce_in_flight_and_uses_updated_basis() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let mut master = alice_master(&s, MemoryContent::new());
    master.sub_alice();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // 1. Synchronize `/src/x` containing `b"old"`.
    fs::write(local.join("x"), b"old").unwrap();
    let ann_old = a.note_local("src", LocalEvent::Changed(p("/src/x"))).unwrap();
    let (old_tid, _, _) = master.expect_sig_req(ALICE, ann_old[0].clone());
    let old_accept = master_send(
        master
            .apply_bulk(ALICE, whole_header_id(old_tid, "src", "/src/x", b"old"), b"old")
            .unwrap(),
    );
    let _ = a.send_and_drain(old_accept);
    assert_eq!(s.read_central("src/x"), b"old");

    // 2. Modify `/src/x` to `b"updated"`, deliver `FileAnnounce` + bulk upload
    //    so Master commits `updated`, and WITHHOLD Master's `CasAccept(updated)`.
    fs::write(local.join("x"), b"updated").unwrap();
    let ann_updated = a.note_local("src", LocalEvent::Changed(p("/src/x"))).unwrap();
    let updated_meta = match &ann_updated[0] {
        ProtocolMessage::FileAnnounce { path, new, .. } if path == &p("/src/x") => new.clone(),
        other => panic!("expected FileAnnounce(/src/x, updated), got {other:?}"),
    };
    let (upd_tid, _, _) = master.expect_sig_req(ALICE, ann_updated[0].clone());
    let withheld_accept = master_send(
        master
            .apply_bulk(
                ALICE,
                whole_header_id(upd_tid, "src", "/src/x", b"updated"),
                b"updated",
            )
            .unwrap(),
    );
    assert_eq!(s.read_central("src/x"), b"updated");

    // 3. Delete `/src/x` locally and run `rescan("src")` -> must NOT emit a
    //    stale `Delete(/src/x, old)` or enqueue `PendingDelete(/src/x)` while
    //    the announce claim is still in flight.
    fs::remove_file(local.join("x")).unwrap();
    let rescan_msgs = a.rescan("src").unwrap();
    assert!(
        !rescan_msgs
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p("/src/x"))),
        "rescan must defer delete while FileAnnounce(/src/x) is in-flight: {rescan_msgs:?}"
    );
    assert!(
        store.get_pending_outbound(&ck, &p("/src/x")).unwrap().is_none(),
        "rescan must not enqueue stale PendingDelete(/src/x) while blocked by Announce"
    );

    // 4. Deliver withheld `CasAccept(updated)` -> Slave immediately emits
    //    `Delete(/src/x, basis = file_node(&updated_meta))`.
    let after_accept = a.send_and_drain(withheld_accept);
    let del_msg = after_accept
        .into_iter()
        .find(|m| {
            matches!(
                m,
                ProtocolMessage::Delete { path, basis, .. }
                    if path == &p("/src/x") && *basis == file_node(&updated_meta)
            )
        })
        .expect("settling CasAccept(updated) must immediately emit Delete(/src/x) with updated basis");

    // 5. Deliver `Delete` to Master -> Master accepts and both converge.
    let del_accept = master_send(master.handle(ALICE, del_msg).unwrap());
    let _ = a.send_and_drain(del_accept);

    assert!(!s.central_exists("src/x"));
    assert!(!local.join("x").exists());
    assert!(a.meta("src", &p("/src/x")).unwrap().is_none());
    assert!(master.meta(&p("/src/x")).unwrap().is_none());
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());

    let final_report = a
        .rescan("src")
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, ProtocolMessage::RootReport { .. }))
        .expect("rescan emits RootReport");
    assert!(
        matches!(
            master.handle(ALICE, final_report).unwrap(),
            arborsync_core::master::Reply::Send(ProtocolMessage::RootAck { matched: true, .. })
        ),
        "Master and Slave must converge with /src/x deleted"
    );
}

/// Round 27 Finding 2:
/// `TransferFailure::InvalidRename` must retire `PendingRename(x -> y)` with
/// zero `Rename` retries, enqueue fallback source delete for `x`, and unblock
/// subsequent edits to `y` and Master-listing reconciliation for `x` so Master
/// and Slave converge with ONLY `y = new`.
#[test]
fn invalid_rename_retires_and_allows_subsequent_dest_edit_and_source_reconcile() {
    use arborsync_core::{
        DurableOutboundOp,
        storage::{CheckoutId, RedbStorage},
    };

    let s = SyncSandbox::new();
    let mut master = alice_master(&s, MemoryContent::new());
    master.sub_alice();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // 1. Synchronize `/src/x` containing `b"old"`.
    fs::write(local.join("x"), b"old").unwrap();
    let ann_old = a.note_local("src", LocalEvent::Changed(p("/src/x"))).unwrap();
    let old_meta = match &ann_old[0] {
        ProtocolMessage::FileAnnounce { path, new, .. } if path == &p("/src/x") => new.clone(),
        other => panic!("expected FileAnnounce(/src/x), got {other:?}"),
    };
    let (old_tid, _, _) = master.expect_sig_req(ALICE, ann_old[0].clone());
    let old_accept = master_send(
        master
            .apply_bulk(ALICE, whole_header_id(old_tid, "src", "/src/x", b"old"), b"old")
            .unwrap(),
    );
    let _ = a.send_and_drain(old_accept);

    // 2. Rename `x -> y` -> emits `Rename(x -> y)`.
    fs::rename(local.join("x"), local.join("y")).unwrap();
    let ren_msgs = a
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p("/src/x"),
                to: p("/src/y"),
            },
        )
        .unwrap();
    let ren_tid = ren_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Rename {
                transfer_id,
                from,
                to,
                ..
            } if from == &p("/src/x") && to == &p("/src/y") => Some(*transfer_id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected Rename(/src/x -> /src/y), got {ren_msgs:?}"));

    // 3. Deliver `TransferFailure::InvalidRename` -> assert 0 `Rename` retries,
    //    `PendingRename(x -> y)` is retired, and the fallback `Delete(/src/x, basis=old)`
    //    is immediately scheduled and dispatched without waiting for a separate rescan!
    let after_fail = a.send(transfer_failed(
        ren_tid,
        "src",
        "/src/y",
        TransferFailure::InvalidRename,
    ));
    assert!(
        !after_fail
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Rename { .. })),
        "InvalidRename must not retry Rename: {after_fail:?}"
    );
    assert!(
        !matches!(
            store.get_pending_outbound(&ck, &p("/src/x")).unwrap(),
            Some(DurableOutboundOp::Rename(_))
        ),
        "PendingRename(/src/x -> /src/y) must be retired after InvalidRename"
    );
    let del_x = after_fail
        .into_iter()
        .find(|m| {
            matches!(
                m,
                ProtocolMessage::Delete { path, basis, .. }
                    if path == &p("/src/x") && *basis == file_node(&old_meta)
            )
        })
        .expect("InvalidRename must immediately dispatch fallback Delete(/src/x, basis=old)");

    // 4. Modify `y` locally to `b"new"`, deliver `LocalEvent::Changed("/src/y")`
    //    (unblocked even while fallback `Delete(/src/x)` is in flight!), and
    //    upload `y` to Master.
    fs::write(local.join("y"), b"new").unwrap();
    let mut y_msgs = a.note_local("src", LocalEvent::Changed(p("/src/y"))).unwrap();
    y_msgs.extend(a.rescan("src").unwrap());

    let y_announce = y_msgs
        .iter()
        .find(|m| {
            matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, basis, .. }
                    if path == &p("/src/y")
                        && new.content_hash() == hash_bytes(b"new")
                        && basis.is_none()
            )
        })
        .cloned()
        .unwrap_or_else(|| {
            panic!("expected FileAnnounce(/src/y, new, basis=None) after InvalidRename: {y_msgs:?}")
        });
    let (y_tid, _, _) = master.expect_sig_req(ALICE, y_announce);
    let y_accept = master_send(
        master
            .apply_bulk(ALICE, whole_header_id(y_tid, "src", "/src/y", b"new"), b"new")
            .unwrap(),
    );
    let _ = a.send_and_drain(y_accept);
    assert_eq!(s.read_central("src/y"), b"new");

    // 5. Deliver the immediately-dispatched fallback `Delete(/src/x, basis=old)`
    //    to Master and settle its acceptance on Slave.
    let del_accept = master_send(master.handle(ALICE, del_x).unwrap());
    let _ = a.send_and_drain(del_accept);

    // Master and Slave converge with ONLY `y = new`.
    assert!(!s.central_exists("src/x"));
    assert_eq!(s.read_central("src/y"), b"new");
    assert!(!local.join("x").exists());
    assert_eq!(fs::read(local.join("y")).unwrap(), b"new");
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());

    let final_report = a
        .rescan("src")
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, ProtocolMessage::RootReport { .. }))
        .expect("rescan emits RootReport");
    assert!(
        matches!(
            master.handle(ALICE, final_report).unwrap(),
            arborsync_core::master::Reply::Send(ProtocolMessage::RootAck { matched: true, .. })
        ),
        "Master and Slave must converge with ONLY /src/y = new"
    );
}

/// Round 27 Finding 3:
/// Recovery-blocked journal operations are scoped by `(checkout_id, op_id)` and
/// `AwaitingRecovery { path }`: calling `cancel_source_recovery` on another
/// checkout (`docs`, returning `false`/`None`) or clearing recovery on an
/// unrelated prefix (`/src/other`) MUST NOT unblock a pending delete on
/// `/src/x`. Only clearing recovery on a covering prefix (`/src`) unblocks it.
#[test]
fn cancel_source_recovery_on_other_checkout_does_not_unblock_awaiting_recovery_delete() {
    use arborsync_core::{
        hash::SubtreeRoot,
        recovery::{EpochId, RecoveryEntry},
        storage::RedbStorage,
    };

    let s = SyncSandbox::new();
    let local_src = s.add_checkout("dev-alice", "src");
    let local_docs = s.add_checkout("dev-alice", "docs");
    let store = RedbStorage::in_memory().unwrap();
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local_src), ("docs", "/docs", &local_docs)],
        store,
        MemoryContent::new(),
    );
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // 1. Synchronize `/src/x`, then delete `/src/x` -> emits `Delete(/src/x)`.
    let x_meta = a.seed_local_src("x", b"content");
    fs::remove_file(local_src.join("x")).unwrap();
    let del_msgs = a
        .note_local("src", LocalEvent::Removed(p("/src/x")))
        .unwrap();
    let (del_tid, del_op_id) = del_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p("/src/x") => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected Delete(/src/x), got {del_msgs:?}"));

    // 2. Deliver `TransferFailure::RecoveryInProgress` for `/src/x` ->
    //    marks `("src", op_id)` as `AwaitingRecovery { path: "/src/x" }`.
    let fail_out = a.send_and_drain(transfer_failed(
        del_tid,
        "src",
        "/src/x",
        TransferFailure::RecoveryInProgress,
    ));
    assert!(
        fail_out.is_empty(),
        "RecoveryInProgress must hold outbound delete: {fail_out:?}"
    );

    // 3. Call `cancel_source_recovery("docs")` (had == false / removed_prefix == None).
    let (had_docs_recovery, _) = a.cancel_source_recovery("docs").unwrap();
    assert!(!had_docs_recovery);

    // 4. Deliver matching `RootAck("src", "/src", matched = true)` ->
    //    assert 0 messages emitted (delete in `src` is STILL blocked!).
    let after_docs_cancel = a.send_and_drain(root_ack("src", "/src", true, SubtreeRoot::ZERO));
    assert!(
        after_docs_cancel.is_empty(),
        "cancel_source_recovery on unrelated checkout `docs` must NOT unblock /src/x delete: {after_docs_cancel:?}"
    );

    // 5. Clearing recovery on an unrelated prefix `/src/other` must ALSO NOT
    //    unblock `/src/x`.
    let _ = a.send_and_drain(ProtocolMessage::RecoveryState {
        entries: vec![RecoveryEntry::aborted(
            p("/src/other"),
            EpochId::from_bytes([2; 16]),
            1,
        )],
    });
    let after_unrelated_prefix = a.send_and_drain(root_ack("src", "/src", true, SubtreeRoot::ZERO));
    assert!(
        after_unrelated_prefix.is_empty(),
        "clearing recovery on unrelated prefix /src/other must NOT unblock /src/x delete: {after_unrelated_prefix:?}"
    );

    // 6. Deliver `RecoveryState` clearing/aborting recovery on `/src` + matching
    //    `RootAck("src", "/src", matched = true)` -> `Delete(/src/x)` IS dispatched!
    let _ = a.send_and_drain(ProtocolMessage::RecoveryState {
        entries: vec![RecoveryEntry::aborted(
            p("/src"),
            EpochId::from_bytes([1; 16]),
            1,
        )],
    });
    let after_covering_clear = a.send_and_drain(root_ack("src", "/src", true, SubtreeRoot::ZERO));
    assert!(
        after_covering_clear.iter().any(|m| matches!(
            m,
            ProtocolMessage::Delete {
                op_id,
                path,
                basis,
                ..
            } if path == &p("/src/x")
                && *op_id == del_op_id
                && *basis == file_node(&x_meta)
        )),
        "clearing recovery on /src + RootAck(matched=true) must dispatch Delete(/src/x): {after_covering_clear:?}"
    );
}

/// Round 27 Finding 4:
/// Replacing an indexed directory `/src/d` (containing `/src/d/x`) with a
/// self-referential symlink `d -> d` and then delivering a delayed
/// `LocalEvent::Removed("/src/d/x")` via `note_local` MUST succeed without
/// `ELOOP`/`FilesystemLoop`, emit `Delete("/src/d/x")`, and schedule/announce
/// the obstructing symlink `/src/d` cleanly once the descendant delete settles.
#[test]
fn local_removed_under_symlink_loop_succeeds_without_eloop() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let mut master = alice_master(&s, MemoryContent::new());
    master.sub_alice();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // 1. Synchronize `/src/d` and `/src/d/x` on both Slave and Master.
    fs::create_dir(local.join("d")).unwrap();
    fs::write(local.join("d/x"), b"inside-d").unwrap();
    let created = a.note_local("src", LocalEvent::Changed(p("/src/d"))).unwrap();
    for msg in created {
        match &msg {
            ProtocolMessage::FileAnnounce { path, new, .. } if new.is_dir() => {
                assert_eq!(path, &p("/src/d"));
                let acc = master_send(master.handle(ALICE, msg).unwrap());
                let _ = a.send_and_drain(acc);
            }
            ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/d/x") => {
                let (tid, _, _) = master.expect_sig_req(ALICE, msg);
                let acc = master_send(
                    master
                        .apply_bulk(
                            ALICE,
                            whole_header_id(tid, "src", "/src/d/x", b"inside-d"),
                            b"inside-d",
                        )
                        .unwrap(),
                );
                let _ = a.send_and_drain(acc);
            }
            other => panic!("unexpected announce while seeding /src/d/x: {other:?}"),
        }
    }
    assert_eq!(s.read_central("src/d/x"), b"inside-d");

    // 2. Replace `d` on disk with self-referential symlink `d -> d`.
    fs::remove_dir_all(local.join("d")).unwrap();
    std::os::unix::fs::symlink("d", local.join("d")).unwrap();

    // 3. Deliver delayed `LocalEvent::Removed("/src/d/x")` via `note_local`:
    //    must return `Ok(msgs)` with ZERO `FilesystemLoop` error and emit
    //    `Delete("/src/d/x")` while scheduling `/src/d` for rediscovery.
    let msgs = a
        .note_local("src", LocalEvent::Removed(p("/src/d/x")))
        .expect("note_local Removed under self-referential symlink loop must not ELOOP");
    let del_dx = msgs
        .into_iter()
        .find(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p("/src/d/x")))
        .expect("expected Delete(/src/d/x) for obstructed descendant");

    // 4. Settle `Delete("/src/d/x")` on Master -> Slave immediately announces
    //    the obstructing symlink `/src/d` (`d -> d`) cleanly!
    let del_accept = master_send(master.handle(ALICE, del_dx).unwrap());
    let after_del = a.send_and_drain(del_accept);
    let symlink_ann = after_del
        .into_iter()
        .find(|m| {
            matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/d") && new.is_symlink()
            )
        })
        .expect("settling Delete(/src/d/x) must immediately announce obstructing symlink /src/d");

    let (sym_tid, _, _) = master.expect_sig_req(ALICE, symlink_ann);
    let sym_accept = master_send(
        master
            .apply_bulk(ALICE, whole_header_id(sym_tid, "src", "/src/d", b"d"), b"d")
            .unwrap(),
    );
    let _ = a.send_and_drain(sym_accept);

    assert_eq!(
        fs::read_link(s.central_root().join("src/d")).unwrap(),
        std::path::PathBuf::from("d")
    );
    assert_eq!(
        fs::read_link(local.join("d")).unwrap(),
        std::path::PathBuf::from("d")
    );
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());

    let final_report = a
        .rescan("src")
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, ProtocolMessage::RootReport { .. }))
        .expect("rescan emits RootReport");
    assert!(
        matches!(
            master.handle(ALICE, final_report).unwrap(),
            arborsync_core::master::Reply::Send(ProtocolMessage::RootAck { matched: true, .. })
        ),
        "Master and Slave must converge with symlink loop /src/d -> d"
    );
}

/// Round 28 Finding 1:
/// While an outbound `FileAnnounce` (`old -> updated`) is in flight and the
/// file is deleted locally (deferred during rescan), delivering an earlier
/// `DirListResponse` snapshot containing `x = old` MUST NOT bypass the single
/// admission gate and emit `Delete(/src/x, basis = old)`. Once the withheld
/// `CasAccept` for `"updated"` arrives, Slave emits `Delete(/src/x, basis = updated)`
/// and converges with `/src/x` absent on both Master and Slave.
#[test]
fn dir_list_during_in_flight_announce_after_local_delete_does_not_undo_deletion() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let mut master = alice_master(&s, MemoryContent::new());
    master.sub_alice();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // 1. Synchronize `/src/x` ("old") between real Master and Slave.
    fs::write(local.join("x"), b"old").unwrap();
    let created = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let ann_old = created
        .into_iter()
        .find(|m| matches!(m, ProtocolMessage::FileAnnounce { path, .. } if path == &p(P)))
        .expect("initial FileAnnounce for /src/x");
    let (tid_old, _, _) = master.expect_sig_req(ALICE, ann_old);
    let acc_old = master_send(
        master
            .apply_bulk(ALICE, whole_header_id(tid_old, "src", P, b"old"), b"old")
            .unwrap(),
    );
    let _ = a.send_and_drain(acc_old);
    assert_eq!(s.read_central("src/x"), b"old");

    // Retain a real `DirListResponse` snapshot from the `"old"` state.
    let stale_dir_list = master_send(
        master
            .handle(
                ALICE,
                ProtocolMessage::DirListRequest {
                    checkout_id: "src".into(),
                    path: p("/src"),
                    after: None,
                },
            )
            .unwrap(),
    );
    assert!(
        matches!(stale_dir_list, ProtocolMessage::DirListResponse { .. }),
        "expected DirListResponse snapshot: {stale_dir_list:?}"
    );

    // 2. Update `/src/x` locally to `"updated"`, commit on Master, and WITHHOLD
    //    Master's `CasAccept` acknowledgement from Slave.
    fs::write(local.join("x"), b"updated").unwrap();
    let updated_msgs = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let (ann_upd, updated_meta) = updated_msgs
        .into_iter()
        .find_map(|m| match &m {
            ProtocolMessage::FileAnnounce { path, new, .. } if path == &p(P) => {
                let meta = new.clone();
                Some((m, meta))
            }
            _ => None,
        })
        .expect("updated FileAnnounce for /src/x");
    assert_eq!(updated_meta.content_hash(), hash_bytes(b"updated"));
    let (tid_upd, _, _) = master.expect_sig_req(ALICE, ann_upd);
    let withheld_accept = master_send(
        master
            .apply_bulk(
                ALICE,
                whole_header_id(tid_upd, "src", P, b"updated"),
                b"updated",
            )
            .unwrap(),
    );
    assert_eq!(s.read_central("src/x"), b"updated");

    // 3. Delete `/src/x` locally and run `rescan("src")` -> deletion MUST be
    //    deferred while the `"updated"` FileAnnounce is still in flight.
    fs::remove_file(local.join("x")).unwrap();
    let rescan_msgs = a.rescan("src").unwrap();
    assert!(
        !rescan_msgs
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p(P))),
        "rescan must defer Delete(/src/x) while FileAnnounce is in flight: {rescan_msgs:?}"
    );

    // 4. Deliver the retained earlier `DirListResponse` (`x = old`) to Slave:
    //    MUST NOT emit `Delete(/src/x, basis = old)` (nor any Delete at all)!
    let mut after_stale_dir_list = a.send_and_drain(stale_dir_list);
    if a.crawl_pending() {
        after_stale_dir_list.extend(a.finish_crawl().unwrap());
    }
    assert!(
        !after_stale_dir_list
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p(P))),
        "stale DirListResponse during in-flight announce must NOT emit Delete(/src/x): {after_stale_dir_list:?}"
    );

    // 5. Deliver the withheld `CasAccept` for `"updated"` -> Slave MUST now
    //    emit `Delete(/src/x, basis = file_node(updated))`!
    let after_accept = a.send_and_drain(withheld_accept);
    let del_msg = after_accept
        .into_iter()
        .find(|m| {
            matches!(
                m,
                ProtocolMessage::Delete { path, basis, .. }
                    if path == &p(P) && *basis == file_node(&updated_meta)
            )
        })
        .expect("settling in-flight announce must emit Delete(/src/x, basis = updated)");

    // 6. Deliver that `Delete` to Master and Master's `CasAccept` back to Slave
    //    -> `/src/x` is absent on disk AND absent in index on BOTH Master and Slave!
    let del_accept = master_send(master.handle(ALICE, del_msg).unwrap());
    let _ = a.send_and_drain(del_accept);

    assert!(!s.central_root().join("src/x").exists());
    assert!(!local.join("x").exists());
    assert_eq!(master.meta(&p(P)).unwrap(), None);
    assert_eq!(a.meta("src", &p(P)).unwrap(), None);
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
}

/// Round 28 Finding 2:
/// (2a) A `Rename(/src/x -> /src/y)` blocked by `RecoveryInProgress` before any
/// local recovery state is known MUST unblock and replay with its original
/// `op_id` when `RecoveryState(Aborted)` clears `/src/y` (the destination) even
/// though `/src/x` was not covered by that recovery entry.
/// (2b) When BOTH `/src/a` and `/src/b` have active `Recovering` fences
/// covering `Rename(/src/a/f -> /src/b/f)`, clearing ONLY `/src/b` MUST keep
/// the rename blocked until `/src/a` also clears, at which point it replays
/// with its original `op_id`.
#[test]
fn recovery_blocked_rename_unblocks_when_destination_recovery_clears_and_waits_if_source_still_fenced()
{
    use arborsync_core::SubtreeRoot;
    use arborsync_core::recovery::{EpochId, RecoveryEntry};
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    // Part 2a: Exact reviewer scenario — destination `/src/y` recovery clears.
    {
        let s = SyncSandbox::new();
        let local = s.add_checkout("dev-alice", "src");
        let store = RedbStorage::in_memory().unwrap();
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store,
            MemoryContent::new(),
        );
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        let old_x = a.seed_remote_file("src", "/src/x", b"moved-payload");
        fs::rename(local.join("x"), local.join("y")).unwrap();
        let ren_msgs = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/x"),
                    to: p("/src/y"),
                },
            )
            .unwrap();
        let (ren_tid, ren_op_id) = ren_msgs
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::Rename {
                    transfer_id,
                    op_id,
                    from,
                    to,
                    ..
                } if from == &p("/src/x") && to == &p("/src/y") => Some((*transfer_id, *op_id)),
                _ => None,
            })
            .expect("expected Rename(/src/x -> /src/y)");

        // Deliver `RecoveryInProgress` BEFORE any local recovery state is known.
        let after_fail = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
            id: ren_tid,
            checkout_id: "src".into(),
            path: p("/src/y"),
            outcome: TransferOutcome::Failed(TransferFailure::RecoveryInProgress),
        }));
        assert!(
            !after_fail
                .iter()
                .any(|m| matches!(m, ProtocolMessage::Rename { .. })),
            "RecoveryInProgress must not immediately retry Rename: {after_fail:?}"
        );

        // Deliver `RecoveryState(Aborted)` covering `/src/y` ONLY (not `/src/x`).
        let _ = a.send_and_drain(ProtocolMessage::RecoveryState {
            entries: vec![RecoveryEntry::aborted(
                p("/src/y"),
                EpochId::from_bytes([1; 16]),
                1,
            )],
        });

        // Deliver `RootAck(matched = false)`: because `JournalScheduler` moved
        // the recovery-unblocked rename into `ready_queue`, `on_root_ack` MUST
        // immediately replay `Rename` with the original `op_id` alongside
        // `DirListRequest` (never stranding it even on a mismatching RootAck!),
        // and the subsequent `DirListResponse` must not emit a duplicate while
        // the rename is already in flight.
        let after_ack = a.send_and_drain(root_ack("src", "/src", false, SubtreeRoot::ZERO));
        assert!(
            after_ack.iter().any(|m| matches!(
                m,
                ProtocolMessage::Rename {
                    op_id,
                    from,
                    to,
                    ..
                } if *op_id == ren_op_id && from == &p("/src/x") && to == &p("/src/y")
            )),
            "clearing destination /src/y recovery + mismatching RootAck must replay Rename with original op_id: {after_ack:?}"
        );
        let mut after_list = a.send_and_drain(ProtocolMessage::DirListResponse {
            checkout_id: "src".into(),
            path: p("/src"),
            after: None,
            entries: vec![dir_file("x", &old_x)],
            more: false,
        });
        if a.crawl_pending() {
            after_list.extend(a.finish_crawl().unwrap());
        }
        assert!(
            !after_list
                .iter()
                .any(|m| matches!(m, ProtocolMessage::Rename { .. })),
            "DirListResponse must not emit duplicate Rename while already in flight: {after_list:?}"
        );
    }

    // Part 2b: Dual fence — BOTH `/src/a` (source) and `/src/b` (dest) fenced.
    {
        let s = SyncSandbox::new();
        let local = s.add_checkout("dev-alice", "src");
        let store = RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("src");
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        let _ = a.seed_remote_dir("src", "/src/a");
        let _ = a.seed_remote_file("src", "/src/a/f", b"dual-fence");
        let _ = a.seed_remote_dir("src", "/src/b");

        fs::rename(local.join("a/f"), local.join("b/f")).unwrap();
        let ren_msgs = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/a/f"),
                    to: p("/src/b/f"),
                },
            )
            .unwrap();
        let (ren_tid, ren_op_id) = ren_msgs
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::Rename {
                    transfer_id,
                    op_id,
                    from,
                    to,
                    ..
                } if from == &p("/src/a/f") && to == &p("/src/b/f") => Some((*transfer_id, *op_id)),
                _ => None,
            })
            .expect("expected Rename(/src/a/f -> /src/b/f)");

        let epoch_a = EpochId::from_bytes([0xA; 16]);
        let epoch_b = EpochId::from_bytes([0xB; 16]);

        // Install active `Recovering` fences on BOTH `/src/a` and `/src/b`,
        // then deliver `RecoveryInProgress` for the in-flight rename.
        let _ = a.send_and_drain(ProtocolMessage::RecoveryState {
            entries: vec![
                RecoveryEntry::recovering(p("/src/a"), epoch_a, 1, None),
                RecoveryEntry::recovering(p("/src/b"), epoch_b, 1, None),
            ],
        });
        let after_fail = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
            id: ren_tid,
            checkout_id: "src".into(),
            path: p("/src/b/f"),
            outcome: TransferOutcome::Failed(TransferFailure::RecoveryInProgress),
        }));
        assert!(
            !after_fail
                .iter()
                .any(|m| matches!(m, ProtocolMessage::Rename { .. })),
            "dual-fenced RecoveryInProgress must not immediately retry Rename: {after_fail:?}"
        );

        // Clear `/src/b` ONLY while `/src/a` remains `Recovering`: Rename MUST
        // stay blocked even across `RootAck(matched = true)`.
        let _ = a.send_and_drain(ProtocolMessage::RecoveryState {
            entries: vec![
                RecoveryEntry::recovering(p("/src/a"), epoch_a, 1, None),
                RecoveryEntry::aborted(p("/src/b"), epoch_b, 2),
            ],
        });
        let while_source_fenced = a.send_and_drain(root_ack("src", "/src", true, SubtreeRoot::ZERO));
        assert!(
            !while_source_fenced
                .iter()
                .any(|m| matches!(m, ProtocolMessage::Rename { .. })),
            "Rename must stay blocked while source /src/a is still fenced: {while_source_fenced:?}"
        );
        assert_eq!(store.list_pending_outbound(&ck).unwrap().len(), 1);

        // Now clear `/src/a` too -> `RootAck` replays Rename with original `op_id`!
        let _ = a.send_and_drain(ProtocolMessage::RecoveryState {
            entries: vec![
                RecoveryEntry::aborted(p("/src/a"), epoch_a, 2),
                RecoveryEntry::aborted(p("/src/b"), epoch_b, 2),
            ],
        });
        let after_both_clear = a.send_and_drain(root_ack("src", "/src", true, SubtreeRoot::ZERO));
        assert!(
            after_both_clear.iter().any(|m| matches!(
                m,
                ProtocolMessage::Rename {
                    op_id,
                    from,
                    to,
                    ..
                } if *op_id == ren_op_id && from == &p("/src/a/f") && to == &p("/src/b/f")
            )),
            "clearing both /src/a and /src/b fences must replay Rename with original op_id: {after_both_clear:?}"
        );
    }
}

/// Round 28 Finding 3:
/// A `Delete(/src/x)` that fails with `TransferFailure::Other` MUST defer
/// (zero immediate spin, even when `/src/x` is recreated locally), MUST progress
/// once on `RootAck(matched = true)` (when Master also lacks `x`), MUST defer
/// again on a second `TransferFailure::Other`, and MUST also progress once on
/// `RootAck(matched = false)` (alongside `DirListRequest`) before settling and
/// letting the recreated `"new"` file announce and converge.
#[test]
fn deferred_delete_failure_progresses_on_matching_and_mismatching_root_ack_without_spinning() {
    use arborsync_core::SubtreeRoot;
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // 1. Synchronize `/src/x` ("old") and delete it locally -> `Delete(/src/x, op_id)`.
    let old_x = a.seed_remote_file("src", P, b"old");
    fs::remove_file(local.join("x")).unwrap();
    let del_msgs = a.note_local("src", LocalEvent::Removed(p(P))).unwrap();
    let (tid1, del_op_id) = del_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                basis,
                ..
            } if path == &p(P) && *basis == file_node(&old_x) => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .expect("expected initial Delete(/src/x)");

    // 2. Deliver `TransferFailure::Other` -> verify 0 immediate retries (no spin!).
    let after_fail1 = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: tid1,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Failed(TransferFailure::Other {
            code: "transient".into(),
            message: "simulated delete failure 1".into(),
        }),
    }));
    assert!(
        !after_fail1
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { .. })),
        "TransferFailure::Other must not immediately spin Delete: {after_fail1:?}"
    );

    // 3. Recreate `/src/x` locally with `"new"` and deliver `LocalEvent::Changed`:
    //    `"new"` stays blocked behind `PendingDelete(/src/x)` and Delete does NOT spin.
    fs::write(local.join("x"), b"new").unwrap();
    let after_recreate = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    assert!(
        !after_recreate
            .iter()
            .any(|m| matches!(m, ProtocolMessage::FileAnnounce { path, .. } if path == &p(P))),
        "recreated /src/x must remain blocked behind PendingDelete: {after_recreate:?}"
    );
    assert!(
        !after_recreate
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p(P))),
        "local event must not spin deferred Delete(/src/x): {after_recreate:?}"
    );

    // 4. Run `rescan("src")` and deliver `RootAck("src", "/src", matched = true)`:
    //    verify `Delete(/src/x, original op_id)` IS emitted once!
    let _ = a.rescan("src").unwrap();
    let after_match_ack = a.send_and_drain(root_ack("src", "/src", true, SubtreeRoot::ZERO));
    let match_deletes: Vec<_> = after_match_ack
        .iter()
        .filter_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p(P) => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .collect();
    assert_eq!(
        match_deletes.len(),
        1,
        "matching RootAck must emit Delete(/src/x) exactly once: {after_match_ack:?}"
    );
    let (tid2, op2) = match_deletes[0];
    assert_eq!(op2, del_op_id);
    assert_ne!(tid2, tid1);

    // 5. Deliver `TransferFailure::Other` a SECOND time -> verify NO immediate
    //    retry in the same reconcile round!
    let after_fail2 = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: tid2,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Failed(TransferFailure::Other {
            code: "transient".into(),
            message: "simulated delete failure 2".into(),
        }),
    }));
    assert!(
        !after_fail2
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { .. })),
        "second TransferFailure::Other must not spin in the same round: {after_fail2:?}"
    );

    // 6. Deliver `RootAck("src", "/src", matched = false)` -> verify
    //    `Delete(/src/x, original op_id)` IS emitted alongside `DirListRequest`!
    let after_mismatch_ack = a.send_and_drain(root_ack("src", "/src", false, SubtreeRoot::ZERO));
    assert!(
        after_mismatch_ack
            .iter()
            .any(|m| matches!(m, ProtocolMessage::DirListRequest { path, .. } if path == &p("/src"))),
        "mismatching RootAck must still emit DirListRequest: {after_mismatch_ack:?}"
    );
    let mismatch_deletes: Vec<_> = after_mismatch_ack
        .iter()
        .filter_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p(P) => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .collect();
    assert_eq!(
        mismatch_deletes.len(),
        1,
        "mismatching RootAck must also advance deferred Delete(/src/x) once: {after_mismatch_ack:?}"
    );
    let (tid3, op3) = mismatch_deletes[0];
    assert_eq!(op3, del_op_id);
    assert_ne!(tid3, tid2);

    // 7. Settle `Delete(/src/x)` via `Rejected(None)` (Master already lacks `x`)
    //    -> recreated `"new"` is announced and converges cleanly!
    let after_settle = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: tid3,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Rejected(None),
    }));
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
    let (ann_tid, ann_meta) = after_settle
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::FileAnnounce {
                transfer_id,
                path,
                new,
                ..
            } if path == &p(P) && new.content_hash() == hash_bytes(b"new") => {
                Some((*transfer_id, new.clone()))
            }
            _ => None,
        })
        .expect("settling PendingDelete must announce recreated /src/x = `new`");
    let _ = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: ann_tid,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Accepted(Some(file_node(&ann_meta))),
    }));
    assert_eq!(
        a.meta("src", &p(P))
            .unwrap()
            .expect("/src/x indexed")
            .content_hash(),
        hash_bytes(b"new")
    );
    assert_eq!(fs::read(local.join("x")).unwrap(), b"new");
}

/// Round 28 Finding 4:
/// When a `Rename(/src/x -> /src/y)` receives `TransferFailure::InvalidRename`,
/// Slave MUST immediately convert the rename into durable fallback
/// `Delete(/src/x)` AND announce `/src/y` in the VERY SAME reply (without
/// calling `rescan` or waiting for any `DirListResponse`). Delivering both to
/// Master and settling Master's acks converges both sides to `/src/y` only.
#[test]
fn invalid_rename_schedules_and_dispatches_fallback_delete_immediately_without_rescan() {
    use arborsync_core::storage::{CheckoutId, RedbStorage};

    let s = SyncSandbox::new();
    let mut master = alice_master(&s, MemoryContent::new());
    master.sub_alice();
    let local = s.add_checkout("dev-alice", "src");
    let store = RedbStorage::in_memory().unwrap();
    let ck = CheckoutId::new("src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // 1. Synchronize `/src/x` ("hello") between real Master and Slave.
    fs::write(local.join("x"), b"hello").unwrap();
    let created = a.note_local("src", LocalEvent::Changed(p(P))).unwrap();
    let (ann_x, old_x) = created
        .into_iter()
        .find_map(|m| match &m {
            ProtocolMessage::FileAnnounce { path, new, .. } if path == &p(P) => {
                let meta = new.clone();
                Some((m, meta))
            }
            _ => None,
        })
        .expect("initial FileAnnounce for /src/x");
    let (tid_x, _, _) = master.expect_sig_req(ALICE, ann_x);
    let acc_x = master_send(
        master
            .apply_bulk(ALICE, whole_header_id(tid_x, "src", P, b"hello"), b"hello")
            .unwrap(),
    );
    let _ = a.send_and_drain(acc_x);
    assert_eq!(s.read_central("src/x"), b"hello");

    // 2. Rename `/src/x` -> `/src/y` locally and emit `Rename`.
    fs::rename(local.join("x"), local.join("y")).unwrap();
    let ren_msgs = a
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p(P),
                to: p("/src/y"),
            },
        )
        .unwrap();
    let ren_tid = ren_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Rename {
                transfer_id,
                from,
                to,
                ..
            } if from == &p(P) && to == &p("/src/y") => Some(*transfer_id),
            _ => None,
        })
        .expect("expected Rename(/src/x -> /src/y)");

    // 3. Deliver `TransferFailure::InvalidRename` -> response MUST IMMEDIATELY
    //    contain BOTH `Delete(/src/x, basis = file_node(old_x))` AND
    //    `FileAnnounce(/src/y)` WITHOUT any `rescan` or `DirListResponse`!
    let after_invalid = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: ren_tid,
        checkout_id: "src".into(),
        path: p("/src/y"),
        outcome: TransferOutcome::Failed(TransferFailure::InvalidRename),
    }));
    let fallback_del = after_invalid
        .iter()
        .find(|m| {
            matches!(
                m,
                ProtocolMessage::Delete { path, basis, .. }
                    if path == &p(P) && *basis == file_node(&old_x)
            )
        })
        .cloned()
        .expect("InvalidRename must immediately dispatch fallback Delete(/src/x, basis=old_x)");
    let fallback_ann = after_invalid
        .iter()
        .find(|m| {
            matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/y") && new.content_hash() == hash_bytes(b"hello")
            )
        })
        .cloned()
        .expect("InvalidRename must immediately dispatch FileAnnounce(/src/y)");

    // 4. Deliver both to real Master and settle Master's acks back on Slave.
    let (tid_y, _, _) = master.expect_sig_req(ALICE, fallback_ann);
    let acc_y = master_send(
        master
            .apply_bulk(
                ALICE,
                whole_header_id(tid_y, "src", "/src/y", b"hello"),
                b"hello",
            )
            .unwrap(),
    );
    let acc_del = master_send(master.handle(ALICE, fallback_del).unwrap());
    let _ = a.send_and_drain(acc_y);
    let _ = a.send_and_drain(acc_del);

    // 5. Verify both Master and Slave have `/src/y` only and `PENDING_OUTBOUND` is empty.
    assert_eq!(s.read_central("src/y"), b"hello");
    assert_eq!(fs::read(local.join("y")).unwrap(), b"hello");
    assert!(!s.central_root().join("src/x").exists());
    assert!(!local.join("x").exists());
    assert_eq!(master.meta(&p(P)).unwrap(), None);
    assert_eq!(a.meta("src", &p(P)).unwrap(), None);
    assert_eq!(
        master
            .meta(&p("/src/y"))
            .unwrap()
            .expect("master /src/y indexed")
            .content_hash(),
        hash_bytes(b"hello")
    );
    assert_eq!(
        a.meta("src", &p("/src/y"))
            .unwrap()
            .expect("slave /src/y indexed")
            .content_hash(),
        hash_bytes(b"hello")
    );
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
}

/// Round 28 Finding 5:
/// On Master, replacing an indexed directory `/src/d` (containing `/src/d/x`)
/// with a self-referential symlink `d -> d` and delivering
/// `LocalEvent::Removed("/src/d/x")` MUST succeed without `ELOOP`, remove
/// `/src/d/x` from central index, and update `/src/d` to the symlink.
/// Likewise, replacing `/src/f` (containing `/src/f/y`) with a regular file
/// `"replacement"` and delivering `LocalEvent::Removed("/src/f/y")` MUST
/// succeed without `ENOTDIR`, remove `/src/f/y`, and index `/src/f` as the
/// regular file `"replacement"`.
#[test]
fn master_local_removed_under_symlink_loop_and_file_parent_succeeds_without_eloop() {
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();

    // 1. Seed `/src/d/x` and `/src/f/y` in Master's central tree & index.
    let _ = m.seed_dir(ALICE, "src", "/src/d");
    let _ = m.seed_file(ALICE, "src", "/src/d/x", b"inside-d");
    let _ = m.seed_dir(ALICE, "src", "/src/f");
    let _ = m.seed_file(ALICE, "src", "/src/f/y", b"inside-f");
    let _ = m.poll(ALICE);

    // 2. Replace `/src/d` on central disk with a self-referential symlink `d -> d`.
    let host_d = s.central_root().join("src/d");
    fs::remove_dir_all(&host_d).unwrap();
    std::os::unix::fs::symlink("d", &host_d).unwrap();

    // Deliver `LocalEvent::Removed("/src/d/x")` -> MUST succeed (no ELOOP!),
    // remove `/src/d/x`, and update `/src/d` to the symlink in central index!
    let plan_d = m
        .plan_local(LocalEvent::Removed(p("/src/d/x")))
        .expect("Master plan_local Removed under self-referential symlink loop must not ELOOP");
    assert!(plan_d.hash.is_empty());
    assert_eq!(
        m.meta(&p("/src/d/x")).unwrap(),
        None,
        "/src/d/x must be removed from central index"
    );
    let indexed_d = m
        .meta(&p("/src/d"))
        .unwrap()
        .expect("/src/d must be updated to symlink in central index");
    assert!(indexed_d.is_symlink());
    assert_eq!(indexed_d.content_hash(), hash_bytes(b"d"));

    // 3. Replace `/src/f` on central disk with regular file `"replacement"`.
    let host_f = s.central_root().join("src/f");
    fs::remove_dir_all(&host_f).unwrap();
    fs::write(&host_f, b"replacement").unwrap();

    // Deliver `LocalEvent::Removed("/src/f/y")` -> MUST succeed (no ENOTDIR!),
    // remove `/src/f/y`, and schedule & commit hashing `/src/f` as regular file!
    m.note_local(LocalEvent::Removed(p("/src/f/y")))
        .expect("Master note_local Removed under regular file parent must not ENOTDIR");
    assert_eq!(
        m.meta(&p("/src/f/y")).unwrap(),
        None,
        "/src/f/y must be removed from central index"
    );
    let indexed_f = m
        .meta(&p("/src/f"))
        .unwrap()
        .expect("/src/f must be updated to regular file in central index");
    assert!(indexed_f.is_file());
    assert_eq!(indexed_f.content_hash(), hash_bytes(b"replacement"));
}

/// Round 29 Finding 1a + Round 30 Finding 4:
/// An asynchronous `HashNeed` carries a `RootedTarget` (never an unconfined raw
/// host `PathBuf`) and resolves every ancestor beneath the root with
/// `openat(..., O_NOFOLLOW | O_DIRECTORY)`. If an intermediate directory `/src/d`
/// is replaced by a symlink pointing outside the checkout (or central root)
/// BEFORE `job.run()` executes, `job.run()` MUST return
/// `HashOutcome::Obstructed(rel_anc)`, NEVER read bytes from the outside
/// directory, and delivering `done` back to Slave or Master MUST cleanly
/// resolve the obstruction and rediscover `/src/d` as the obstructing symlink
/// without indexing or announcing outside content.
#[test]
fn async_hash_need_refuses_symlink_swap_outside_checkout() {
    use arborsync_core::hashing::HashOutcome;

    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("f"), b"SECRET_OUTSIDE").unwrap();
    let secret_hash = hash_bytes(b"SECRET_OUTSIDE");

    // 1. Slave side: plan_local queues a HashNeed for `/src/d/f`, then `/src/d`
    //    is swapped to a symlink pointing at `outside` before `job.run()`.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let local = a.local("src");
        fs::create_dir_all(local.join("d")).unwrap();
        fs::write(local.join("d/f"), b"inside").unwrap();

        let plan = a
            .plan_local("src", LocalEvent::Changed(p("/src/d/f")))
            .unwrap();
        assert_eq!(
            plan.hash.len(),
            1,
            "expected one queued HashNeed for /src/d/f"
        );
        let job = plan.hash.into_iter().next().unwrap();

        // Replace `d` with a symlink pointing outside the checkout root.
        fs::remove_dir_all(local.join("d")).unwrap();
        std::os::unix::fs::symlink(outside.path(), local.join("d")).unwrap();

        let done = job.run();
        assert!(
            matches!(done.outcome, HashOutcome::Obstructed(ref anc) if anc == &p("/d")),
            "symlink-swapped parent must yield HashOutcome::Obstructed(/d), never read outside: {done:?}"
        );

        let mut msgs = a.commit_hashed_batch(vec![done]).unwrap();
        msgs.extend(a.drain_hashes().unwrap());
        assert!(
            !msgs.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { new, .. } if new.content_hash() == secret_hash
            )),
            "Slave must NEVER announce outside content: {msgs:?}"
        );
        assert_eq!(a.meta("src", &p("/src/d/f")).unwrap(), None);
        assert!(
            a.meta("src", &p("/src/d"))
                .unwrap()
                .is_some_and(|meta| meta.is_symlink()),
            "Slave must preserve Obstructed and rediscover /src/d as symlink"
        );
        assert!(
            msgs.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/d") && new.is_symlink()
            )),
            "Slave must announce the obstructing symlink /src/d: {msgs:?}"
        );
    }

    // 2. Master side: Master::plan_local queues a HashNeed for `/src/d/f`, then
    //    `/src/d` is swapped to a symlink pointing at `outside` before `job.run()`.
    {
        let s = SyncSandbox::new();
        let mut m = two_slave_master(&s, MemoryContent::new());
        m.sub_alice();
        let root = s.central_root();
        fs::create_dir_all(root.join("src/d")).unwrap();
        fs::write(root.join("src/d/f"), b"inside").unwrap();

        let plan = m
            .plan_local(LocalEvent::Changed(p("/src/d/f")))
            .unwrap();
        assert_eq!(
            plan.hash.len(),
            1,
            "expected one Master HashNeed for /src/d/f"
        );
        let job = plan.hash.into_iter().next().unwrap();

        // Replace `src/d` with a symlink pointing outside central_root.
        fs::remove_dir_all(root.join("src/d")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("src/d")).unwrap();

        let done = job.run();
        assert!(
            matches!(done.outcome, HashOutcome::Obstructed(ref anc) if anc == &p("/src/d")),
            "Master symlink-swapped parent must yield HashOutcome::Obstructed(/src/d): {done:?}"
        );

        let followup = m.commit_hashed_batch(vec![done]).unwrap();
        for job2 in followup.hash {
            let done2 = job2.run();
            let _ = m.commit_hashed_batch(vec![done2]).unwrap();
        }
        let polled = m.poll(ALICE);
        assert!(
            !polled.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { new, .. } if new.content_hash() == secret_hash
            )),
            "Master must NEVER fan out outside content: {polled:?}"
        );
        assert_eq!(m.meta(&p("/src/d/f")).unwrap(), None);
        assert!(
            m.meta(&p("/src/d"))
                .unwrap()
                .is_some_and(|meta| meta.is_symlink()),
            "Master must preserve Obstructed and rediscover /src/d as symlink"
        );
        assert!(
            polled.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/d") && new.is_symlink()
            )),
            "Master must fan out the obstructing symlink /src/d: {polled:?}"
        );
    }
}

/// Round 29 Finding 1b:
/// Asynchronous rescan directory traversal (`RescanWalk::take_unstated`) uses
/// descriptor-relative `openat(..., O_NOFOLLOW | O_DIRECTORY)` + `fdopendir`.
/// If directory `/src/d` is inspected and queued into `RescanWalk.pending` and
/// then replaced BEFORE opening `/src/d`:
/// - Variant A: replacing `d` with a self-referential symlink `d -> d` MUST NOT
///   fail with `ELOOP`/`FilesystemLoop` and MUST finish the crawl cleanly.
/// - Variant B: replacing `d` with a symlink pointing outside the checkout MUST
///   succeed without error and MUST NEVER enumerate, index, or announce files
///   from the outside directory.
#[test]
fn async_rescan_crawl_skips_symlink_loop_and_outside_dir_without_eloop() {
    use arborsync_core::slave::RescanStat;

    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("escape.txt"), b"OUTSIDE").unwrap();
    let outside_hash = hash_bytes(b"OUTSIDE");

    // Helper: start an async rescan with `d/child.txt` and step `take_rescan_stats`
    // + `apply_rescan_stats` once so `/d` is inspected as a directory and queued
    // into `RescanWalk.pending`, BEFORE `/d` is opened.
    let setup_with_d_pending = |s: &SyncSandbox| {
        let mut a = alice_slave(s, MemoryContent::new());
        let local = a.local("src");
        fs::create_dir_all(local.join("d")).unwrap();
        fs::write(local.join("d/child.txt"), b"inside").unwrap();
        fs::write(local.join("keep.txt"), b"keep").unwrap();

        a.request_rescan("src").unwrap();
        let first_batch = a.take_rescan_stats().unwrap();
        assert!(
            first_batch
                .iter()
                .any(|st| st.host().file_name().and_then(|n| n.to_str()) == Some("d")),
            "first rescan stat batch must contain /src/d"
        );
        let stated: Vec<_> = first_batch.into_iter().map(RescanStat::inspect).collect();
        let _ = a.apply_rescan_stats(stated).unwrap();
        // Now `/d` has been pushed to `RescanWalk.pending`, and has NOT been opened yet!
        (a, local)
    };

    // Variant A: replace `d` with self-referential symlink `d -> d`.
    {
        let s = SyncSandbox::new();
        let (mut a, local) = setup_with_d_pending(&s);
        fs::remove_dir_all(local.join("d")).unwrap();
        std::os::unix::fs::symlink("d", local.join("d")).unwrap();

        let next_stats = a
            .take_rescan_stats()
            .expect("take_rescan_stats must not fail with ELOOP on symlink-loop dir");
        assert!(
            next_stats.is_empty(),
            "symlink-loop dir must be skipped without yielding children"
        );
        let _ = a
            .finish_crawl()
            .expect("rescan crawl must finish cleanly after symlink-loop replacement");
        assert!(a.meta("src", &p("/src/keep.txt")).unwrap().is_some());
    }

    // Variant B: replace `d` with a symlink pointing to `outside` directory.
    {
        let s = SyncSandbox::new();
        let (mut a, local) = setup_with_d_pending(&s);
        fs::remove_dir_all(local.join("d")).unwrap();
        std::os::unix::fs::symlink(outside.path(), local.join("d")).unwrap();

        let next_stats = a
            .take_rescan_stats()
            .expect("take_rescan_stats must not fail on outside symlink dir");
        assert!(
            next_stats.is_empty(),
            "symlink to outside dir must NOT be enumerated: got {} entries",
            next_stats.len()
        );
        let mut msgs = a
            .finish_crawl()
            .expect("rescan crawl must finish cleanly after outside symlink replacement");
        msgs.extend(a.drain_hashes().unwrap());
        assert_eq!(
            a.meta("src", &p("/src/d/escape.txt")).unwrap(),
            None,
            "outside file must NEVER be indexed"
        );
        assert!(
            !msgs.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/d/escape.txt") || new.content_hash() == outside_hash
            )),
            "outside file must NEVER be announced: {msgs:?}"
        );
        assert!(a.meta("src", &p("/src/keep.txt")).unwrap().is_some());
    }
}

/// Round 29 Finding 2:
/// When a `PendingDelete(/src/x)` is blocked by `TransferFailure::RecoveryInProgress`,
/// cleared by `RecoveryState(Aborted)` (which moves it into `JournalScheduler`'s
/// `ready_queue` and emits `RootReport`), and Master responds with a mismatching
/// `RootAck("src", "/src", matched = false)` (e.g. because Master has an unrelated
/// `/src/other`), Slave MUST dispatch `Delete(/src/x, original op_id)` alongside
/// `DirListRequest("/src")`, and a subsequent `DirListResponse("/src")` listing
/// only `/src/other` MUST NOT emit a duplicate delete and MUST settle cleanly.
#[test]
fn recovery_unblocked_delete_dispatches_on_mismatching_root_ack_and_unrelated_listing() {
    use arborsync_core::hash::SubtreeRoot;
    use arborsync_core::recovery::{EpochId, RecoveryEntry};

    let s = SyncSandbox::new();
    let store = mem_store();
    let local = s.add_checkout("dev-alice", "src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let ck = arborsync_core::CheckoutId::new("src");
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // 1. Synchronize `/src/x`, then delete it locally -> `Delete(/src/x, op_id)`.
    let _ = a.seed_remote_file("src", P, b"v1");
    fs::remove_file(local.join("x")).unwrap();
    let del_msgs = a.note_local("src", LocalEvent::Removed(p(P))).unwrap();
    let (tid1, del_op_id) = del_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p(P) => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .expect("expected initial Delete(/src/x)");

    // 2. Deliver `TransferFailure::RecoveryInProgress` -> no immediate retry.
    let after_fail = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: tid1,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Failed(TransferFailure::RecoveryInProgress),
    }));
    assert!(
        !after_fail
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { .. })),
        "RecoveryInProgress must not immediately retry Delete: {after_fail:?}"
    );

    // 3. Deliver `RecoveryState(Aborted)` covering `/src` -> unblocks the delete
    //    into `JournalScheduler`'s ready queue and emits `RootReport`.
    let after_abort = a.send_and_drain(ProtocolMessage::RecoveryState {
        entries: vec![RecoveryEntry::aborted(
            p("/src"),
            EpochId::from_bytes([1; 16]),
            1,
        )],
    });
    assert!(
        after_abort
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { checkout_id, .. } if checkout_id == "src")),
        "RecoveryState(Aborted) must emit RootReport: {after_abort:?}"
    );

    // 4. Deliver mismatching `RootAck("src", "/src", matched = false)`
    //    (simulating Master having an unrelated `/src/other`).
    let after_ack = a.send_and_drain(root_ack("src", "/src", false, SubtreeRoot::ZERO));
    assert!(
        after_ack
            .iter()
            .any(|m| matches!(m, ProtocolMessage::DirListRequest { path, .. } if path == &p("/src"))),
        "mismatching RootAck must emit DirListRequest(/src): {after_ack:?}"
    );
    let dispatched: Vec<_> = after_ack
        .iter()
        .filter_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p(P) => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .collect();
    assert_eq!(
        dispatched.len(),
        1,
        "recovery-unblocked Delete(/src/x) must dispatch once on mismatching RootAck: {after_ack:?}"
    );
    let (tid2, op2) = dispatched[0];
    assert_eq!(op2, del_op_id);
    assert_ne!(tid2, tid1);

    // 5. Deliver `DirListResponse("/src")` containing only unrelated `/src/other`:
    //    MUST NOT emit a duplicate Delete(/src/x)!
    let other_meta = file_meta(b"other");
    let mut after_list = a.send_and_drain(ProtocolMessage::DirListResponse {
        checkout_id: "src".into(),
        path: p("/src"),
        after: None,
        entries: vec![dir_file("other", &other_meta)],
        more: false,
    });
    if a.crawl_pending() {
        after_list.extend(a.finish_crawl().unwrap());
    }
    assert!(
        !after_list
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p(P))),
        "unrelated DirListResponse must not emit duplicate Delete(/src/x): {after_list:?}"
    );

    // 6. Settle `Delete(/src/x)` cleanly via `Accepted(None)` -> `PENDING_OUTBOUND` empty!
    let _ = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: tid2,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Accepted(None),
    }));
    assert!(
        store.list_pending_outbound(&ck).unwrap().is_empty(),
        "Delete(/src/x) must settle cleanly"
    );
}

/// Round 29 Finding 3:
/// A deferred `PendingDelete(/src/x)` MUST allow at most ONE retry per
/// reconciliation round even when `DirListResponse("/src")` arrives in the same
/// round after the round's retry has already failed.
#[test]
fn deferred_delete_allows_at_most_one_retry_per_reconcile_round_even_with_dir_list() {
    use arborsync_core::hash::SubtreeRoot;

    let s = SyncSandbox::new();
    let store = mem_store();
    let local = s.add_checkout("dev-alice", "src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let ck = arborsync_core::CheckoutId::new("src");
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // 1. Synchronize `/src/x`, then delete locally -> `Delete(/src/x, op_id, tid1)`.
    let v1 = a.seed_remote_file("src", P, b"v1");
    fs::remove_file(local.join("x")).unwrap();
    let del_msgs = a.note_local("src", LocalEvent::Removed(p(P))).unwrap();
    let (tid1, del_op_id) = del_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p(P) => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .expect("expected initial Delete(/src/x)");

    // 2. Deliver `TransferFailure::Other` in round 0 -> verify 0 immediate retries.
    let after_fail0 = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: tid1,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Failed(TransferFailure::Other {
            code: "transient".into(),
            message: "round 0 failure".into(),
        }),
    }));
    assert!(
        !after_fail0
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { .. })),
        "round 0 failure must not spin Delete: {after_fail0:?}"
    );

    // 3. Deliver mismatching `RootAck("src", "/src", matched = false)`:
    //    advances to round 1, emitting `Delete(/src/x, op_id, tid2)` + `DirListRequest("/src")`.
    let after_ack1 = a.send_and_drain(root_ack("src", "/src", false, SubtreeRoot::ZERO));
    assert!(
        after_ack1
            .iter()
            .any(|m| matches!(m, ProtocolMessage::DirListRequest { path, .. } if path == &p("/src"))),
        "mismatching RootAck must emit DirListRequest(/src): {after_ack1:?}"
    );
    let round1_deletes: Vec<_> = after_ack1
        .iter()
        .filter_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p(P) => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .collect();
    assert_eq!(
        round1_deletes.len(),
        1,
        "round 1 RootAck must emit exactly one Delete(/src/x): {after_ack1:?}"
    );
    let (tid2, op2) = round1_deletes[0];
    assert_eq!(op2, del_op_id);
    assert_ne!(tid2, tid1);

    // 4. Deliver `TransferFailure::Other` for `tid2` (failing in round 1!).
    let after_fail1 = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: tid2,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Failed(TransferFailure::Other {
            code: "transient".into(),
            message: "round 1 failure".into(),
        }),
    }));
    assert!(
        !after_fail1
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { .. })),
        "round 1 failure must not immediately retry Delete: {after_fail1:?}"
    );

    // 5. Deliver the outstanding `DirListResponse("/src")` listing `/src/x`:
    //    MUST NOT emit a second `Delete(/src/x)` in round 1!
    let mut after_list = a.send_and_drain(ProtocolMessage::DirListResponse {
        checkout_id: "src".into(),
        path: p("/src"),
        after: None,
        entries: vec![dir_file("x", &v1)],
        more: false,
    });
    if a.crawl_pending() {
        after_list.extend(a.finish_crawl().unwrap());
    }
    assert!(
        !after_list
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p(P))),
        "DirListResponse in round 1 must NOT emit a second Delete(/src/x): {after_list:?}"
    );

    // 6. Deliver a fresh `RootAck("src", "/src", matched = false)` advancing to round 2:
    //    MUST emit exactly ONE controlled `Delete(/src/x, op_id, tid3)`!
    let after_ack2 = a.send_and_drain(root_ack("src", "/src", false, SubtreeRoot::ZERO));
    let round2_deletes: Vec<_> = after_ack2
        .iter()
        .filter_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p(P) => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .collect();
    assert_eq!(
        round2_deletes.len(),
        1,
        "round 2 RootAck must emit exactly one controlled Delete(/src/x): {after_ack2:?}"
    );
    let (tid3, op3) = round2_deletes[0];
    assert_eq!(op3, del_op_id);
    assert_ne!(tid3, tid2);

    // 7. Settle cleanly.
    let _ = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: tid3,
        checkout_id: "src".into(),
        path: p(P),
        outcome: TransferOutcome::Accepted(None),
    }));
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
}

/// Round 29 Finding 4 (E2E):
/// `InvalidRename` fallback publishes both the fallback `Delete` and destination
/// `FileAnnounce` alongside an `OpWatermark` through the single post-publish
/// `finalize_planned_batch` boundary without dropping published messages or
/// stranding claims.
#[test]
fn post_publish_watermark_helper_and_invalid_rename_fallback_preserve_published_claims() {
    let s = SyncSandbox::new();
    let store = mem_store();
    let local = s.add_checkout("dev-alice", "src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let mut master = two_slave_master(&s, MemoryContent::new());
    master.sub_alice();
    let ck = arborsync_core::CheckoutId::new("src");
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // Advance settled op count near the watermark threshold so settling the
    // `InvalidRename` triggers `OpWatermark` emission inside `finalize_planned_batch`.
    let dummy_basis = arborsync_core::DurableDeleteBasis::Leaf(file_node(&file_meta(b"pre")));
    for i in 0..64 {
        let dp = p(&format!("/src/pre-{i}"));
        let del = store
            .write_batch(|tx| tx.enqueue_pending_delete(&ck, dp.clone(), dummy_basis))
            .unwrap();
        let _ = store
            .write_batch(|tx| tx.settle_pending_delete(&ck, &dp, del.op_id()))
            .unwrap();
    }

    // 1. Seed `/src/x` identically on Master and Slave.
    let _ = master.seed_file(ALICE, "src", P, b"payload");
    let _ = a.seed_remote_file("src", P, b"payload");

    // 2. Rename `/src/x -> /src/y` locally -> emits `Rename`.
    fs::rename(local.join("x"), local.join("y")).unwrap();
    let ren_msgs = a
        .note_local(
            "src",
            LocalEvent::Renamed {
                from: p(P),
                to: p("/src/y"),
            },
        )
        .unwrap();
    let ren_tid = ren_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Rename { transfer_id, .. } => Some(*transfer_id),
            _ => None,
        })
        .expect("expected Rename(/src/x -> /src/y)");

    // 3. Deliver `TransferFailure::InvalidRename`: `finalize_planned_batch`
    //    publishes fallback `Delete(/src/x)`, `FileAnnounce(/src/y)`, AND `OpWatermark`.
    let after_invalid = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: ren_tid,
        checkout_id: "src".into(),
        path: p("/src/y"),
        outcome: TransferOutcome::Failed(TransferFailure::InvalidRename),
    }));
    let fallback_del = after_invalid
        .iter()
        .find(|m| matches!(m, ProtocolMessage::Delete { path, .. } if path == &p(P)))
        .cloned()
        .expect("InvalidRename must publish fallback Delete(/src/x)");
    let fallback_ann = after_invalid
        .iter()
        .find(|m| {
            matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/y") && new.content_hash() == hash_bytes(b"payload")
            )
        })
        .cloned()
        .expect("InvalidRename must publish fallback FileAnnounce(/src/y)");
    assert!(
        after_invalid
            .iter()
            .any(|m| matches!(m, ProtocolMessage::OpWatermark { checkout_id, .. } if checkout_id == "src")),
        "InvalidRename settlement at watermark boundary must append OpWatermark alongside fallback ops: {after_invalid:?}"
    );

    // 4. Deliver fallback messages to Master and settle back on Slave.
    let acc_y = match master_send(master.handle(ALICE, fallback_ann).unwrap()) {
        ProtocolMessage::SignatureRequest { transfer_id, .. } => master_send(
            master
                .apply_bulk(
                    ALICE,
                    whole_header_id(transfer_id, "src", "/src/y", b"payload"),
                    b"payload",
                )
                .unwrap(),
        ),
        other => other,
    };
    let acc_del = master_send(master.handle(ALICE, fallback_del).unwrap());
    let _ = a.send_and_drain(acc_y);
    let _ = a.send_and_drain(acc_del);

    assert_eq!(s.read_central("src/y"), b"payload");
    assert!(!s.central_root().join("src/x").exists());
    assert_eq!(master.meta(&p(P)).unwrap(), None);
    assert_eq!(a.meta("src", &p(P)).unwrap(), None);
    assert_eq!(
        master.meta(&p("/src/y")).unwrap().unwrap().content_hash(),
        hash_bytes(b"payload")
    );
    assert_eq!(
        a.meta("src", &p("/src/y")).unwrap().unwrap().content_hash(),
        hash_bytes(b"payload")
    );
    assert!(store.list_pending_outbound(&ck).unwrap().is_empty());
}

/// Round 30 Finding 1 (E2E):
/// `restore::plan_prefix`, `restore::pretend_lines`, and `restore::restore_prefix`
/// MUST fail closed when a source subdirectory OR a source regular file is
/// unreadable (`chmod 000`), never mistaking an unreadable source entry for an
/// absent entry and never deleting the corresponding live file in central.
#[test]
fn restore_refuses_unreadable_source_dir_and_unreadable_source_file_without_deleting_central() {
    use std::os::unix::fs::PermissionsExt;

    use arborsync_core::RedbStorage;
    use arborsync_core::restore::{plan_prefix, pretend_lines, restore_prefix};

    // Skip gracefully when running as root (`geteuid() == 0`), because UID 0
    // bypasses POSIX DAC `0o000` permissions on local filesystems.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    // Subcase A: Unreadable source subdirectory (`sub` -> `0o000`).
    {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src/sub")).unwrap();
        fs::write(central.join("src/sub/keep"), b"precious").unwrap();
        fs::create_dir_all(source.join("sub")).unwrap();
        fs::write(source.join("sub/keep"), b"precious").unwrap();
        let store = RedbStorage::open(&tmp.path().join("index-a.redb")).unwrap();

        fs::set_permissions(source.join("sub"), fs::Permissions::from_mode(0o000)).unwrap();

        let plan_res = plan_prefix(&central, &source, &p("/src"));
        let pretend_res = pretend_lines(&central, &source, &p("/src"));
        let restore_res = restore_prefix(&store, &central, &source, &p("/src"));

        fs::set_permissions(source.join("sub"), fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            plan_res.is_err(),
            "plan_prefix must fail closed on unreadable source dir: {plan_res:?}"
        );
        assert!(
            pretend_res.is_err(),
            "pretend_lines must fail closed on unreadable source dir: {pretend_res:?}"
        );
        assert!(
            restore_res.is_err(),
            "restore_prefix must fail closed on unreadable source dir: {restore_res:?}"
        );
        assert_eq!(
            fs::read(central.join("src/sub/keep")).unwrap(),
            b"precious",
            "central sub/keep must survive failed restore when source sub is unreadable"
        );
    }

    // Subcase B: Unreadable source regular file (`keep.txt` -> `0o000`).
    {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::write(central.join("src/keep.txt"), b"precious-file").unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("keep.txt"), b"precious-file").unwrap();
        let store = RedbStorage::open(&tmp.path().join("index-b.redb")).unwrap();

        fs::set_permissions(source.join("keep.txt"), fs::Permissions::from_mode(0o000)).unwrap();

        let plan_res = plan_prefix(&central, &source, &p("/src"));
        let pretend_res = pretend_lines(&central, &source, &p("/src"));
        let restore_res = restore_prefix(&store, &central, &source, &p("/src"));

        fs::set_permissions(source.join("keep.txt"), fs::Permissions::from_mode(0o644)).unwrap();

        assert!(
            plan_res.is_err(),
            "plan_prefix must fail closed on unreadable source file: {plan_res:?}"
        );
        assert!(
            pretend_res.is_err(),
            "pretend_lines must fail closed on unreadable source file: {pretend_res:?}"
        );
        assert!(
            restore_res.is_err(),
            "restore_prefix must fail closed on unreadable source file: {restore_res:?}"
        );
        assert_eq!(
            fs::read(central.join("src/keep.txt")).unwrap(),
            b"precious-file",
            "central keep.txt must survive failed restore when source keep.txt is unreadable"
        );
    }
}

/// Round 30 Finding 2 (E2E):
/// Configured checkout roots and `central_root` are pinned once at activation
/// into a shared `meta::RootHandle` (`Arc<OwnedFd>` + pinned `(dev, ino)`).
/// Moving a root directory aside after activation and replacing its host path
/// with a symlink pointing outside the tree MUST NEVER cause an in-flight
/// `HashNeed::run()` to read or hash the outside file, MUST reject committing
/// against the substituted root via `verify_live_root()`, and MUST recover
/// cleanly once the original root directory is restored.
#[test]
fn pinned_root_handle_prevents_root_symlink_swap_from_hashing_outside_file() {
    use arborsync_core::hashing::HashOutcome;

    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("f"), b"OUTSIDE_SECRET_DATA").unwrap();
    let outside_secret_hash = hash_bytes(b"OUTSIDE_SECRET_DATA");

    // 1. Slave side:
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let local = a.local("src");
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();
        let _ = a.seed_remote_file("src", "/src/f", b"original-inside");
        assert_eq!(
            a.meta("src", &p("/src/f")).unwrap().unwrap().content_hash(),
            hash_bytes(b"original-inside")
        );

        // Edit `/src/f` and queue an external `HashNeed` for `/src/f`.
        fs::write(local.join("f"), b"edited-inside").unwrap();
        let plan = a
            .plan_local("src", LocalEvent::Changed(p("/src/f")))
            .unwrap();
        let mut jobs = plan.hash;
        jobs.extend(a.take_hash_jobs());
        assert_eq!(jobs.len(), 1, "expected one external HashNeed for /src/f");
        let job = jobs.into_iter().next().unwrap();

        // Move the checkout root directory aside and replace its pathname with
        // a symlink pointing to `outside`!
        let moved_aside = local.with_extension("moved-aside");
        fs::rename(&local, &moved_aside).unwrap();
        std::os::unix::fs::symlink(outside.path(), &local).unwrap();

        // `job.run()` MUST anchor on the pinned RootHandle FD (never reopening
        // `&local` by pathname) and MUST NEVER hash `OUTSIDE_SECRET_DATA`.
        let done = job.run();
        if let HashOutcome::File(ref meta) = done.outcome {
            assert_ne!(
                meta.content_hash(),
                outside_secret_hash,
                "HashNeed::run must NEVER read outside file through swapped root symlink"
            );
            assert_eq!(meta.content_hash(), hash_bytes(b"edited-inside"));
        } else {
            panic!("expected HashOutcome::File from pinned root FD, got {done:?}");
        }

        // Delivering `done` while `&local` points to the substituted root MUST
        // be rejected by `verify_live_root()` without emitting `FileAnnounce`
        // or committing against the substituted root.
        let mut msgs = a.commit_hashed_batch(vec![done]).unwrap();
        msgs.extend(a.drain_hashes().unwrap());
        assert!(
            !msgs.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { new, .. }
                    if new.content_hash() == outside_secret_hash
            )),
            "Slave must NEVER announce outside content: {msgs:?}"
        );
        assert!(
            !msgs.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/f")
            )),
            "verify_live_root must reject committing /src/f against substituted root: {msgs:?}"
        );
        assert_eq!(
            a.meta("src", &p("/src/f")).unwrap().unwrap().content_hash(),
            hash_bytes(b"original-inside"),
            "index must not advance while checkout root is substituted"
        );

        // Restore the original checkout directory and verify clean recovery.
        fs::remove_file(&local).unwrap();
        fs::rename(&moved_aside, &local).unwrap();
        let recovered = a.rescan("src").unwrap();
        assert!(
            recovered.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/f") && new.content_hash() == hash_bytes(b"edited-inside")
            )),
            "Slave must recover cleanly after original checkout root is restored: {recovered:?}"
        );
        assert_eq!(
            a.meta("src", &p("/src/f")).unwrap().unwrap().content_hash(),
            hash_bytes(b"edited-inside")
        );
    }

    // 2. Master side:
    {
        // Populate `outside/src/f` with outside secret bytes as well.
        fs::create_dir_all(outside.path().join("src")).unwrap();
        fs::write(outside.path().join("src/f"), b"OUTSIDE_SECRET_DATA").unwrap();

        let s = SyncSandbox::new();
        let mut m = two_slave_master(&s, MemoryContent::new());
        m.sub_alice();
        let central_root = m.central_root().to_path_buf();
        fs::create_dir_all(central_root.join("src")).unwrap();
        fs::write(central_root.join("src/f"), b"original-central").unwrap();
        m.note_local(LocalEvent::Changed(p("/src/f"))).unwrap();
        let _ = m.poll(ALICE);
        assert_eq!(
            m.meta(&p("/src/f")).unwrap().unwrap().content_hash(),
            hash_bytes(b"original-central")
        );

        // Edit `/src/f` and take its external `HashNeed`.
        fs::write(central_root.join("src/f"), b"edited-central").unwrap();
        let plan = m.plan_local(LocalEvent::Changed(p("/src/f"))).unwrap();
        assert_eq!(plan.hash.len(), 1, "expected one Master HashNeed for /src/f");
        let job = plan.hash.into_iter().next().unwrap();

        // Move `central_root` aside and replace it with a symlink to `outside`.
        let moved_aside = central_root.with_extension("moved-aside");
        fs::rename(&central_root, &moved_aside).unwrap();
        std::os::unix::fs::symlink(outside.path(), &central_root).unwrap();

        let done = job.run();
        if let HashOutcome::File(ref meta) = done.outcome {
            assert_ne!(
                meta.content_hash(),
                outside_secret_hash,
                "Master HashNeed::run must NEVER read outside file through swapped central symlink"
            );
            assert_eq!(meta.content_hash(), hash_bytes(b"edited-central"));
        } else {
            panic!("expected HashOutcome::File from pinned central FD, got {done:?}");
        }

        // Commit while central_root is substituted MUST reject committing.
        let followup = m.commit_hashed_batch(vec![done]).unwrap();
        assert!(followup.hash.is_empty());
        let polled = m.poll(ALICE);
        assert!(
            !polled.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/f")
            )),
            "Master verify_live_root must reject committing /src/f against substituted central root: {polled:?}"
        );
        assert_eq!(
            m.meta(&p("/src/f")).unwrap().unwrap().content_hash(),
            hash_bytes(b"original-central"),
            "Master index must not advance while central root is substituted"
        );

        // Restore `central_root` and verify Master recovers cleanly.
        fs::remove_file(&central_root).unwrap();
        fs::rename(&moved_aside, &central_root).unwrap();
        m.rescan().unwrap();
        let recovered = m.poll(ALICE);
        assert!(
            recovered.iter().any(|msg| matches!(
                msg,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/f") && new.content_hash() == hash_bytes(b"edited-central")
            )),
            "Master must recover cleanly after central root is restored: {recovered:?}"
        );
        assert_eq!(
            m.meta(&p("/src/f")).unwrap().unwrap().content_hash(),
            hash_bytes(b"edited-central")
        );
    }
}

/// Round 30 Finding 3 (E2E):
/// When two `Delete` operations (`Delete(/src/x, op_x)` and `Delete(/src/y, op_y)`)
/// are in flight and `TransferFailure::RecoveryInProgress` arrives for `/src/x`
/// (calling `clear_outbound_checkout`, which clears BOTH transfer registrations),
/// a delayed `Accepted(None)` for `/src/y` is ignored while `op_y` remains in
/// `PENDING_OUTBOUND`. When `RecoveryState(Aborted)` clears `/src/x`, BOTH
/// `op_x` and the unrelated cleared `op_y` MUST be re-queued and replayed on the
/// next mismatching `RootAck` — neither may be orphaned.
#[test]
fn recovery_cancellation_requeues_unrelated_in_flight_delete() {
    use arborsync_core::hash::SubtreeRoot;
    use arborsync_core::recovery::{EpochId, RecoveryEntry};

    let s = SyncSandbox::new();
    let store = mem_store();
    let local = s.add_checkout("dev-alice", "src");
    let mut a = s.open_slave_with_store(
        "dev-alice",
        &[("src", "/src", &local)],
        store.clone(),
        MemoryContent::new(),
    );
    let ck = arborsync_core::CheckoutId::new("src");
    let _ = a.subscribe();
    let _ = a.send(ProtocolMessage::SubscribeAck {
        checkouts: Vec::new(),
    });
    let _ = a.finish_crawl().unwrap();

    // 1. Synchronize `/src/x` and `/src/y` on Slave.
    let _ = a.seed_remote_file("src", "/src/x", b"vx");
    let _ = a.seed_remote_file("src", "/src/y", b"vy");

    // 2. Delete both `/src/x` and `/src/y` so both Deletes are in flight.
    fs::remove_file(local.join("x")).unwrap();
    fs::remove_file(local.join("y")).unwrap();
    let mut del_msgs = a.note_local("src", LocalEvent::Removed(p("/src/x"))).unwrap();
    del_msgs.extend(a.note_local("src", LocalEvent::Removed(p("/src/y"))).unwrap());

    let (tid_x, op_x) = del_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p("/src/x") => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .expect("expected in-flight Delete(/src/x)");
    let (tid_y, op_y) = del_msgs
        .iter()
        .find_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p("/src/y") => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .expect("expected in-flight Delete(/src/y)");

    // 3. Deliver `TransferFailure::RecoveryInProgress` for `/src/x` ->
    //    clears checkout outbound transfer registrations (including `tid_y`).
    let after_fail = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: tid_x,
        checkout_id: "src".into(),
        path: p("/src/x"),
        outcome: TransferOutcome::Failed(TransferFailure::RecoveryInProgress),
    }));
    assert!(
        !after_fail
            .iter()
            .any(|m| matches!(m, ProtocolMessage::Delete { .. })),
        "RecoveryInProgress must not immediately retry Delete: {after_fail:?}"
    );

    // 4. Deliver delayed `Accepted(None)` for `tid_y` (ignored because `tid_y`'s
    //    transfer registration was cleared by `clear_outbound_checkout`).
    let _ = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: tid_y,
        checkout_id: "src".into(),
        path: p("/src/y"),
        outcome: TransferOutcome::Accepted(None),
    }));
    assert_eq!(
        store.list_pending_outbound(&ck).unwrap().len(),
        2,
        "both op_x and op_y must remain in PENDING_OUTBOUND"
    );

    // 5. Deliver `RecoveryState(Aborted)` covering ONLY `/src/x`.
    let after_abort = a.send_and_drain(ProtocolMessage::RecoveryState {
        entries: vec![RecoveryEntry::aborted(
            p("/src/x"),
            EpochId::from_bytes([7; 16]),
            1,
        )],
    });
    assert!(
        after_abort.iter().any(|m| matches!(
            m,
            ProtocolMessage::RootReport { checkout_id, .. } if checkout_id == "src"
        )),
        "RecoveryState(Aborted) must emit RootReport: {after_abort:?}"
    );

    // 6. Deliver mismatching `RootAck("src", "/src", matched=false)` and an
    //    unrelated `DirListResponse("/src")` containing only `/src/other`.
    let mut replayed = a.send_and_drain(root_ack("src", "/src", false, SubtreeRoot::ZERO));
    let other_meta = file_meta(b"other");
    replayed.extend(a.send_and_drain(ProtocolMessage::DirListResponse {
        checkout_id: "src".into(),
        path: p("/src"),
        after: None,
        entries: vec![dir_file("other", &other_meta)],
        more: false,
    }));
    if a.crawl_pending() {
        replayed.extend(a.finish_crawl().unwrap());
    }

    let replayed_x: Vec<_> = replayed
        .iter()
        .filter_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p("/src/x") => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .collect();
    let replayed_y: Vec<_> = replayed
        .iter()
        .filter_map(|m| match m {
            ProtocolMessage::Delete {
                transfer_id,
                op_id,
                path,
                ..
            } if path == &p("/src/y") => Some((*transfer_id, *op_id)),
            _ => None,
        })
        .collect();

    assert_eq!(
        replayed_x.len(),
        1,
        "Slave must replay Delete(/src/x, op_x): {replayed:?}"
    );
    assert_eq!(replayed_x[0].1, op_x);
    assert_eq!(
        replayed_y.len(),
        1,
        "Slave must replay unrelated Delete(/src/y, op_y) instead of orphaning it: {replayed:?}"
    );
    assert_eq!(replayed_y[0].1, op_y);

    // 7. Settle both replayed deletes cleanly.
    let _ = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: replayed_x[0].0,
        checkout_id: "src".into(),
        path: p("/src/x"),
        outcome: TransferOutcome::Accepted(None),
    }));
    let _ = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
        id: replayed_y[0].0,
        checkout_id: "src".into(),
        path: p("/src/y"),
        outcome: TransferOutcome::Accepted(None),
    }));
    assert!(
        store.list_pending_outbound(&ck).unwrap().is_empty(),
        "PENDING_OUTBOUND must be empty after both replayed deletes settle"
    );
}

/// Round 30 Finding 4 (E2E):
/// When an async `HashNeed` for `/src/d/f` runs AFTER `/src/d` is replaced by a
/// self-referential symlink `d -> d`, `HashNeed::run()` returns
/// `HashOutcome::Obstructed("/d")` (or `"/src/d"` on Master). Both Slave and
/// Master MUST preserve `Obstructed`, remove `/src/d/f`, AND converge `/src/d`
/// to `Symlink("d")` without waiting for a separate directory watcher event.
#[test]
fn async_hash_obstructed_parent_converges_replacement_symlink_on_slave_and_master() {
    use arborsync_core::hashing::HashOutcome;
    use arborsync_core::protocol::TransferId;

    let sym_d_hash = hash_bytes(b"d");

    // 1. Slave side:
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let local = a.local("src");
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        // Synchronize `/src/d` (dir) and `/src/d/f` ("v1").
        let _ = a.send_and_drain(ProtocolMessage::FileAnnounce {
            transfer_id: TransferId::NONE,
            checkout_id: "src".into(),
            path: p("/src/d"),
            new: dir_meta(),
            basis: None,
        });
        let _ = a.seed_remote_file("src", "/src/d/f", b"v1");
        assert!(a.meta("src", &p("/src/d")).unwrap().unwrap().is_dir());
        assert_eq!(
            a.meta("src", &p("/src/d/f")).unwrap().unwrap().content_hash(),
            hash_bytes(b"v1")
        );

        // Edit `/src/d/f` to "v2" and take its external `HashNeed`.
        fs::write(local.join("d/f"), b"v2").unwrap();
        let plan = a
            .plan_local("src", LocalEvent::Changed(p("/src/d/f")))
            .unwrap();
        let mut jobs = plan.hash;
        jobs.extend(a.take_hash_jobs());
        assert_eq!(jobs.len(), 1, "expected one external HashNeed for /src/d/f");
        let job = jobs.into_iter().next().unwrap();

        // Replace `/src/d` with self-referential symlink `d -> d`.
        fs::remove_dir_all(local.join("d")).unwrap();
        std::os::unix::fs::symlink("d", local.join("d")).unwrap();

        let done = job.run();
        assert!(
            matches!(done.outcome, HashOutcome::Obstructed(ref anc) if anc == &p("/d")),
            "expected HashOutcome::Obstructed(/d), got {done:?}"
        );

        // Deliver `done` to Slave -> must emit `Delete(/src/d/f)`.
        let mut msgs = a.commit_hashed_batch(vec![done]).unwrap();
        msgs.extend(a.drain_hashes().unwrap());
        let del_tid = msgs
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::Delete {
                    transfer_id, path, ..
                } if path == &p("/src/d/f") => Some(*transfer_id),
                _ => None,
            })
            .expect("Slave must emit Delete(/src/d/f) on Obstructed async hash");

        // Settle `Delete(/src/d/f)` -> Slave must converge `/src/d` to `Symlink("d")`
        // and emit `FileAnnounce(/src/d, Symlink("d"))`!
        let after_settle = a.send_and_drain(ProtocolMessage::TransferResult(TransferResult {
            id: del_tid,
            checkout_id: "src".into(),
            path: p("/src/d/f"),
            outcome: TransferOutcome::Accepted(None),
        }));
        assert_eq!(a.meta("src", &p("/src/d/f")).unwrap(), None);
        let indexed_d = a
            .meta("src", &p("/src/d"))
            .unwrap()
            .expect("Slave must index replacement symlink /src/d");
        assert!(indexed_d.is_symlink());
        assert_eq!(indexed_d.content_hash(), sym_d_hash);
        assert!(
            after_settle.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, new, .. }
                    if path == &p("/src/d")
                        && new.is_symlink()
                        && new.content_hash() == sym_d_hash
            )),
            "Slave must emit FileAnnounce(/src/d, Symlink(\"d\")) after Delete settles: {after_settle:?}"
        );
    }

    // 2. Master side:
    {
        let s = SyncSandbox::new();
        let mut m = two_slave_master(&s, MemoryContent::new());
        m.sub_alice();
        let root = m.central_root().to_path_buf();

        // Index `/src/d` and `/src/d/f` ("v1") on Master.
        fs::create_dir_all(root.join("src/d")).unwrap();
        fs::write(root.join("src/d/f"), b"v1").unwrap();
        m.note_local(LocalEvent::Changed(p("/src/d"))).unwrap();
        let _ = m.poll(ALICE);
        assert!(m.meta(&p("/src/d")).unwrap().unwrap().is_dir());
        assert_eq!(
            m.meta(&p("/src/d/f")).unwrap().unwrap().content_hash(),
            hash_bytes(b"v1")
        );

        // Edit `/src/d/f` to "v2" and take its external `HashNeed`.
        fs::write(root.join("src/d/f"), b"v2").unwrap();
        let plan = m.plan_local(LocalEvent::Changed(p("/src/d/f"))).unwrap();
        assert_eq!(plan.hash.len(), 1, "expected one Master HashNeed for /src/d/f");
        let job = plan.hash.into_iter().next().unwrap();

        // Replace `/src/d` on central disk with `d -> d`.
        fs::remove_dir_all(root.join("src/d")).unwrap();
        std::os::unix::fs::symlink("d", root.join("src/d")).unwrap();

        let done = job.run();
        assert!(
            matches!(done.outcome, HashOutcome::Obstructed(ref anc) if anc == &p("/src/d")),
            "expected Master HashOutcome::Obstructed(/src/d), got {done:?}"
        );

        // Commit `done` on Master -> must remove `/src/d/f` AND index `/src/d` as `Symlink("d")`.
        let followup = m.commit_hashed_batch(vec![done]).unwrap();
        for job2 in followup.hash {
            let done2 = job2.run();
            let _ = m.commit_hashed_batch(vec![done2]).unwrap();
        }
        assert_eq!(
            m.meta(&p("/src/d/f")).unwrap(),
            None,
            "Master must remove /src/d/f on Obstructed async hash"
        );
        let indexed_d = m
            .meta(&p("/src/d"))
            .unwrap()
            .expect("Master must index replacement symlink /src/d");
        assert!(indexed_d.is_symlink());
        assert_eq!(indexed_d.content_hash(), sym_d_hash);
    }
}

/// Round 31 Finding 1 (Critical, E2E):
/// If a Slave checkout directory is moved aside and replaced with a symlink
/// pointing to an unrelated directory outside the checkout after activation,
/// every inbound mutation (`Delete`, `FileAnnounce`/directory install, and
/// `Rename`) MUST fail with `Err(...)` without deleting, creating, or renaming
/// anything in the outside directory, and without mutating the Slave index.
/// Restoring the original checkout lets subsequent inbound mutations succeed.
#[test]
fn substituted_checkout_root_rejects_inbound_delete_and_install_without_touching_outside() {
    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let local = a.local("src");
    let x_meta = a.seed_remote_file("src", "/src/x", b"inside");
    assert_eq!(fs::read(local.join("x")).unwrap(), b"inside");

    let outside_dir = tempfile::tempdir().unwrap();
    let outside = outside_dir.path();
    fs::write(outside.join("x"), b"OUTSIDE_UNRELATED").unwrap();

    // Detach the checkout root and substitute a symlink pointing outside.
    let saved = local.parent().unwrap().join("src_saved");
    fs::rename(&local, &saved).unwrap();
    std::os::unix::fs::symlink(outside, &local).unwrap();

    // 1. Legitimate inbound `Delete("/src/x")` must be rejected without touching `outside/x`.
    let del_res = a.handle(delete_msg("src", "/src/x", file_node(&x_meta)));
    assert!(
        del_res.is_err(),
        "Delete on substituted checkout root must fail, got {del_res:?}"
    );
    assert_eq!(
        fs::read(outside.join("x")).unwrap(),
        b"OUTSIDE_UNRELATED",
        "outside/x must remain completely untouched"
    );
    assert!(
        a.meta("src", &p("/src/x")).unwrap().is_some(),
        "Slave index must still retain /src/x after rejected Delete"
    );

    // 2. Legitimate inbound directory install (`FileAnnounce` for `/src/newdir`) must be rejected.
    let install_res = a.handle(announce("src", "/src/newdir", dir_meta(), None));
    assert!(
        install_res.is_err(),
        "FileAnnounce install on substituted checkout root must fail, got {install_res:?}"
    );
    assert!(
        !outside.join("newdir").exists(),
        "outside/newdir must NOT be created"
    );
    assert!(
        a.meta("src", &p("/src/newdir")).unwrap().is_none(),
        "Slave index must NOT record /src/newdir"
    );

    // 3. Legitimate inbound `Rename("/src/x" -> "/src/y")` must be rejected.
    let ren_res = a.handle(rename_msg(
        "src",
        "/src/x",
        "/src/y",
        file_node(&x_meta),
        x_meta.clone(),
    ));
    assert!(
        ren_res.is_err(),
        "Rename on substituted checkout root must fail, got {ren_res:?}"
    );
    assert_eq!(
        fs::read(outside.join("x")).unwrap(),
        b"OUTSIDE_UNRELATED",
        "outside/x must NOT be renamed away"
    );
    assert!(
        !outside.join("y").exists(),
        "outside/y must NOT be created by Rename"
    );

    // 4. Restore the original checkout root and verify inbound `Delete("/src/x")` succeeds cleanly.
    fs::remove_file(&local).unwrap();
    fs::rename(&saved, &local).unwrap();
    let ok_res = a.handle(delete_msg("src", "/src/x", file_node(&x_meta)));
    assert!(
        ok_res.is_ok(),
        "Delete after restoring original checkout root must succeed, got {ok_res:?}"
    );
    assert!(!local.join("x").exists());
    assert!(a.meta("src", &p("/src/x")).unwrap().is_none());
    assert_eq!(fs::read(outside.join("x")).unwrap(), b"OUTSIDE_UNRELATED");
}

/// Round 31 Finding 2 (High, E2E — both reproduced variants):
/// 1. Variant A (Hash Absent): If a checkout root is detached after a `HashNeed`
///    is issued and the file is deleted from the detached original directory
///    while a replacement directory at `local` still has the file, committing
///    the resulting `HashOutcome::Absent` MUST NOT emit `Delete(/src/x)`, MUST
///    leave `PENDING_OUTBOUND` empty, and MUST retain `/src/x` in the index.
/// 2. Variant B (Pending Rescan Stat): If a `RescanStat` batch containing a new
///    directory is inspected before the checkout root is detached and replaced
///    by a directory without that entry, `apply_rescan_stats(stated)` MUST
///    abort with `Err(...)`, emit ZERO `FileAnnounce`, and NOT index the entry.
#[test]
fn detached_checkout_root_refuses_hash_absent_delete_and_pending_rescan_announce() {
    use arborsync_core::hashing::HashOutcome;
    use arborsync_core::slave::RescanStat;

    // Variant A: Hash Absent on detached checkout root.
    {
        let s = SyncSandbox::new();
        let store = mem_store();
        let local = s.add_checkout("dev-alice", "src");
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let ck = arborsync_core::CheckoutId::new("src");
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        let _ = a.seed_remote_file("src", "/src/x", b"v1");
        assert!(a.meta("src", &p("/src/x")).unwrap().is_some());

        // Edit `/src/x` to `"v2"` and capture the external `HashNeed` job.
        fs::write(local.join("x"), b"v2").unwrap();
        let plan = a
            .plan_local("src", LocalEvent::Changed(p("/src/x")))
            .unwrap();
        let mut jobs = plan.hash;
        jobs.extend(a.take_hash_jobs());
        assert_eq!(jobs.len(), 1, "expected one external HashNeed for /src/x");
        let job = jobs.into_iter().next().unwrap();

        // Detach checkout root -> `saved`, create a fresh replacement directory
        // at `&local` still holding `x` ("v1"), and delete `x` from `saved`.
        let saved = local.parent().unwrap().join("src_detached_a");
        fs::rename(&local, &saved).unwrap();
        fs::create_dir_all(&local).unwrap();
        fs::write(local.join("x"), b"v1").unwrap();
        fs::remove_file(saved.join("x")).unwrap();

        let done = job.run();
        assert!(
            matches!(done.outcome, HashOutcome::Absent),
            "expected HashOutcome::Absent from detached original, got {done:?}"
        );

        let msgs = a.commit_hashed_batch(vec![done]).unwrap();
        assert!(
            !msgs.iter().any(|m| matches!(m, ProtocolMessage::Delete { .. })),
            "detached checkout root must NEVER emit Delete from HashOutcome::Absent: {msgs:?}"
        );
        assert!(
            store.list_pending_outbound(&ck).unwrap().is_empty(),
            "PENDING_OUTBOUND must remain empty when HashOutcome::Absent arrives on detached root"
        );
        assert!(
            a.meta("src", &p("/src/x")).unwrap().is_some(),
            "/src/x must remain indexed on detached checkout root"
        );
    }

    // Variant B: Pending `RescanStat` inspected before detaching checkout root.
    {
        let s = SyncSandbox::new();
        let store = mem_store();
        let local = s.add_checkout("dev-alice", "src");
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let local = a.local("src");
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        fs::create_dir_all(local.join("newdir")).unwrap();
        a.request_rescan("src").unwrap();

        // Advance rescan until we capture a `RescanStat` batch containing `/src/newdir`,
        // and inspect it BEFORE detaching the checkout root.
        let mut stated_with_newdir = None;
        for _ in 0..8 {
            let batch = a.take_rescan_stats().unwrap();
            if batch.is_empty() {
                break;
            }
            let has_newdir = batch.iter().any(|st| st.host() == local.join("newdir"));
            let stated: Vec<_> = batch.into_iter().map(RescanStat::inspect).collect();
            if has_newdir {
                stated_with_newdir = Some(stated);
                break;
            }
            let _ = a.apply_rescan_stats(stated).unwrap();
        }
        let stated = stated_with_newdir
            .expect("expected RescanStat batch containing /src/newdir");

        // Detach checkout root and replace `&local` with an empty directory (no `newdir`).
        let saved = local.parent().unwrap().join("src_detached_b");
        fs::rename(&local, &saved).unwrap();
        fs::create_dir_all(&local).unwrap();

        let err = a
            .apply_rescan_stats(stated)
            .expect_err("apply_rescan_stats must fail and abort rescan on detached root");
        assert!(
            !err.to_string().is_empty(),
            "expected descriptive live-root error"
        );
        assert!(
            a.meta("src", &p("/src/newdir")).unwrap().is_none(),
            "/src/newdir must NOT be indexed from pre-detach RescanStat"
        );
    }
}

/// Round 31 Finding 3 (High, E2E):
/// `pretend_lines`, `plan_prefix`, and `restore_prefix` MUST all refuse an
/// intermediate symlink in `central` that escapes to an outside directory along
/// `prefix`, leaving files in the outside directory completely untouched.
#[test]
fn restore_refuses_intermediate_symlink_escaping_central_prefix() {
    use arborsync_core::restore::{plan_prefix, pretend_lines, restore_prefix};

    let base = tempfile::tempdir().unwrap();
    let outside = base.path().join("outside");
    let central = base.path().join("central");
    let source = base.path().join("source");
    fs::create_dir_all(outside.join("sub")).unwrap();
    fs::write(outside.join("sub/foreign"), b"FOREIGN_DATA").unwrap();
    fs::create_dir_all(&central).unwrap();
    fs::create_dir_all(&source).unwrap();
    std::os::unix::fs::symlink(&outside, central.join("alias")).unwrap();

    let store = mem_store();
    let prefix = p("/alias/sub");

    assert!(
        pretend_lines(&central, &source, &prefix).is_err(),
        "pretend_lines must reject intermediate symlink escaping central"
    );
    assert!(
        plan_prefix(&central, &source, &prefix).is_err(),
        "plan_prefix must reject intermediate symlink escaping central"
    );
    assert!(
        restore_prefix(&store, &central, &source, &prefix).is_err(),
        "restore_prefix must reject intermediate symlink escaping central"
    );
    assert_eq!(
        fs::read(outside.join("sub/foreign")).unwrap(),
        b"FOREIGN_DATA",
        "outside/sub/foreign must survive completely untouched"
    );
}

/// Round 31 Finding 4 (Medium, E2E):
/// When settling a durable outbound `Delete` or `Rename` via `TransferResult`
/// fails with an I/O error before committing settlement (e.g. checkout root is
/// temporarily detached during pre-settlement probe), the two-phase durable
/// settlement MUST release the claim with `ReleaseDisposition::Requeue` so the
/// `op_id` stays in `PENDING_OUTBOUND` and is cleanly replayed on the next
/// mismatching `RootAck` once the checkout root is restored.
#[test]
fn durable_settlement_requeues_op_when_settlement_fails_before_commit() {
    use arborsync_core::hash::SubtreeRoot;

    // 1. Durable Delete settlement failure -> requeued and replayed with same op_id.
    {
        let s = SyncSandbox::new();
        let store = mem_store();
        let local = s.add_checkout("dev-alice", "src");
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let ck = arborsync_core::CheckoutId::new("src");
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        let _ = a.seed_remote_file("src", "/src/x", b"v1");
        fs::remove_file(local.join("x")).unwrap();
        let del_msgs = a.note_local("src", LocalEvent::Removed(p("/src/x"))).unwrap();
        let (tid1, op1) = del_msgs
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::Delete {
                    transfer_id,
                    op_id: Some(op_id),
                    path,
                    ..
                } if path == &p("/src/x") => Some((*transfer_id, *op_id)),
                _ => None,
            })
            .expect("expected durable Delete(/src/x)");

        // Detach checkout root so pre-settlement `probe_presence` fails before commit.
        let saved = local.parent().unwrap().join("src_saved_del");
        fs::rename(&local, &saved).unwrap();
        fs::create_dir_all(&local).unwrap();

        let reject_res = a.handle(cas_reject(tid1, "src", "/src/x", None));
        assert!(
            reject_res.is_err(),
            "Delete settlement must fail when checkout root is detached, got {reject_res:?}"
        );
        assert_eq!(
            store.list_pending_outbound(&ck).unwrap().len(),
            1,
            "Delete op must remain in PENDING_OUTBOUND after pre-commit settlement failure"
        );

        // Restore original checkout root and deliver mismatching `RootAck` ->
        // must replay the exact same `op1` without losing the operation.
        fs::remove_dir_all(&local).unwrap();
        fs::rename(&saved, &local).unwrap();
        let replayed = a.send_and_drain(root_ack("src", "/src", false, SubtreeRoot::from_bytes([0x99; 32])));
        assert!(
            replayed.iter().any(|m| matches!(
                m,
                ProtocolMessage::Delete {
                    op_id: Some(id),
                    path,
                    ..
                } if *id == op1 && path == &p("/src/x")
            )),
            "expected Delete(/src/x) with original op_id {op1:?} to replay on RootAck, got {replayed:?}"
        );
    }

    // 2. Durable Rename settlement failure -> requeued and replayed with same op_id.
    {
        let s = SyncSandbox::new();
        let store = mem_store();
        let local = s.add_checkout("dev-alice", "src");
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let ck = arborsync_core::CheckoutId::new("src");
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        let _ = a.seed_remote_file("src", "/src/a", b"rename-body");
        fs::rename(local.join("a"), local.join("b")).unwrap();
        let ren_msgs = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/a"),
                    to: p("/src/b"),
                },
            )
            .unwrap();
        let (tid2, op2) = ren_msgs
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::Rename {
                    transfer_id,
                    op_id: Some(op_id),
                    from,
                    to,
                    ..
                } if from == &p("/src/a") && to == &p("/src/b") => Some((*transfer_id, *op_id)),
                _ => None,
            })
            .expect("expected durable Rename(/src/a -> /src/b)");

        // Detach checkout root so Rename pre-settlement probe fails before commit.
        let saved = local.parent().unwrap().join("src_saved_ren");
        fs::rename(&local, &saved).unwrap();
        fs::create_dir_all(&local).unwrap();

        let reject_res = a.handle(cas_reject(tid2, "src", "/src/a", None));
        assert!(
            reject_res.is_err(),
            "Rename settlement must fail when checkout root is detached, got {reject_res:?}"
        );
        assert_eq!(
            store.list_pending_outbound(&ck).unwrap().len(),
            1,
            "Rename op must remain in PENDING_OUTBOUND after pre-commit settlement failure"
        );

        // Restore original checkout root and deliver mismatching `RootAck` ->
        // must replay the exact same `op2` without losing the operation.
        fs::remove_dir_all(&local).unwrap();
        fs::rename(&saved, &local).unwrap();
        let replayed = a.send_and_drain(root_ack("src", "/src", false, SubtreeRoot::from_bytes([0x88; 32])));
        assert!(
            replayed.iter().any(|m| matches!(
                m,
                ProtocolMessage::Rename {
                    op_id: Some(id),
                    from,
                    to,
                    ..
                } if *id == op2 && from == &p("/src/a") && to == &p("/src/b")
            )),
            "expected Rename(/src/a -> /src/b) with original op_id {op2:?} to replay on RootAck, got {replayed:?}"
        );
    }
}

/// Round 32 Finding 1 (Critical, E2E — 128 KiB):
/// Tampering with a staged whole-file bulk transfer inside `.arborsync-tmp`
/// AFTER `BulkStage::finish` (which produces `VerifiedContent`) and BEFORE
/// `finish_apply_bulk` MUST NEVER install replacement bytes into the live tree:
/// - Variant A (in-place overwrite preserving inode): MUST fail with an error /
///   rejected outcome, leaving the target uninstalled and unindexed.
/// - Variant B (unlink + rename replacement file of equal 128 KiB size): MUST
///   install ONLY the original verified 128 KiB bytes from the pinned open FD,
///   never the replacement bytes.
#[test]
fn tampered_bulk_stage_file_cannot_install_replacement_bytes() {
    use std::io::Write;
    use arborsync_core::slave::ApplyBulkPlan;

    let valid_128k: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let tampered_128k: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 17 + 3) % 241) as u8)
        .collect();
    assert_eq!(valid_128k.len(), tampered_128k.len());
    assert_ne!(valid_128k, tampered_128k);

    // Variant A: in-place overwrite preserving inode via `fs::write`.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let local = a.local("src");

        let req = a.send(announce("src", "/src/big_a.bin", file_meta(&valid_128k), None));
        let tid = match &req[..] {
            [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
            other => panic!("expected SignatureRequest, got {other:?}"),
        };
        let job = match a
            .prepare_apply_bulk(whole_header_id(tid, "src", "/src/big_a.bin", &valid_128k))
            .unwrap()
        {
            ApplyBulkPlan::Reconstruct(job) => job,
            ApplyBulkPlan::Done(reply) => panic!("expected Reconstruct job, got {reply:?}"),
        };
        let mut stage = job.open_stage().unwrap();
        let stage_path = stage.path().to_path_buf();
        stage.write_all(&valid_128k).unwrap();
        let outcome = job.complete_whole(stage);

        // Overwrite the staging file in place (same inode, same 128 KiB length).
        fs::write(&stage_path, &tampered_128k).unwrap();

        let res = a.finish_apply_bulk(outcome);
        match res {
            Err(_) => {}
            Ok(arborsync_core::slave::Reply::Send(msgs)) => {
                assert!(
                    msgs.iter().any(|m| matches!(
                        m,
                        ProtocolMessage::TransferResult(TransferResult {
                            outcome: TransferOutcome::Failed(_),
                            ..
                        }) | ProtocolMessage::Error { .. }
                    )),
                    "in-place tampered stage must fail or report failure, got {msgs:?}"
                );
            }
            Ok(other) => panic!("unexpected reply for in-place tampered stage: {other:?}"),
        }
        assert!(
            !local.join("big_a.bin").exists(),
            "tampered 128 KiB file must NEVER be installed into live checkout"
        );
        assert!(
            a.meta("src", &p("/src/big_a.bin")).unwrap().is_none(),
            "tampered 128 KiB file must NEVER be committed to Slave index"
        );
    }

    // Variant B: unlink + rename replacement file of equal 128 KiB size.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let local = a.local("src");

        let req = a.send(announce("src", "/src/big_b.bin", file_meta(&valid_128k), None));
        let tid = match &req[..] {
            [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
            other => panic!("expected SignatureRequest, got {other:?}"),
        };
        let job = match a
            .prepare_apply_bulk(whole_header_id(tid, "src", "/src/big_b.bin", &valid_128k))
            .unwrap()
        {
            ApplyBulkPlan::Reconstruct(job) => job,
            ApplyBulkPlan::Done(reply) => panic!("expected Reconstruct job, got {reply:?}"),
        };
        let mut stage = job.open_stage().unwrap();
        let stage_path = stage.path().to_path_buf();
        stage.write_all(&valid_128k).unwrap();
        let outcome = job.complete_whole(stage);

        // Replace staging pathname with a brand-new 128 KiB inode via atomic rename.
        let evil_src = stage_path.parent().unwrap().join("evil-replacement.tmp");
        fs::write(&evil_src, &tampered_128k).unwrap();
        fs::rename(&evil_src, &stage_path).unwrap();

        let _ = a.finish_apply_bulk(outcome).unwrap();
        let installed = fs::read(local.join("big_b.bin")).unwrap();
        assert_eq!(
            installed, valid_128k,
            "pinned open FD must publish ONLY the verified 128 KiB bytes, never tampered replacement"
        );
        assert_eq!(
            a.meta("src", &p("/src/big_b.bin"))
                .unwrap()
                .expect("verified file should be indexed")
                .content_hash(),
            hash_bytes(&valid_128k)
        );
        let _ = fs::remove_file(&stage_path);
    }
}

/// Round 32 Finding 2 (Critical, E2E):
/// `RestoreContext::execute` MUST pre-materialize and verify all source file
/// and symlink bytes into destination `.arborsync-tmp` via the pinned
/// `source_handle` BEFORE allocating `Replacing` or executing any destructive
/// central deletes:
/// - Variant A: mutating a 128 KiB source file to equal-sized replacement bytes
///   after `collect` fails closed without deleting `central/src/obsolete.txt`
///   or allocating `Replacing`.
/// - Variant B: moving `source` aside and symlinking an outside replacement
///   directory after `collect` fails closed without deleting
///   `central/src/obsolete.txt` or installing outside bytes.
/// - Variant C: an intact `restore_prefix` with a 128 KiB file and symlink
///   installs exact verified bytes, removes `obsolete.txt`, and seals cleanly.
#[test]
fn restore_pre_materializes_verified_source_and_rejects_source_tampering() {
    use arborsync_core::recovery::MasterRecoveryMark;
    use arborsync_core::restore::{RestoreSession, plan_prefix, restore_prefix};

    let valid_128k: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 29 + 11) % 251) as u8)
        .collect();
    let tampered_128k: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 13 + 5) % 239) as u8)
        .collect();
    assert_eq!(valid_128k.len(), tampered_128k.len());
    assert_ne!(valid_128k, tampered_128k);

    let base = tempfile::tempdir().unwrap();
    let central = base.path().join("central");
    let source = base.path().join("source");
    fs::create_dir_all(central.join("src")).unwrap();
    fs::write(central.join("src/obsolete.txt"), b"obsolete-must-survive").unwrap();
    fs::write(central.join("src/keep.txt"), b"keep-bytes").unwrap();

    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("big.bin"), &valid_128k).unwrap();
    fs::write(source.join("keep.txt"), b"keep-bytes").unwrap();
    std::os::unix::fs::symlink("keep.txt", source.join("link.txt")).unwrap();

    let store = mem_store();
    let prefix = p("/src");

    // Variant A: source file mutated in place to equal-sized tampered bytes after collect.
    {
        let session = RestoreSession::collect(&central, &source, &prefix).unwrap();
        fs::write(source.join("big.bin"), &tampered_128k).unwrap();
        let err = session
            .execute(&store)
            .expect_err("tampered 128 KiB source file must fail pre-materialization");
        assert!(!err.to_string().is_empty());
        assert_eq!(
            fs::read(central.join("src/obsolete.txt")).unwrap(),
            b"obsolete-must-survive",
            "central/src/obsolete.txt must NOT be deleted when pre-materialization fails"
        );
        assert!(
            !central.join("src/big.bin").exists(),
            "tampered bytes must NEVER be installed into central"
        );
        assert!(
            store.recovery_mark(&prefix).unwrap().is_none(),
            "Replacing mark must NOT be allocated before source pre-materialization succeeds"
        );
        fs::write(source.join("big.bin"), &valid_128k).unwrap();
    }

    // Variant B: source directory moved aside and replaced with symlink to outside dir.
    {
        let outside = base.path().join("outside-source");
        let moved = base.path().join("source-moved");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("big.bin"), &tampered_128k).unwrap();
        fs::write(outside.join("keep.txt"), b"outside-keep").unwrap();
        std::os::unix::fs::symlink("evil", outside.join("link.txt")).unwrap();

        let session = RestoreSession::collect(&central, &source, &prefix).unwrap();
        fs::rename(&source, &moved).unwrap();
        std::os::unix::fs::symlink(&outside, &source).unwrap();

        let err = session
            .execute(&store)
            .expect_err("swapped source root must fail live-root verification before deletes");
        assert!(!err.to_string().is_empty());
        assert_eq!(
            fs::read(central.join("src/obsolete.txt")).unwrap(),
            b"obsolete-must-survive",
            "central/src/obsolete.txt must survive swapped source root"
        );
        assert!(!central.join("src/big.bin").exists());
        assert!(store.recovery_mark(&prefix).unwrap().is_none());

        fs::remove_file(&source).unwrap();
        fs::rename(&moved, &source).unwrap();
    }

    // Variant C: intact source restores 128 KiB file + symlink and seals cleanly.
    let outcome = restore_prefix(&store, &central, &source, &prefix).unwrap();
    assert!(!outcome.already_matched);
    assert_eq!(outcome.generation, 1);
    assert!(!central.join("src/obsolete.txt").exists());
    assert_eq!(fs::read(central.join("src/big.bin")).unwrap(), valid_128k);
    assert_eq!(
        fs::read_link(central.join("src/link.txt")).unwrap(),
        std::path::Path::new("keep.txt")
    );
    assert!(matches!(
        store.recovery_mark(&prefix).unwrap(),
        Some(MasterRecoveryMark::Sealed(s)) if s.seq == 1
    ));
    assert_eq!(plan_prefix(&central, &source, &prefix).unwrap(), Vec::new());
}

/// Round 32 Finding 3 (High, E2E):
/// After `prepare_apply_bulk` returns an `ApplyBulkJob`, moving the root
/// directory aside and substituting either a fresh directory or a symlink to an
/// outside directory MUST cause `job.open_stage()` to fail with `Err(...)`
/// without creating `.arborsync-tmp` in the replacement or outside directory
/// (tested on BOTH Slave and Master).
#[test]
fn detached_root_after_prepare_apply_bulk_refuses_open_stage_without_creating_tmp() {
    use arborsync_core::path::RESERVED_TMP;

    let payload = b"bulk-payload-bytes";

    // 1. Slave: fresh replacement directory at checkout path.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let local = a.local("src");

        let req = a.send(announce("src", "/src/f", file_meta(payload), None));
        let tid = match &req[..] {
            [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
            other => panic!("expected SignatureRequest, got {other:?}"),
        };
        let job = match a
            .prepare_apply_bulk(whole_header_id(tid, "src", "/src/f", payload))
            .unwrap()
        {
            arborsync_core::slave::ApplyBulkPlan::Reconstruct(job) => job,
            arborsync_core::slave::ApplyBulkPlan::Done(reply) => {
                panic!("expected Reconstruct job, got {reply:?}")
            }
        };

        let saved = local.parent().unwrap().join("src_saved_dir");
        fs::rename(&local, &saved).unwrap();
        fs::create_dir_all(&local).unwrap();

        assert!(
            job.open_stage().is_err(),
            "Slave ApplyBulkJob::open_stage must fail when checkout root is replaced by new dir"
        );
        assert!(
            !local.join(RESERVED_TMP).exists(),
            "Slave open_stage must NOT create .arborsync-tmp in replacement checkout dir"
        );
    }

    // 2. Slave: symlink to outside directory at checkout path.
    {
        let s = SyncSandbox::new();
        let mut a = alice_slave(&s, MemoryContent::new());
        let local = a.local("src");
        let outside_dir = tempfile::tempdir().unwrap();
        let outside = outside_dir.path();

        let req = a.send(announce("src", "/src/f_sym", file_meta(payload), None));
        let tid = match &req[..] {
            [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
            other => panic!("expected SignatureRequest, got {other:?}"),
        };
        let job = match a
            .prepare_apply_bulk(whole_header_id(tid, "src", "/src/f_sym", payload))
            .unwrap()
        {
            arborsync_core::slave::ApplyBulkPlan::Reconstruct(job) => job,
            arborsync_core::slave::ApplyBulkPlan::Done(reply) => {
                panic!("expected Reconstruct job, got {reply:?}")
            }
        };

        let saved = local.parent().unwrap().join("src_saved_sym");
        fs::rename(&local, &saved).unwrap();
        std::os::unix::fs::symlink(outside, &local).unwrap();

        assert!(
            job.open_stage().is_err(),
            "Slave ApplyBulkJob::open_stage must fail when checkout root is replaced by symlink"
        );
        assert!(
            !outside.join(RESERVED_TMP).exists(),
            "Slave open_stage must NOT create .arborsync-tmp in outside symlink target"
        );
    }

    // 3. Master: fresh replacement directory at central root path.
    {
        let s = SyncSandbox::new();
        let mut m = two_slave_master(&s, MemoryContent::new());
        m.sub_alice();
        let central = s.central_root();

        let (tid, _, _) = m.expect_sig_req(ALICE, announce("src", "/src/f", file_meta(payload), None));
        let job = match m
            .prepare_apply_bulk(ALICE, whole_header_id(tid, "src", "/src/f", payload))
            .unwrap()
        {
            arborsync_core::master::ApplyBulkPlan::Reconstruct(job) => job,
            arborsync_core::master::ApplyBulkPlan::Done(reply) => {
                panic!("expected Reconstruct job, got {reply:?}")
            }
        };

        let saved = central.parent().unwrap().join("central_saved_dir");
        fs::rename(&central, &saved).unwrap();
        fs::create_dir_all(&central).unwrap();

        assert!(
            job.open_stage().is_err(),
            "Master ApplyBulkJob::open_stage must fail when central root is replaced"
        );
        assert!(
            !central.join(RESERVED_TMP).exists(),
            "Master open_stage must NOT create .arborsync-tmp in replacement central dir"
        );
    }
}

/// Round 32 Finding 4 (Medium, E2E):
/// `restore_prefix` MUST cleanly replace an existing central regular file with
/// a nested source directory tree (both in normal directories and inside a
/// read-only `0o555` parent directory, as well as under a read-only `0o555`
/// strict ancestor above `prefix`), without raising a false `NotADirectory`
/// obstruction during directory widening.
#[test]
fn restore_replaces_central_regular_file_with_nested_source_directory() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use arborsync_core::recovery::MasterRecoveryMark;
    use arborsync_core::restore::{plan_prefix, restore_prefix};

    // 1. Standard central regular file `/src/a` replaced by source `/src/a/b/leaf.txt`.
    {
        let base = tempfile::tempdir().unwrap();
        let central = base.path().join("central");
        let source = base.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::write(central.join("src/a"), b"old-file").unwrap();

        fs::create_dir_all(source.join("a/b")).unwrap();
        fs::write(source.join("a/b/leaf.txt"), b"nested-data").unwrap();

        let store = mem_store();
        let prefix = p("/src");
        let plan = plan_prefix(&central, &source, &prefix).unwrap();
        assert!(!plan.is_empty());

        let outcome = restore_prefix(&store, &central, &source, &prefix).unwrap();
        assert_eq!(outcome.generation, 1);
        assert_eq!(
            fs::read(central.join("src/a/b/leaf.txt")).unwrap(),
            b"nested-data"
        );
        assert!(matches!(
            store.recovery_mark(&prefix).unwrap(),
            Some(MasterRecoveryMark::Sealed(s)) if s.seq == 1
        ));
        assert_eq!(plan_prefix(&central, &source, &prefix).unwrap(), Vec::new());
    }

    // 2. Read-only `0o555` parent directory `/src/ro` on central containing regular
    //    file `/src/ro/a`, replaced by source `/src/ro/a/b/leaf.txt` (also `0o555`).
    {
        let base = tempfile::tempdir().unwrap();
        let central = base.path().join("central");
        let source = base.path().join("source");
        fs::create_dir_all(central.join("src/ro")).unwrap();
        fs::write(central.join("src/ro/a"), b"old-file-in-ro").unwrap();
        fs::set_permissions(central.join("src/ro"), fs::Permissions::from_mode(0o555)).unwrap();

        fs::create_dir_all(source.join("ro/a/b")).unwrap();
        fs::write(source.join("ro/a/b/leaf.txt"), b"nested-in-ro").unwrap();
        fs::set_permissions(source.join("ro/a/b"), fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(source.join("ro/a"), fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(source.join("ro"), fs::Permissions::from_mode(0o555)).unwrap();

        let store = mem_store();
        let prefix = p("/src");
        let outcome = restore_prefix(&store, &central, &source, &prefix).unwrap();
        assert_eq!(outcome.generation, 1);
        assert_eq!(
            fs::read(central.join("src/ro/a/b/leaf.txt")).unwrap(),
            b"nested-in-ro"
        );
        assert_eq!(
            fs::symlink_metadata(central.join("src/ro")).unwrap().mode() & 0o777,
            0o555
        );
        assert_eq!(
            fs::symlink_metadata(central.join("src/ro/a")).unwrap().mode() & 0o777,
            0o555
        );
        assert_eq!(
            fs::symlink_metadata(central.join("src/ro/a/b")).unwrap().mode() & 0o777,
            0o555
        );

        // Restore writable perms before tempdir cleanup.
        for dir in [
            source.join("ro"),
            source.join("ro/a"),
            source.join("ro/a/b"),
            central.join("src/ro"),
            central.join("src/ro/a"),
            central.join("src/ro/a/b"),
        ] {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
        }
    }

    // 3. Read-only `0o555` strict ancestor `/anc` ABOVE prefix `/anc/sub` must be
    //    widened during restore and restored back to `0o555` via pinned FD.
    {
        let base = tempfile::tempdir().unwrap();
        let central = base.path().join("central");
        let source = base.path().join("source");
        fs::create_dir_all(central.join("anc")).unwrap();
        fs::set_permissions(central.join("anc"), fs::Permissions::from_mode(0o555)).unwrap();

        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("file.txt"), b"under-ro-ancestor").unwrap();

        let store = mem_store();
        let prefix = p("/anc/sub");
        let outcome = restore_prefix(&store, &central, &source, &prefix).unwrap();
        assert_eq!(outcome.generation, 1);
        assert_eq!(
            fs::read(central.join("anc/sub/file.txt")).unwrap(),
            b"under-ro-ancestor"
        );
        assert_eq!(
            fs::symlink_metadata(central.join("anc")).unwrap().mode() & 0o777,
            0o555,
            "strict ancestor above prefix must be restored to its original 0o555 mode"
        );
        let _ = fs::set_permissions(central.join("anc"), fs::Permissions::from_mode(0o755));
    }
}

/// Round 32 Finding 5 (Medium, E2E):
/// Restoring 110 sibling directories (`d000`..`d109`, each containing
/// `file.txt`) exercises BOTH `DirSyncBatch`'s 16-FD cap AND `RestoreContext`'s
/// pre-staging `release_fd()` cap simultaneously, completing cleanly with all
/// 110 files restored and indexed and zero leaked file descriptors.
#[test]
fn restore_many_sibling_dirs_succeeds_with_bounded_fds() {
    use arborsync_core::CheckoutId;
    use arborsync_core::restore::{plan_prefix, restore_prefix};

    fn count_open_fds() -> Option<usize> {
        for dir in ["/dev/fd", "/proc/self/fd"] {
            if let Ok(entries) = fs::read_dir(dir) {
                return Some(entries.count());
            }
        }
        None
    }

    let base = tempfile::tempdir().unwrap();
    let central = base.path().join("central");
    let source = base.path().join("source");
    fs::create_dir_all(&central).unwrap();
    fs::create_dir_all(&source).unwrap();

    const COUNT: usize = 110;
    for i in 0..COUNT {
        let dir = source.join(format!("d{i:03}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("payload-{i:03}")).unwrap();
    }

    let store = mem_store();
    let prefix = p("/src");
    let fds_before = count_open_fds();

    let outcome = restore_prefix(&store, &central, &source, &prefix).unwrap();
    assert!(!outcome.already_matched);
    assert_eq!(outcome.generation, 1);

    let fds_after = count_open_fds();
    if let (Some(before), Some(after)) = (fds_before, fds_after) {
        assert!(
            after <= before + 16,
            "open FD count must remain bounded after restoring {COUNT} sibling dirs (before={before}, after={after})"
        );
    }

    let ck = CheckoutId::master();
    for i in 0..COUNT {
        let rel = format!("/src/d{i:03}/file.txt");
        let want = format!("payload-{i:03}");
        assert_eq!(
            fs::read(central.join(format!("src/d{i:03}/file.txt"))).unwrap(),
            want.as_bytes()
        );
        let meta = store
            .get_meta(&ck, &p(&rel))
            .unwrap()
            .expect("restored file must be indexed");
        assert_eq!(meta.content_hash(), hash_bytes(want.as_bytes()));
    }
    assert_eq!(plan_prefix(&central, &source, &prefix).unwrap(), Vec::new());
}

/// Round 32 Finding 6 (Structural, E2E):
/// Durable outbound `Delete` and `Rename` transfers settled through
/// `with_durable_settlement` properly requeue on scoped pre-commit errors (e.g.
/// `InvalidRename` while checkout root is detached), retire cleanly once the
/// root is restored (emitting fallback deletes/announces), and ignore duplicate
/// `TransferResult` deliveries without double-settling.
#[test]
fn settling_durable_transfer_rejects_duplicate_and_scoped_error_requeues() {
    use arborsync_core::hash::SubtreeRoot;

    // 1. Durable Rename + InvalidRename: detached checkout root triggers scoped
    //    error requeue; restoring root replays op_id; InvalidRename retires
    //    cleanly and a duplicate InvalidRename is a safe no-op.
    {
        let s = SyncSandbox::new();
        let store = mem_store();
        let local = s.add_checkout("dev-alice", "src");
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let ck = arborsync_core::CheckoutId::new("src");
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        let _ = a.seed_remote_file("src", "/src/a", b"rename-body");
        fs::rename(local.join("a"), local.join("b")).unwrap();
        let ren_msgs = a
            .note_local(
                "src",
                LocalEvent::Renamed {
                    from: p("/src/a"),
                    to: p("/src/b"),
                },
            )
            .unwrap();
        let (tid1, op_id) = ren_msgs
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::Rename {
                    transfer_id,
                    op_id: Some(op_id),
                    from,
                    to,
                    ..
                } if from == &p("/src/a") && to == &p("/src/b") => Some((*transfer_id, *op_id)),
                _ => None,
            })
            .expect("expected durable Rename(/src/a -> /src/b)");

        // Detach checkout root so InvalidRename's pre-commit `probe_presence` fails
        // inside `with_durable_settlement` and requeues the op.
        let saved = local.parent().unwrap().join("src_saved_inv_ren");
        fs::rename(&local, &saved).unwrap();
        fs::create_dir_all(&local).unwrap();

        let inv_err = a.handle(ProtocolMessage::transfer_failed(
            tid1,
            "src",
            p("/src/a"),
            TransferFailure::InvalidRename,
        ));
        assert!(
            inv_err.is_err(),
            "InvalidRename must fail and requeue when checkout root is detached, got {inv_err:?}"
        );
        assert_eq!(
            store.list_pending_outbound(&ck).unwrap().len(),
            1,
            "PendingRename must remain in PENDING_OUTBOUND after scoped settlement error"
        );

        // Restore checkout root and trigger RootAck -> exact same `op_id` replays.
        fs::remove_dir_all(&local).unwrap();
        fs::rename(&saved, &local).unwrap();
        let replayed =
            a.send_and_drain(root_ack("src", "/src", false, SubtreeRoot::from_bytes([0x77; 32])));
        let tid2 = replayed
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::Rename {
                    transfer_id,
                    op_id: Some(id),
                    from,
                    to,
                    ..
                } if *id == op_id && from == &p("/src/a") && to == &p("/src/b") => {
                    Some(*transfer_id)
                }
                _ => None,
            })
            .expect("expected Rename with original op_id to replay after requeue");

        // Now deliver InvalidRename on live checkout -> retires Rename and falls back
        // to Delete(/src/a) + FileAnnounce(/src/b) (after draining the hash job for /src/b).
        let fallback_msgs = a.send_and_drain(ProtocolMessage::transfer_failed(
            tid2,
            "src",
            p("/src/a"),
            TransferFailure::InvalidRename,
        ));
        assert!(
            fallback_msgs.iter().any(|m| matches!(
                m,
                ProtocolMessage::Delete { path, .. } if path == &p("/src/a")
            )),
            "InvalidRename retirement should emit fallback Delete(/src/a), got {fallback_msgs:?}"
        );
        assert!(
            fallback_msgs.iter().any(|m| matches!(
                m,
                ProtocolMessage::FileAnnounce { path, .. } if path == &p("/src/b")
            )),
            "InvalidRename retirement should emit fallback FileAnnounce(/src/b), got {fallback_msgs:?}"
        );

        // Delivering a duplicate InvalidRename for the same transfer_id must be a no-op.
        let dup_msgs = a.send(ProtocolMessage::transfer_failed(
            tid2,
            "src",
            p("/src/a"),
            TransferFailure::InvalidRename,
        ));
        assert!(
            dup_msgs.is_empty(),
            "duplicate TransferResult for settled Rename must be ignored, got {dup_msgs:?}"
        );
    }

    // 2. Durable Delete acceptance settles cleanly and ignores duplicate Accepted.
    {
        let s = SyncSandbox::new();
        let store = mem_store();
        let local = s.add_checkout("dev-alice", "src");
        let mut a = s.open_slave_with_store(
            "dev-alice",
            &[("src", "/src", &local)],
            store.clone(),
            MemoryContent::new(),
        );
        let ck = arborsync_core::CheckoutId::new("src");
        let _ = a.subscribe();
        let _ = a.send(ProtocolMessage::SubscribeAck {
            checkouts: Vec::new(),
        });
        let _ = a.finish_crawl().unwrap();

        let _ = a.seed_remote_file("src", "/src/d", b"delete-me");
        fs::remove_file(local.join("d")).unwrap();
        let del_msgs = a.note_local("src", LocalEvent::Removed(p("/src/d"))).unwrap();
        let tid = del_msgs
            .iter()
            .find_map(|m| match m {
                ProtocolMessage::Delete {
                    transfer_id,
                    op_id: Some(_),
                    path,
                    ..
                } if path == &p("/src/d") => Some(*transfer_id),
                _ => None,
            })
            .expect("expected durable Delete(/src/d)");

        let _ = a.send(ProtocolMessage::TransferResult(TransferResult {
            id: tid,
            checkout_id: "src".into(),
            path: p("/src/d"),
            outcome: TransferOutcome::Accepted(None),
        }));
        assert!(
            store.list_pending_outbound(&ck).unwrap().is_empty(),
            "accepted Delete must be removed from PENDING_OUTBOUND"
        );

        let dup = a.send(ProtocolMessage::TransferResult(TransferResult {
            id: tid,
            checkout_id: "src".into(),
            path: p("/src/d"),
            outcome: TransferOutcome::Accepted(None),
        }));
        assert!(
            dup.is_empty(),
            "duplicate Accepted for settled Delete must be ignored, got {dup:?}"
        );
    }
}

/// Round 33 Finding 1 (Critical, E2E):
/// When `central_root` does not exist at `RestoreSession::collect()` time,
/// `RestoreDestination::Missing` pins the deepest existing ancestor handle and
/// materializes the missing components via `mkdirat` + `openat(O_NOFOLLOW | O_DIRECTORY)`.
/// Substituting a symlink at `central_root` between `collect()` and `execute()`
/// must fail closed without touching the symlink target or sealing an epoch.
#[test]
fn missing_restore_destination_symlink_substitution_is_rejected() {
    use std::os::unix::fs::symlink;

    use arborsync_core::recovery::MasterRecoveryMark;
    use arborsync_core::restore::RestoreSession;
    use arborsync_core::storage::RedbStorage;

    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    let unrelated = tmp.path().join("unrelated");
    let central = tmp.path().join("central");

    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("hello.txt"), b"from-source").unwrap();
    fs::create_dir_all(&unrelated).unwrap();
    fs::write(unrelated.join("victim.txt"), b"KEEP_ME").unwrap();

    let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();
    let prefix = p("/src");
    let session = RestoreSession::collect(&central, &source, &prefix).unwrap();

    // Substitute a symlink pointing to an unrelated directory at the missing
    // `central` path before `execute()` runs.
    symlink(&unrelated, &central).unwrap();

    let err = session
        .execute(&store)
        .expect_err("symlink substitution at missing restore destination must fail closed");
    assert!(
        matches!(
            err,
            arborsync_core::restore::RestoreError::Io { ref source, .. }
                if source.kind() == std::io::ErrorKind::AlreadyExists
        ),
        "expected AlreadyExists error from mkdirat, got {err:?}"
    );
    assert_eq!(
        fs::read(unrelated.join("victim.txt")).unwrap(),
        b"KEEP_ME",
        "unrelated symlink target must remain untouched"
    );
    assert!(
        !unrelated.join("src").exists(),
        "restore must never create /src inside symlink target"
    );
    assert!(
        !matches!(
            store.recovery_mark(&prefix).unwrap(),
            Some(MasterRecoveryMark::Sealed(_))
        ),
        "failed restore must never seal a recovery epoch"
    );
    assert!(
        store.recovery_mark(&prefix).unwrap().is_none(),
        "failed destination materialization must not even allocate Replacing"
    );
}

/// Round 33 Finding 2 (High, E2E):
/// `VerifiedDestinationManifest::verify` re-hashes and checks every installed
/// AND retained destination entry (and rejects newly appeared extra entries)
/// before `commit_manifest` or epoch sealing — including on the `already_matched`
/// fast path.
#[test]
fn restore_refuses_to_seal_when_retained_destination_file_mutated_or_extra_file_appeared() {
    use std::os::unix::fs::PermissionsExt;

    use arborsync_core::recovery::MasterRecoveryMark;
    use arborsync_core::restore::{RestoreSession, restore_prefix};
    use arborsync_core::storage::RedbStorage;

    let fixed_time = filetime::FileTime::from_unix_time(1_700_000_000, 0);
    let prefix = p("/src");

    // Variant A: Retained destination file mutated between collect() and execute().
    {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(central.join("src/same.txt"), b"v1").unwrap();
        fs::write(source.join("same.txt"), b"v1").unwrap();
        for f in [central.join("src/same.txt"), source.join("same.txt")] {
            fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
            filetime::set_file_mtime(&f, fixed_time).unwrap();
        }
        for d in [central.join("src"), source.clone()] {
            fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
            filetime::set_file_mtime(&d, fixed_time).unwrap();
        }

        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();
        let session = RestoreSession::collect(&central, &source, &prefix).unwrap();

        // Mutate retained file after collect() and before execute().
        fs::write(central.join("src/same.txt"), b"different-longer-bytes").unwrap();

        let err = session
            .execute(&store)
            .expect_err("mutated retained file must fail verification before sealing");
        let _ = err;
        assert!(
            !matches!(
                store.recovery_mark(&prefix).unwrap(),
                Some(MasterRecoveryMark::Sealed(_))
            ),
            "restore must NEVER seal an epoch when a retained destination file diverged"
        );
    }

    // Variant B: `already_matched` fast path when retained destination file is mutated after collect().
    {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(&central).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("same.txt"), b"v1").unwrap();

        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();
        let first = restore_prefix(&store, &central, &source, &prefix).unwrap();
        assert_eq!(first.generation, 1);
        assert!(!first.already_matched);

        let session = RestoreSession::collect(&central, &source, &prefix).unwrap();
        fs::write(central.join("src/same.txt"), b"corrupted-after-seal").unwrap();

        let err = session
            .execute(&store)
            .expect_err("already_matched fast path must verify destination and fail closed");
        let _ = err;
    }

    // Variant C: Extra unexpected file appeared in destination between collect() and execute().
    {
        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(central.join("src/same.txt"), b"v1").unwrap();
        fs::write(source.join("same.txt"), b"v1").unwrap();
        for f in [central.join("src/same.txt"), source.join("same.txt")] {
            fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
            filetime::set_file_mtime(&f, fixed_time).unwrap();
        }
        for d in [central.join("src"), source.clone()] {
            fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
            filetime::set_file_mtime(&d, fixed_time).unwrap();
        }

        let store = RedbStorage::open(&tmp.path().join("index.redb")).unwrap();
        let session = RestoreSession::collect(&central, &source, &prefix).unwrap();

        fs::write(central.join("src/intruder.txt"), b"surprise").unwrap();

        let err = session
            .execute(&store)
            .expect_err("unexpected extra file in destination must fail verification before sealing");
        let _ = err;
        assert!(
            !matches!(
                store.recovery_mark(&prefix).unwrap(),
                Some(MasterRecoveryMark::Sealed(_))
            ),
            "restore must NEVER seal an epoch when an unexpected file appeared in destination"
        );
    }
}

/// Round 33 Finding 3 (High, E2E):
/// Dropping an abandoned `ApplyBulkOutcome` cleans up its temp staging file
/// strictly via inode-verified `unlinkat` on the pinned `.arborsync-tmp` fd,
/// so if the staging slot was replaced by an unrelated file, dropping the
/// outcome NEVER deletes the replacement file.
#[test]
fn dropping_abandoned_bulk_outcome_does_not_delete_replaced_staging_file() {
    use std::io::Write;

    use arborsync_core::transfer::ApplyBulkPlan;

    let s = SyncSandbox::new();
    let mut a = alice_slave(&s, MemoryContent::new());
    let payload = vec![0x5Au8; 128 * 1024];

    let req = a.send(announce(
        "src",
        "/src/abandoned.bin",
        file_meta(&payload),
        None,
    ));
    let tid = match &req[..] {
        [ProtocolMessage::SignatureRequest { transfer_id, .. }] => *transfer_id,
        other => panic!("expected SignatureRequest, got {other:?}"),
    };
    let job = match a
        .prepare_apply_bulk(whole_header_id(tid, "src", "/src/abandoned.bin", &payload))
        .unwrap()
    {
        ApplyBulkPlan::Reconstruct(job) => job,
        ApplyBulkPlan::Done(reply) => panic!("expected Reconstruct job, got {reply:?}"),
    };
    let mut stage = job.open_stage().unwrap();
    let stage_path = stage.path().to_path_buf();
    stage.write_all(&payload).unwrap();
    let outcome = job.complete_whole(stage);

    // Move the verified staging file aside and place an unrelated replacement
    // file at the exact same pathname.
    let moved_aside = stage_path.with_extension("moved_aside");
    fs::rename(&stage_path, &moved_aside).unwrap();
    fs::write(&stage_path, b"DO_NOT_DELETE").unwrap();

    // Abandon the bulk outcome without installing it.
    drop(outcome);

    assert!(
        stage_path.exists(),
        "dropping abandoned ApplyBulkOutcome must NOT unlink a foreign replacement file at stage_path"
    );
    assert_eq!(
        fs::read(&stage_path).unwrap(),
        b"DO_NOT_DELETE",
        "foreign replacement file at stage_path must remain intact"
    );
}

/// Round 33 Finding 4 (Medium, E2E):
/// Depth-first per-directory scoped `WidenGuard`s plus shared bounded staged
/// and dir-sync FD caps allow restoring 110 existing read-only (`0o555`)
/// sibling directories cleanly under a 64-descriptor soft `RLIMIT_NOFILE` cap.
#[test]
fn restore_110_readonly_sibling_dirs_succeeds_under_64_fd_soft_limit() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    const CHILD_ENV: &str = "ARBORSYNC_TEST_RLIMIT_64";
    const SIBLING_COUNT: usize = 110;

    if std::env::var_os(CHILD_ENV).is_some() {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) },
            0,
            "getrlimit(RLIMIT_NOFILE) failed"
        );
        assert!(
            rlim.rlim_cur <= 64,
            "expected child soft RLIMIT_NOFILE <= 64, got {}",
            rlim.rlim_cur
        );

        let tmp = tempfile::tempdir().unwrap();
        let central = tmp.path().join("central");
        let source = tmp.path().join("source");
        fs::create_dir_all(central.join("src")).unwrap();
        fs::create_dir_all(&source).unwrap();

        for i in 0..SIBLING_COUNT {
            let name = format!("d{i:03}");
            let c_dir = central.join("src").join(&name);
            let s_dir = source.join(&name);
            fs::create_dir_all(&c_dir).unwrap();
            fs::create_dir_all(&s_dir).unwrap();
            fs::write(c_dir.join("f.txt"), format!("old-{i:03}")).unwrap();
            fs::write(s_dir.join("f.txt"), format!("new-{i:03}")).unwrap();
            fs::set_permissions(&c_dir, fs::Permissions::from_mode(0o555)).unwrap();
            fs::set_permissions(&s_dir, fs::Permissions::from_mode(0o555)).unwrap();
        }

        let store = arborsync_core::storage::RedbStorage::open(&tmp.path().join("index.redb"))
            .unwrap();
        let outcome =
            arborsync_core::restore::restore_prefix(&store, &central, &source, &p("/src"))
                .unwrap();
        assert_eq!(outcome.generation, 1);
        assert!(!outcome.already_matched);
        assert!(
            outcome.replaced >= SIBLING_COUNT as u64,
            "expected at least {SIBLING_COUNT} replacements, got {outcome:?}"
        );

        for i in 0..SIBLING_COUNT {
            let name = format!("d{i:03}");
            let c_dir = central.join("src").join(&name);
            assert_eq!(
                fs::symlink_metadata(&c_dir).unwrap().permissions().mode() & 0o777,
                0o555,
                "{name} must keep 0o555 permissions after restore"
            );
            assert_eq!(
                fs::read_to_string(c_dir.join("f.txt")).unwrap(),
                format!("new-{i:03}"),
                "{name}/f.txt must contain restored bytes"
            );
        }

        // Restore writable permissions so tempdir cleanup succeeds cleanly on non-root.
        for i in 0..SIBLING_COUNT {
            let name = format!("d{i:03}");
            let _ = fs::set_permissions(
                central.join("src").join(&name),
                fs::Permissions::from_mode(0o755),
            );
            let _ = fs::set_permissions(source.join(&name), fs::Permissions::from_mode(0o755));
        }
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let mut cmd = Command::new(exe);
    cmd.args([
        "--exact",
        "restore_110_readonly_sibling_dirs_succeeds_under_64_fd_soft_limit",
        "--test-threads=1",
        "--nocapture",
    ])
    .env(CHILD_ENV, "1");
    unsafe {
        cmd.pre_exec(|| {
            let mut rlim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            rlim.rlim_cur = rlim.rlim_max.min(64);
            if libc::setrlimit(libc::RLIMIT_NOFILE, &rlim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = cmd.output().unwrap();
    assert!(
        output.status.success(),
        "64-FD child restore test failed (status={:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

