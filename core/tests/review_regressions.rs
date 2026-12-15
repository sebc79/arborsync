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
