use std::fs;

use arborsync_core::{
    merkle::file_node, meta::hash_bytes, path::conflict_sidecar_path, test_support::*,
};

const P: &str = "/src/x";

#[test]
fn remote_create_preserves_a_racing_central_create() {
    let s = SyncSandbox::new();
    let mut m = two_slave_master(&s, MemoryContent::new());
    m.sub_alice();
    m.expect_sig_req(ALICE, announce("src", P, file_meta(b"incoming"), None));
    let f = s.central_root().join("src/x");
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(&f, b"local").unwrap();
    let r = m
        .apply_bulk(ALICE, whole_header("src", P, b"incoming"), b"incoming")
        .unwrap();
    assert!(matches!(
        r,
        arborsync_core::master::Reply::Send(arborsync_core::protocol::ProtocolMessage::CasReject {
            path,
            current: Some(cur),
            ..
        }) if path == p(P) && cur.content_hash() == hash_bytes(b"local")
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
        arborsync_core::master::Reply::Send(arborsync_core::protocol::ProtocolMessage::CasReject {
            path,
            ..
        }) if path == p(P)
    ));
    assert_eq!(fs::read(&f).unwrap(), b"local");
}
