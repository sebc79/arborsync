use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use arborsync_core::hash::ContentHash;
use arborsync_core::meta::{
    EntryKind, collect_for_rescan, collect_from_path, hash_bytes, hash_file,
};
use arborsync_core::path::{CanonicalPath, HostPath};
use arborsync_core::test_support::TempTree;

fn hp(root: &Path, rel: &str) -> HostPath {
    HostPath::resolve(root, &CanonicalPath::parse(rel).unwrap()).unwrap()
}

#[test]
fn hash_file_does_not_follow_a_symlink() {
    let tree = TempTree::new();
    let target = tree.builder().file("target.bin", b"secret-bytes");
    let link = hp(tree.path(), "/alias");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    match hash_file(&link) {
        Ok(hash) => panic!(
            "followed the symlink and hashed the target ({hash:?} == {:?})",
            hash_bytes(b"secret-bytes")
        ),
        Err(err) => assert_ne!(
            err.kind(),
            std::io::ErrorKind::NotFound,
            "the symlink path exists"
        ),
    }
    let row = collect_from_path(&link).unwrap().unwrap();
    let target_bytes = std::fs::read_link(&link).unwrap();
    assert_eq!(row.kind(), EntryKind::Symlink);
    assert_eq!(
        row.content_hash(),
        hash_bytes(target_bytes.as_os_str().as_bytes())
    );
}

#[test]
fn collect_skips_fifo_and_unreadable_file() {
    let tree = TempTree::new();
    let fifo = hp(tree.path(), "/pipe");
    assert!(
        Command::new("mkfifo")
            .arg(fifo.as_path())
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(collect_from_path(&fifo).unwrap(), None);
    assert_eq!(collect_for_rescan(&fifo, None).unwrap(), None);

    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping unreadable-dir check under root (geteuid() == 0)");
        return;
    }

    let gated = tree.builder().mkdir("gated");
    let nested = gated.join("file");
    std::fs::write(&nested, b"hidden").unwrap();
    std::fs::set_permissions(&gated, std::fs::Permissions::from_mode(0o000)).unwrap();
    let nested_hp = hp(tree.path(), "/gated/file");
    assert_eq!(collect_from_path(&nested_hp).unwrap(), None);
    assert_eq!(collect_for_rescan(&nested_hp, None).unwrap(), None);
    std::fs::set_permissions(&gated, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn collect_for_rescan_reuses_hash_when_only_mode_changes() {
    let tree = TempTree::new();
    tree.builder().file("note.txt", b"same");
    let path = hp(tree.path(), "/note.txt");
    let first = collect_from_path(&path).unwrap().unwrap();
    tree.builder().set_mode("note.txt", first.mode() | 0o111);
    tree.builder().set_mtime_ns("note.txt", first.mtime_ns());
    let second = collect_for_rescan(&path, Some(&first)).unwrap().unwrap();
    assert_eq!(second.content_hash(), first.content_hash());
    assert_eq!(second.size(), first.size());
    assert_eq!(second.mtime_ns(), first.mtime_ns());
    assert_ne!(second.mode(), first.mode());
}

#[test]
fn collect_for_rescan_reuses_hash_when_bytes_change_but_size_and_mtime_match() {
    let tree = TempTree::new();
    tree.builder().file("note.txt", b"same");
    let path = hp(tree.path(), "/note.txt");
    let first = collect_from_path(&path).unwrap().unwrap();
    std::fs::write(&path, b"diff").unwrap();
    tree.builder().set_mtime_ns("note.txt", first.mtime_ns());
    let second = collect_for_rescan(&path, Some(&first)).unwrap().unwrap();
    assert_eq!(second.content_hash(), first.content_hash());
    assert_ne!(
        second.content_hash(),
        collect_from_path(&path).unwrap().unwrap().content_hash()
    );
}

#[test]
fn collect_for_rescan_hashes_when_kind_changes_at_the_same_size_and_mtime() {
    let tree = TempTree::new();
    tree.builder().file("empty", b"");
    let path = hp(tree.path(), "/empty");
    let first = collect_from_path(&path).unwrap().unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    tree.builder().set_mtime_ns("empty", first.mtime_ns());
    let second = collect_for_rescan(&path, Some(&first)).unwrap().unwrap();
    assert_eq!(second.kind(), EntryKind::Dir);
    assert_eq!(second.content_hash(), ContentHash::ZERO);
    assert_ne!(second.content_hash(), first.content_hash());
}

#[test]
fn hash_file_on_fifo_fails_without_blocking() {
    let tree = TempTree::new();
    let fifo = hp(tree.path(), "/pipe");
    assert!(
        Command::new("mkfifo")
            .arg(fifo.as_path())
            .status()
            .unwrap()
            .success()
    );
    let err = hash_file(&fifo).expect_err("hash_file must reject FIFO without blocking");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn collect_canonicalizes_symlink_mode_to_0120777() {
    let tree = TempTree::new();
    let link = hp(tree.path(), "/sym");
    std::os::unix::fs::symlink("target", &link).unwrap();
    let row = collect_from_path(&link).unwrap().unwrap();
    assert_eq!(row.kind(), EntryKind::Symlink);
    assert_eq!(row.mode(), 0o120777);
}
