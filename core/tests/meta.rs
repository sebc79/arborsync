use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use arborsync_core::meta::{EntryKind, collect_from_path, hash_bytes, hash_file};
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
    std::fs::set_permissions(&gated, std::fs::Permissions::from_mode(0o755)).unwrap();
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
