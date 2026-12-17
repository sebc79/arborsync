use arborsync_core::hash::ContentHash;
use arborsync_core::merkle::{DirChild, dir_node, empty_dir_node, file_node};
use arborsync_core::meta::FileMetadata;
use arborsync_core::rules::{
    LocalReconcileState, TreeAuthority, WalkAction, decide_child, decide_under,
};
use arborsync_core::test_support::name;

const MTIME: i64 = 1_700_000_000_000;

fn node(byte: u8) -> arborsync_core::hash::FileNode {
    file_node(&FileMetadata::file(
        3,
        MTIME,
        0o100644,
        ContentHash::from_bytes([byte; 32]),
    ))
}

fn file(label: &str, byte: u8) -> DirChild {
    DirChild::File {
        name: name(label),
        node: node(byte),
    }
}

fn symlink(label: &str, byte: u8) -> DirChild {
    DirChild::Symlink {
        name: name(label),
        node: node(byte),
    }
}

fn directory(label: &str, filled: bool) -> DirChild {
    let child = file("inner", 7);
    DirChild::Directory {
        name: name(label),
        node: if filled {
            dir_node(&[child])
        } else {
            empty_dir_node()
        },
    }
}

#[test]
fn decide_child_equal_hashes_is_matched() {
    let same = file("hello.txt", 1);
    assert_eq!(
        decide_child(
            Some(&same),
            Some(&same),
            None,
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::Matched
    );
}

#[test]
fn decide_child_both_dirs_different_hashes_is_recurse() {
    let empty = directory("src", false);
    let filled = directory("src", true);
    assert_eq!(
        decide_child(Some(&empty), Some(&filled), None, LocalReconcileState::Absent),
        WalkAction::Recurse
    );
}

#[test]
fn decide_child_master_only_file_is_pull() {
    let master = file("hello.txt", 2);
    assert_eq!(
        decide_child(None, Some(&master), None, LocalReconcileState::Absent),
        WalkAction::Pull
    );
}

#[test]
fn decide_child_slave_only_without_last_synced_is_announce_create() {
    let local = file("hello.txt", 1);
    assert_eq!(
        decide_child(
            Some(&local),
            None,
            None,
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::AnnounceCreate
    );
}

#[test]
fn decide_child_slave_only_local_equals_last_synced_is_announce_create() {
    let local = file("hello.txt", 1);
    assert_eq!(
        decide_child(
            Some(&local),
            None,
            Some(node(1)),
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::AnnounceCreate
    );
}

#[test]
fn decide_child_slave_only_dir_local_equals_last_synced_is_announce_create() {
    let local = directory("nested", false);
    assert_eq!(
        decide_child(
            Some(&local),
            None,
            Some(node(1)),
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::AnnounceCreate
    );
}

#[test]
fn decide_child_slave_only_local_differs_from_last_synced_is_announce_cas() {
    let local = file("hello.txt", 1);
    assert_eq!(
        decide_child(
            Some(&local),
            None,
            Some(node(9)),
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::AnnounceCas
    );
}

#[test]
fn decide_child_both_files_differ_local_equals_last_synced_is_pull() {
    let local = file("hello.txt", 1);
    let master = file("hello.txt", 2);
    assert_eq!(
        decide_child(
            Some(&local),
            Some(&master),
            Some(node(1)),
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::Pull
    );
}

#[test]
fn decide_child_both_files_differ_master_equals_last_synced_is_announce_cas() {
    let local = file("hello.txt", 1);
    let master = file("hello.txt", 2);
    assert_eq!(
        decide_child(
            Some(&local),
            Some(&master),
            Some(node(2)),
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::AnnounceCas
    );
}

#[test]
fn decide_child_both_files_differ_both_differ_from_last_synced_is_announce_cas() {
    let local = file("hello.txt", 1);
    let master = file("hello.txt", 2);
    assert_eq!(
        decide_child(
            Some(&local),
            Some(&master),
            Some(node(3)),
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::AnnounceCas
    );
}

#[test]
fn decide_child_kind_change_local_equals_last_synced_is_pull() {
    let local = file("hello.txt", 1);
    let as_dir = directory("hello.txt", false);
    assert_eq!(
        decide_child(
            Some(&local),
            Some(&as_dir),
            Some(node(1)),
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::Pull
    );
}

#[test]
fn decide_child_last_synced_none_both_files_differ_is_announce_cas() {
    let local = file("hello.txt", 1);
    let master = file("hello.txt", 2);
    assert_eq!(
        decide_child(
            Some(&local),
            Some(&master),
            None,
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::AnnounceCas
    );
}

#[test]
fn decide_child_both_none_is_matched() {
    assert_eq!(
        decide_child(None, None, None, LocalReconcileState::Absent),
        WalkAction::Matched
    );
}

#[test]
fn decide_under_steady_slave_only_is_announce_create() {
    let local = file("hello.txt", 1);
    assert_eq!(
        decide_under(
            TreeAuthority::Steady,
            Some(&local),
            None,
            Some(node(1)),
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::AnnounceCreate
    );
}

#[test]
fn decide_under_restore_slave_only_is_drop_local() {
    let local = file("hello.txt", 1);
    assert_eq!(
        decide_under(
            TreeAuthority::Restore,
            Some(&local),
            None,
            Some(node(1)),
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::DropLocal
    );
}

#[test]
fn decide_under_restore_both_differ_and_local_is_not_last_synced_is_pull() {
    let local = file("hello.txt", 1);
    let master = file("hello.txt", 2);
    assert_eq!(
        decide_under(
            TreeAuthority::Restore,
            Some(&local),
            Some(&master),
            Some(node(3)),
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::Pull
    );
}

#[test]
fn decide_child_equal_symlink_hashes_is_matched() {
    let link = symlink("link", 1);
    assert_eq!(
        decide_child(
            Some(&link),
            Some(&link),
            None,
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::Matched
    );
}

#[test]
fn decide_child_kind_change_without_last_synced_is_announce_cas() {
    let local_file = file("item", 1);
    let master_dir = directory("item", false);
    assert_eq!(
        decide_child(
            Some(&local_file),
            Some(&master_dir),
            None,
            LocalReconcileState::Present(node(1))
        ),
        WalkAction::AnnounceCas
    );
    let local_dir = directory("item", true);
    let master_file = file("item", 2);
    assert_eq!(
        decide_child(
            Some(&local_dir),
            Some(&master_file),
            None,
            LocalReconcileState::Absent
        ),
        WalkAction::AnnounceCas
    );
}

#[test]
fn decide_under_pending_delete_and_rename_replay_under_steady_only() {
    let master_file = file("gone.txt", 2);
    let master_dir = directory("gone_dir", true);

    for master in [&master_file, &master_dir] {
        for pending in [
            LocalReconcileState::PendingDelete,
            LocalReconcileState::PendingRename,
        ] {
            // Steady must replay pending outbound op instead of pulling central back.
            assert_eq!(
                decide_under(TreeAuthority::Steady, None, Some(master), Some(node(2)), pending),
                WalkAction::ReplayPending
            );
            assert_eq!(
                decide_child(None, Some(master), Some(node(2)), pending),
                WalkAction::ReplayPending
            );

            // Restore must ALWAYS pull from central even if a stale pending op exists.
            assert_eq!(
                decide_under(TreeAuthority::Restore, None, Some(master), Some(node(2)), pending),
                WalkAction::Pull
            );

            // PushSource must ALWAYS authoritatively delete master-only entries.
            assert_eq!(
                decide_under(
                    TreeAuthority::PushSource,
                    None,
                    Some(master),
                    Some(node(2)),
                    pending
                ),
                WalkAction::AuthoritativeDelete
            );
        }
    }
}
