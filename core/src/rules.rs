//! Pure, total, deterministic protocol decision rules shared directly by
//! production [`crate::master::Master`] and [`crate::slave::Slave`].
//!
//! This module intentionally performs **zero I/O** (no filesystem, `redb`,
//! `tokio`, wall-clock `Instant`, or locks). Every core branching decision in
//! the ArborSync protocol lives here as a small, Lean-4-translatable function
//! executed directly by both `arborsync master` and `arborsync slave`.

use crate::hash::{ContentHash, FileNode, SubtreeRoot};
use crate::merkle::{empty_dir_node, file_node};
use crate::meta::{EntryKind, FileMetadata};
use crate::path::CanonicalPath;

// ---------------------------------------------------------------------------
// 1. Master compare-and-swap (CAS) decision
// ---------------------------------------------------------------------------

/// Result of the master's pure three-way content/metadata merge CAS check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasMergeDecision {
    /// Accept with the merged metadata. `needs_content` is `true` when `merged`
    /// has different content or kind than `current`, so master must fetch the
    /// new bytes (for regular files and symlinks).
    Accept {
        merged: FileMetadata,
        needs_content: bool,
    },
    /// True conflict (both sides changed content, kind mismatch, or
    /// create/delete conflict).
    Reject { current: Option<FileMetadata> },
}

/// Pure three-way CAS merge executed by master on `Commit` when `base_seq != live_seq`.
///
/// Treats **content** (`size` + `content_hash`), **mode**, and **mtime** as
/// separate three-way merge fields against `base`:
/// - When `live == base` (master changed and reverted to `base`), the three-way
///   merge yields the slave's `new` value cleanly.
/// - If master only changed metadata (`mode`/`mtime`) while slave changed
///   content, slave's content wins and master's changed metadata is preserved.
/// - If slave only changed metadata while master changed content, master's
///   content is kept and slave's changed metadata is merged in.
/// - Rejects when both sides changed content (to different values), changed
///   kind, or collided on create/delete.
pub fn merge_cas(
    base: Option<&FileMetadata>,
    current: Option<&FileMetadata>,
    new: &FileMetadata,
) -> CasMergeDecision {
    let reject = || CasMergeDecision::Reject {
        current: current.cloned(),
    };
    let (Some(base), Some(live)) = (base, current) else {
        return reject();
    };
    if live.kind() != base.kind() || new.kind() != base.kind() {
        return reject();
    }
    match live.kind() {
        EntryKind::Dir => {
            if live.mode() == base.mode() {
                CasMergeDecision::Accept {
                    merged: new.clone(),
                    needs_content: false,
                }
            } else if new.mode() == base.mode() || live.mode() == new.mode() {
                CasMergeDecision::Accept {
                    merged: live.clone(),
                    needs_content: false,
                }
            } else {
                reject()
            }
        }
        EntryKind::File | EntryKind::Symlink => {
            let master_content_changed = live.content() != base.content();
            let slave_content_changed = new.content() != base.content();
            if master_content_changed && slave_content_changed && live.content() != new.content() {
                return reject();
            }
            let (merged_size, merged_hash, needs_content) =
                if slave_content_changed && !master_content_changed {
                    (new.size(), new.content_hash(), true)
                } else {
                    (live.size(), live.content_hash(), false)
                };
            let master_mode_changed = live.mode() != base.mode();
            let slave_mode_changed = new.mode() != base.mode();
            let merged_mode = if slave_mode_changed && !master_mode_changed {
                new.mode()
            } else {
                live.mode()
            };
            let master_mtime_changed = live.mtime_ns() != base.mtime_ns();
            let slave_mtime_changed = new.mtime_ns() != base.mtime_ns();
            let merged_mtime = if slave_content_changed && !master_content_changed {
                new.mtime_ns()
            } else if master_content_changed && !slave_content_changed {
                live.mtime_ns()
            } else if slave_mtime_changed && !master_mtime_changed {
                new.mtime_ns()
            } else {
                live.mtime_ns()
            };
            let merged = match live.kind() {
                EntryKind::File => {
                    FileMetadata::file(merged_size, merged_mtime, merged_mode, merged_hash)
                }
                EntryKind::Symlink => FileMetadata::symlink(
                    merged_size,
                    merged_mtime,
                    crate::meta::SYMLINK_MODE,
                    merged_hash,
                ),
                EntryKind::Dir => unreachable!(),
            };
            CasMergeDecision::Accept {
                merged,
                needs_content,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Slave inbound conflict & apply decisions
// ---------------------------------------------------------------------------

/// Slave action on applying a remote `ChangeKind::Present` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaAction {
    Apply,
    NoopRefresh,
    SidecarThenApply,
    ApplyMetaOnly,
    /// Master only changed metadata from `last_synced` while the slave has
    /// unsynced local content edits. Keep local content and commit so master
    /// can three-way merge content + metadata without conflict.
    DeferToLocalContent,
}

/// Slave action on applying a remote `ChangeKind::Deleted` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteAction {
    AlreadyGone,
    Remove,
    SidecarThenRemove,
}

/// Decide how a slave handles an inbound present entry given its live local
/// metadata and effective `basis`.
pub fn decide_incoming(
    local: Option<&FileMetadata>,
    basis: Option<FileNode>,
    new: &FileMetadata,
) -> ReplicaAction {
    decide_incoming_with_base(local, basis, None, new, false)
}

/// Decide how a slave handles an inbound `FileAnnounce`, additionally checking
/// `last_synced_meta` so a metadata-only master update does not clobber
/// unsynced local content edits under steady authority.
pub fn decide_incoming_with_base(
    local: Option<&FileMetadata>,
    basis: Option<FileNode>,
    last_synced_meta: Option<&FileMetadata>,
    new: &FileMetadata,
    allow_defer: bool,
) -> ReplicaAction {
    let Some(local) = local else {
        return ReplicaAction::Apply;
    };
    let live = file_node(local);
    if live == file_node(new) {
        return ReplicaAction::NoopRefresh;
    }
    if local.kind() == new.kind() && local.content() == new.content() {
        return ReplicaAction::ApplyMetaOnly;
    }
    if basis == Some(live) {
        return ReplicaAction::Apply;
    }
    if allow_defer {
        if let Some(base) = last_synced_meta {
            if base.kind() == new.kind()
                && base.kind() == local.kind()
                && new.content() == base.content()
                && local.content() != base.content()
            {
                return ReplicaAction::DeferToLocalContent;
            }
        }
    }
    ReplicaAction::SidecarThenApply
}

/// Decide how a slave handles an inbound master-won `Delete`.
pub fn decide_master_won_delete(
    local: Option<&FileMetadata>,
    basis: FileNode,
    last_synced: Option<FileNode>,
    last_content: Option<ContentHash>,
) -> DeleteAction {
    let Some(local) = local else {
        return DeleteAction::AlreadyGone;
    };
    let live = file_node(local);
    if live == basis || last_synced == Some(live) || local.is_dir() {
        return DeleteAction::Remove;
    }
    if last_content == Some(local.content_hash()) {
        return DeleteAction::Remove;
    }
    DeleteAction::SidecarThenRemove
}

// ---------------------------------------------------------------------------
// 3. Checkout root comparison
// ---------------------------------------------------------------------------

/// Compare a checkout's reported subtree root against master's.
///
/// For paths strictly below `central`, absence (`None`) and an empty directory
/// (`Some(empty_dir_node)`) are distinct so a deleted empty subdirectory cannot
/// silently pass convergence. For `path == central` (a checkout's own root,
/// which always exists on disk on the slave), an empty checkout root matches an
/// absent central prefix.
pub fn roots_match_for_checkout(
    central: &CanonicalPath,
    path: &CanonicalPath,
    reported_root: Option<SubtreeRoot>,
    master_root: Option<SubtreeRoot>,
) -> bool {
    if reported_root == master_root {
        return true;
    }
    if path == central && path.as_str() != "/" {
        let empty = Some(SubtreeRoot::from(empty_dir_node()));
        return (reported_root == empty && master_root.is_none())
            || (reported_root.is_none() && master_root == empty);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(raw: &str) -> CanonicalPath {
        CanonicalPath::parse(raw).expect("valid canonical path")
    }

    #[test]
    fn roots_match_for_checkout_distinguishes_subpath_empty_vs_absent() {
        let empty = Some(SubtreeRoot::from(empty_dir_node()));
        assert!(roots_match_for_checkout(&p("/src"), &p("/src"), empty, None));
        assert!(roots_match_for_checkout(&p("/src"), &p("/src"), None, empty));
        assert!(!roots_match_for_checkout(
            &p("/src"),
            &p("/src/empty_sub"),
            empty,
            None
        ));
        assert!(!roots_match_for_checkout(&p("/"), &p("/"), empty, None));
        assert!(roots_match_for_checkout(&p("/"), &p("/"), empty, empty));
    }

    #[test]
    fn dir_file_node_ignores_mtime_but_tracks_mode() {
        let d1 = FileMetadata::directory(100, 0o040755);
        let d2 = FileMetadata::directory(200, 0o040755);
        let d3 = FileMetadata::directory(200, 0o040700);
        assert_eq!(d1, d2);
        assert_eq!(file_node(&d1), file_node(&d2));
        assert_ne!(d1, d3);
        assert_ne!(file_node(&d1), file_node(&d3));
    }

    #[test]
    fn merge_cas_merges_content_and_metadata_independently_including_live_eq_base() {
        let h1 = ContentHash::from_bytes([1; 32]);
        let h2 = ContentHash::from_bytes([2; 32]);
        let h3 = ContentHash::from_bytes([3; 32]);
        let base = FileMetadata::file(2, 100, 0o100644, h1);

        // 0. Master reverted to base (live == base despite seq mismatch) -> 3-way merge yields new.
        let slave_edit = FileMetadata::file(11, 200, 0o100644, h2);
        assert_eq!(
            merge_cas(Some(&base), Some(&base), &slave_edit),
            CasMergeDecision::Accept {
                merged: slave_edit.clone(),
                needs_content: true,
            }
        );
        let slave_meta_only = base.clone().with_mode(0o100755).with_mtime(250);
        assert_eq!(
            merge_cas(Some(&base), Some(&base), &slave_meta_only),
            CasMergeDecision::Accept {
                merged: slave_meta_only,
                needs_content: false,
            }
        );
        let dir_base = FileMetadata::directory(100, 0o040755);
        let dir_chmod = FileMetadata::directory(200, 0o040700);
        assert_eq!(
            merge_cas(Some(&dir_base), Some(&dir_base), &dir_chmod),
            CasMergeDecision::Accept {
                merged: dir_chmod,
                needs_content: false,
            }
        );

        // 1. Master chmod + slave content edit -> slave content + master mode + slave mtime.
        let master_chmod = base.clone().with_mode(0o100600);
        assert_eq!(
            merge_cas(Some(&base), Some(&master_chmod), &slave_edit),
            CasMergeDecision::Accept {
                merged: FileMetadata::file(11, 200, 0o100600, h2),
                needs_content: true,
            }
        );

        // 2. Master touch + slave content edit -> slave content + slave mtime.
        let master_touch = base.clone().with_mtime(999_999);
        assert_eq!(
            merge_cas(Some(&base), Some(&master_touch), &slave_edit),
            CasMergeDecision::Accept {
                merged: FileMetadata::file(11, 200, 0o100644, h2),
                needs_content: true,
            }
        );

        // 3. Master content edit + slave chmod -> master content + slave mode (no bulk needed).
        let master_edit = FileMetadata::file(5, 300, 0o100644, h3);
        let slave_chmod = base.clone().with_mode(0o100755);
        assert_eq!(
            merge_cas(Some(&base), Some(&master_edit), &slave_chmod),
            CasMergeDecision::Accept {
                merged: FileMetadata::file(5, 300, 0o100755, h3),
                needs_content: false,
            }
        );

        // 4. Both changed content differently -> Reject conflict.
        assert_eq!(
            merge_cas(Some(&base), Some(&master_edit), &slave_edit),
            CasMergeDecision::Reject {
                current: Some(master_edit),
            }
        );

        // 5. Missing base while current exists -> Reject conflict.
        assert_eq!(
            merge_cas(None, Some(&base), &slave_edit),
            CasMergeDecision::Reject {
                current: Some(base),
            }
        );
    }
}
