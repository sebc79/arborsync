//! Pure, total, deterministic protocol decision rules shared directly by
//! production [`crate::master::Master`] and [`crate::slave::Slave`].
//!
//! This module intentionally performs **zero I/O** (no filesystem, `redb`,
//! `tokio`, wall-clock `Instant`, or locks). Every core branching decision in
//! the ArborSync protocol lives here as a small, Lean-4-translatable function
//! executed directly by both `arborsync master` and `arborsync slave`.

use crate::hash::{ContentHash, FileNode, SubtreeRoot};
use crate::merkle::{DirChild, empty_dir_node, file_node};
use crate::meta::{EntryKind, FileMetadata};
use crate::path::CanonicalPath;

// ---------------------------------------------------------------------------
// 1. Master compare-and-swap (CAS) decision
// ---------------------------------------------------------------------------

/// Result of the master's pure compare-and-swap check on a steady-state write
/// or delete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasDecision {
    Accept,
    Reject { current: Option<FileMetadata> },
}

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

/// Pure three-way CAS merge executed by master on steady-state `FileAnnounce`.
///
/// Treats **content** (`size` + `content_hash`), **mode**, and **mtime** as
/// separate three-way merge fields against `basis_meta`:
/// - If master only changed metadata (`mode`/`mtime`) while slave changed
///   content, slave's content wins and master's changed metadata is preserved.
/// - If slave only changed metadata while master changed content, master's
///   content is kept and slave's changed metadata is merged in.
/// - Only rejects as a conflict when both sides changed content (to different
///   values), changed kind, or collided on create/delete.
pub fn merge_cas(
    current: Option<&FileMetadata>,
    basis: Option<FileNode>,
    basis_meta: Option<&FileMetadata>,
    new: &FileMetadata,
) -> CasMergeDecision {
    let reject = || CasMergeDecision::Reject {
        current: current.cloned(),
    };
    match (current, basis) {
        (None, None) => CasMergeDecision::Accept {
            merged: new.clone(),
            needs_content: !new.is_dir(),
        },
        (Some(live), Some(b)) => {
            if file_node(live) == b {
                let needs_content = !new.is_dir()
                    && (live.kind() != new.kind() || live.content() != new.content());
                return CasMergeDecision::Accept {
                    merged: new.clone(),
                    needs_content,
                };
            }
            let Some(base) = basis_meta.filter(|m| file_node(m) == b) else {
                return reject();
            };
            if live.kind() != base.kind() || new.kind() != base.kind() {
                return reject();
            }
            match live.kind() {
                EntryKind::Dir => {
                    let slave_mode_changed = new.mode() != base.mode();
                    if !slave_mode_changed || live.mode() == new.mode() {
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
                    if master_content_changed
                        && slave_content_changed
                        && live.content() != new.content()
                    {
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
        _ => reject(),
    }
}

/// Pure CAS check executed by master on steady-state creates, updates,
/// deletes, and renames. `new_kind` is `None` for a delete.
pub fn decide_cas(
    current: Option<&FileMetadata>,
    basis: Option<FileNode>,
    new_kind: Option<EntryKind>,
) -> CasDecision {
    let reject = || CasDecision::Reject {
        current: current.cloned(),
    };
    match (current, basis) {
        (None, None) if new_kind.is_some() => CasDecision::Accept,
        (Some(live), Some(basis)) => {
            if file_node(live) != basis {
                reject()
            } else {
                CasDecision::Accept
            }
        }
        _ => reject(),
    }
}

// ---------------------------------------------------------------------------
// 2. Slave inbound conflict & apply decisions
// ---------------------------------------------------------------------------

/// Slave action on receiving `FileAnnounce` from master.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaAction {
    Apply,
    NoopRefresh,
    SidecarThenApply,
    ApplyMetaOnly,
    /// Master only changed metadata from `last_synced` while the slave has
    /// unsynced local content edits. Keep local content and announce so master
    /// can three-way merge content + metadata without conflict.
    DeferToLocalContent,
}

/// Slave action on receiving `Delete` from master.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteAction {
    AlreadyGone,
    Remove,
    SidecarThenRemove,
}

/// Slave action on receiving `Rename` from master.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameAction {
    Apply,
    NoopRefresh,
    SidecarThenApply,
    CreateAtTo,
}

/// Decide how a slave handles an inbound `FileAnnounce` given its live local
/// metadata and the announce's effective `basis`.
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

/// Decide how a slave handles an inbound `Rename` from master.
pub fn decide_rename(
    from_local: Option<&FileMetadata>,
    to_local: Option<&FileMetadata>,
    from_basis: FileNode,
    last_synced_from: Option<FileNode>,
    to_new: &FileMetadata,
) -> RenameAction {
    match from_local {
        None if to_local.is_some_and(|local| file_node(local) == file_node(to_new)) => {
            RenameAction::NoopRefresh
        }
        None => RenameAction::CreateAtTo,
        Some(from) => {
            let live = file_node(from);
            if live == from_basis || last_synced_from == Some(live) || from.is_dir() {
                RenameAction::Apply
            } else {
                RenameAction::SidecarThenApply
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Merkle tree reconciliation walk decisions
// ---------------------------------------------------------------------------

/// How a reconciliation walk resolves a directory mode mismatch when both
/// slave and master have a directory at the same path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirModeAction {
    /// Apply master's directory mode in place.
    Pull(u32),
    /// Slave changed the directory mode locally while master stayed at
    /// `last_synced`: announce the local directory mode via CAS.
    Announce,
    /// Authoritative push source pushes its local directory metadata.
    AuthoritativePush,
}

/// Action taken for one child name while merging a local directory against a
/// master `DirListResponse` page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkAction {
    Matched,
    Recurse,
    /// Both sides have a directory at this path, but their modes differ.
    /// Apply/announce the mode change and optionally recurse if child listings
    /// also differ.
    SyncDir {
        mode: DirModeAction,
        recurse: bool,
    },
    Pull,
    AnnounceCreate,
    AnnounceCas,
    /// Master still has the entry at `last_synced`, while the slave deleted it locally.
    AnnounceDelete,
    /// Drop the local entry (master deleted it while slave was unchanged, or restore epoch).
    DropLocal,
    /// Authoritative source slave pushes its version (create or force-replace on master).
    AuthoritativePush,
    /// Authoritative source slave instructs master to delete a master-only path.
    AuthoritativeDelete,
}

/// Authority regime governing a reconciliation walk at a given path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeAuthority {
    Steady,
    Restore,
    /// Authoritative slave recovery source: refuses central changes and pushes its own state.
    PushSource,
}

/// Decide the reconciliation action for a child entry under `authority`.
pub fn decide_under(
    authority: TreeAuthority,
    slave: Option<&DirChild>,
    master: Option<&DirChild>,
    last_synced: Option<FileNode>,
    local_node: Option<FileNode>,
) -> WalkAction {
    match authority {
        TreeAuthority::Steady => decide_child(slave, master, last_synced, local_node),
        TreeAuthority::Restore => match (child_key(slave), child_key(master)) {
            (Some(_), None) => WalkAction::DropLocal,
            (Some((EntryKind::Dir, lmode, lh)), Some((EntryKind::Dir, rmode, rh))) => {
                if lmode != rmode {
                    WalkAction::SyncDir {
                        mode: DirModeAction::Pull(rmode),
                        recurse: lh != rh,
                    }
                } else if lh != rh {
                    WalkAction::Recurse
                } else {
                    WalkAction::Matched
                }
            }
            (Some(l), Some(r)) if l != r => WalkAction::Pull,
            (None, Some(_)) => WalkAction::Pull,
            _ => decide_child(slave, master, last_synced, local_node),
        },
        TreeAuthority::PushSource => match (child_key(slave), child_key(master)) {
            (None, None) => WalkAction::Matched,
            (Some(l), Some(r)) if l == r => WalkAction::Matched,
            (Some((EntryKind::Dir, lmode, lh)), Some((EntryKind::Dir, rmode, rh))) => {
                if lmode != rmode {
                    WalkAction::SyncDir {
                        mode: DirModeAction::AuthoritativePush,
                        recurse: lh != rh,
                    }
                } else {
                    WalkAction::Recurse
                }
            }
            (Some(_), None) | (Some(_), Some(_)) => WalkAction::AuthoritativePush,
            (None, Some(_)) => WalkAction::AuthoritativeDelete,
        },
    }
}

/// Decide the steady-state reconciliation action for a single child entry.
pub fn decide_child(
    slave: Option<&DirChild>,
    master: Option<&DirChild>,
    last_synced: Option<FileNode>,
    local_node: Option<FileNode>,
) -> WalkAction {
    match (child_key(slave), child_key(master)) {
        (None, None) => WalkAction::Matched,
        (Some(l), Some(r)) if l == r => WalkAction::Matched,
        (Some((EntryKind::Dir, lmode, lh)), Some((EntryKind::Dir, rmode, rh))) => {
            if lmode == rmode {
                WalkAction::Recurse
            } else {
                let master_dir_node = file_node(&FileMetadata::directory(0, rmode));
                let mode = if last_synced == Some(master_dir_node) && local_node != last_synced {
                    DirModeAction::Announce
                } else {
                    DirModeAction::Pull(rmode)
                };
                WalkAction::SyncDir {
                    mode,
                    recurse: lh != rh,
                }
            }
        }
        (None, Some(_)) => {
            if master_file_node(master).is_some() && master_file_node(master) == last_synced {
                WalkAction::AnnounceDelete
            } else {
                WalkAction::Pull
            }
        }
        (Some(_), None) => match last_synced {
            Some(_) if local_node == last_synced => WalkAction::DropLocal,
            Some(_) => WalkAction::AnnounceCas,
            None => WalkAction::AnnounceCreate,
        },
        (Some(_), Some(_)) => {
            if last_synced.is_some() && local_node == last_synced {
                WalkAction::Pull
            } else {
                WalkAction::AnnounceCas
            }
        }
    }
}

fn child_key(child: Option<&DirChild>) -> Option<(EntryKind, u32, &[u8; 32])> {
    child.map(|c| {
        let (kind, _, hash) = c.parts();
        (kind, c.dir_mode().unwrap_or(0), hash)
    })
}

fn master_file_node(child: Option<&DirChild>) -> Option<FileNode> {
    match child? {
        DirChild::File { node, .. } | DirChild::Symlink { node, .. } => Some(*node),
        DirChild::Directory { .. } => None,
    }
}

// ---------------------------------------------------------------------------
// 4. Checkout root comparison & cross-checkout fanout routing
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

/// How a master rename `from -> to` fans out to a checkout rooted at `central`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameFanoutRoute {
    /// Both `from` and `to` lie strictly inside `central`: forward `Rename`.
    Rename,
    /// The source leaves `central`, equals `central`, or encloses `central`:
    /// fan out `Delete` for `from` (or bottom-up strict descendants of `central`
    /// when `from` is a directory).
    DeleteFrom,
    /// The destination enters `central`, equals `central`, or encloses `central`:
    /// fan out `FileAnnounce` for `to` (or top-down entries under `central`
    /// when `to` is a directory).
    AnnounceTo,
    /// Neither endpoint overlaps `central` (or `from` and `to` overlap).
    Skip,
}

/// Pure 4-case cross-checkout rename routing decision executed by master.
pub fn route_rename_fanout(
    central: &CanonicalPath,
    from: &CanonicalPath,
    to: &CanonicalPath,
) -> RenameFanoutRoute {
    if from == to || from.covers(to) || to.covers(from) {
        return RenameFanoutRoute::Skip;
    }
    let from_covered = central.covers(from);
    let to_covered = central.covers(to);
    if from_covered && to_covered && from != central && to != central {
        RenameFanoutRoute::Rename
    } else if (from_covered && !to_covered) || from.covers(central) {
        RenameFanoutRoute::DeleteFrom
    } else if (!from_covered && to_covered) || to.covers(central) {
        RenameFanoutRoute::AnnounceTo
    } else {
        RenameFanoutRoute::Skip
    }
}

/// How a master delete of `path` fans out to a checkout rooted at `central`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteFanoutRoute {
    /// Checkout is strictly wider than `path`: forward `Delete { path }`.
    DeletePath,
    /// Checkout is narrower than or equal to `path`: never delete the checkout
    /// root itself; emit bottom-up `Delete`s for strict descendants inside
    /// `central` when deleting a directory.
    DeleteDescendants,
    /// Checkout and deleted path are disjoint.
    Skip,
}

/// Pure narrower / wider / equal checkout delete routing decision executed by master.
pub fn route_delete_fanout(central: &CanonicalPath, path: &CanonicalPath) -> DeleteFanoutRoute {
    if path.covers(central) {
        DeleteFanoutRoute::DeleteDescendants
    } else if central.covers(path) {
        DeleteFanoutRoute::DeletePath
    } else {
        DeleteFanoutRoute::Skip
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(raw: &str) -> CanonicalPath {
        CanonicalPath::parse(raw).expect("valid canonical path")
    }

    #[test]
    fn route_rename_fanout_covers_all_four_cross_checkout_cases() {
        let src = p("/src");
        let sub = p("/src/sub");
        let docs = p("/docs");

        // Both strictly inside /src -> Rename
        assert_eq!(
            route_rename_fanout(&src, &p("/src/a.txt"), &p("/src/b.txt")),
            RenameFanoutRoute::Rename
        );
        // Leaves /src into /docs -> DeleteFrom for /src, AnnounceTo for /docs
        assert_eq!(
            route_rename_fanout(&src, &p("/src/a.txt"), &p("/docs/a.txt")),
            RenameFanoutRoute::DeleteFrom
        );
        assert_eq!(
            route_rename_fanout(&docs, &p("/src/a.txt"), &p("/docs/a.txt")),
            RenameFanoutRoute::AnnounceTo
        );
        // Unrelated checkout -> Skip
        assert_eq!(
            route_rename_fanout(&sub, &p("/src/a.txt"), &p("/docs/a.txt")),
            RenameFanoutRoute::Skip
        );
        // Directory enclosing narrower checkout /src/sub moves away -> DeleteFrom
        assert_eq!(
            route_rename_fanout(&sub, &p("/src"), &p("/bak")),
            RenameFanoutRoute::DeleteFrom
        );
        // Directory moves onto ancestor of narrower checkout /src/sub -> AnnounceTo
        assert_eq!(
            route_rename_fanout(&sub, &p("/bak"), &p("/src")),
            RenameFanoutRoute::AnnounceTo
        );
        // Checkout root itself renamed away -> DeleteFrom (never Rename)
        assert_eq!(
            route_rename_fanout(&src, &p("/src"), &p("/bak")),
            RenameFanoutRoute::DeleteFrom
        );
        // Invalid overlapping rename -> Skip
        assert_eq!(
            route_rename_fanout(&src, &p("/src/a"), &p("/src/a/b")),
            RenameFanoutRoute::Skip
        );
    }

    #[test]
    fn route_delete_fanout_distinguishes_wider_equal_narrower_and_disjoint() {
        assert_eq!(
            route_delete_fanout(&p("/src"), &p("/src/a.txt")),
            DeleteFanoutRoute::DeletePath
        );
        assert_eq!(
            route_delete_fanout(&p("/src"), &p("/src")),
            DeleteFanoutRoute::DeleteDescendants
        );
        assert_eq!(
            route_delete_fanout(&p("/src/sub"), &p("/src")),
            DeleteFanoutRoute::DeleteDescendants
        );
        assert_eq!(
            route_delete_fanout(&p("/docs"), &p("/src/a.txt")),
            DeleteFanoutRoute::Skip
        );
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
    fn merge_cas_merges_content_and_metadata_independently() {
        let h1 = ContentHash::from_bytes([1; 32]);
        let h2 = ContentHash::from_bytes([2; 32]);
        let h3 = ContentHash::from_bytes([3; 32]);
        let base = FileMetadata::file(2, 100, 0o100644, h1);
        let basis = Some(file_node(&base));

        // 1. Master chmod + slave content edit -> slave content + master mode + slave mtime.
        let master_chmod = base.clone().with_mode(0o100600);
        let slave_edit = FileMetadata::file(11, 200, 0o100644, h2);
        assert_eq!(
            merge_cas(Some(&master_chmod), basis, Some(&base), &slave_edit),
            CasMergeDecision::Accept {
                merged: FileMetadata::file(11, 200, 0o100600, h2),
                needs_content: true,
            }
        );

        // 2. Master touch + slave content edit -> slave content + slave mtime.
        let master_touch = base.clone().with_mtime(999_999);
        assert_eq!(
            merge_cas(Some(&master_touch), basis, Some(&base), &slave_edit),
            CasMergeDecision::Accept {
                merged: FileMetadata::file(11, 200, 0o100644, h2),
                needs_content: true,
            }
        );

        // 3. Master content edit + slave chmod -> master content + slave mode (no bulk needed).
        let master_edit = FileMetadata::file(5, 300, 0o100644, h3);
        let slave_chmod = base.clone().with_mode(0o100755);
        assert_eq!(
            merge_cas(Some(&master_edit), basis, Some(&base), &slave_chmod),
            CasMergeDecision::Accept {
                merged: FileMetadata::file(5, 300, 0o100755, h3),
                needs_content: false,
            }
        );

        // 4. Both changed content differently -> Reject conflict.
        assert_eq!(
            merge_cas(Some(&master_edit), basis, Some(&base), &slave_edit),
            CasMergeDecision::Reject {
                current: Some(master_edit),
            }
        );
    }
}
