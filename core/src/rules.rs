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
    let Some(local) = local else {
        return ReplicaAction::Apply;
    };
    let live = file_node(local);
    if live == file_node(new) {
        return ReplicaAction::NoopRefresh;
    }
    if basis == Some(live) {
        return ReplicaAction::Apply;
    }
    if local.kind() != new.kind() || local.content_hash() != new.content_hash() {
        return ReplicaAction::SidecarThenApply;
    }
    ReplicaAction::ApplyMetaOnly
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

/// Decide whether a slave's rejected directory `Delete` or `Rename` (on `from`)
/// should retry once using master's current directory `FileNode`.
///
/// POSIX mutates a directory's `mtime` whenever a child is created, removed, or
/// renamed inside it, and Merkle reconciliation (`DirListResponse`) does not
/// transmit directory mtimes. Retrying at most once on an mtime-only drift
/// prevents zombie empty directories and spurious rename rollbacks while still
/// letting non-empty dirs, chmods, and type changes win via `CasReject`.
pub fn should_retry_dir_mtime_cas(
    sent_basis: FileNode,
    sent_mode: u32,
    already_retried: bool,
    current: Option<&FileMetadata>,
) -> Option<FileNode> {
    if already_retried {
        return None;
    }
    let winner = current?;
    if !winner.is_dir() || winner.mode() != sent_mode {
        return None;
    }
    let winner_node = file_node(winner);
    (winner_node != sent_basis).then_some(winner_node)
}

// ---------------------------------------------------------------------------
// 3. Merkle tree reconciliation walk decisions
// ---------------------------------------------------------------------------

/// Local reconciliation state for a child path, combining the live index and
/// the durable `PENDING_OUTBOUND` journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalReconcileState {
    Absent,
    Present(FileNode),
    PendingDelete,
    PendingRename,
}

impl LocalReconcileState {
    pub const fn present_node(self) -> Option<FileNode> {
        match self {
            Self::Present(node) => Some(node),
            Self::Absent | Self::PendingDelete | Self::PendingRename => None,
        }
    }
}

/// Action taken for one child name while merging a local directory against a
/// master `DirListResponse` page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkAction {
    Matched,
    Recurse,
    Pull,
    AnnounceCreate,
    AnnounceCas,
    /// Master still has this child while the local index has a durable pending
    /// outbound delete or rename for it under `TreeAuthority::Steady`.
    ReplayPending,
    /// Slave-only under a restore epoch. Steady reconcile still announces that path.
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
    local: LocalReconcileState,
) -> WalkAction {
    match authority {
        TreeAuthority::Steady => decide_child(slave, master, last_synced, local),
        TreeAuthority::Restore => match (child_key(slave), child_key(master)) {
            (Some(_), None) => WalkAction::DropLocal,
            (None, Some(_)) => WalkAction::Pull,
            (Some((EntryKind::Dir, lh)), Some((EntryKind::Dir, rh))) if lh != rh => {
                WalkAction::Recurse
            }
            (Some(l), Some(r)) if l != r => WalkAction::Pull,
            _ => decide_child(slave, master, last_synced, local),
        },
        TreeAuthority::PushSource => match (child_key(slave), child_key(master)) {
            (None, None) => WalkAction::Matched,
            (Some(l), Some(r)) if l == r => WalkAction::Matched,
            (Some((EntryKind::Dir, _)), Some((EntryKind::Dir, _))) => WalkAction::Recurse,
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
    local: LocalReconcileState,
) -> WalkAction {
    let local_node = local.present_node();
    match (child_key(slave), child_key(master)) {
        (None, None) => WalkAction::Matched,
        (Some(l), Some(r)) if l == r => WalkAction::Matched,
        (Some((EntryKind::Dir, _)), Some((EntryKind::Dir, _))) => WalkAction::Recurse,
        (None, Some(_)) => match local {
            LocalReconcileState::PendingDelete | LocalReconcileState::PendingRename => {
                WalkAction::ReplayPending
            }
            LocalReconcileState::Absent | LocalReconcileState::Present(_) => WalkAction::Pull,
        },
        (Some(_), None) => match last_synced {
            Some(_) if local_node != last_synced => WalkAction::AnnounceCas,
            _ => WalkAction::AnnounceCreate,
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

fn child_key(child: Option<&DirChild>) -> Option<(EntryKind, &[u8; 32])> {
    child.map(|c| {
        let (kind, _, hash) = c.parts();
        (kind, hash)
    })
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
    fn should_retry_dir_mtime_cas_retries_once_on_mtime_drift_only() {
        let local_dir = FileMetadata::directory(100, 0o040755);
        let drifted_dir = FileMetadata::directory(200, 0o040755);
        let chmod_dir = FileMetadata::directory(200, 0o040700);
        let file = FileMetadata::file(1, 200, 0o100644, ContentHash::ZERO);

        assert_eq!(
            should_retry_dir_mtime_cas(file_node(&local_dir), 0o040755, false, Some(&drifted_dir)),
            Some(file_node(&drifted_dir))
        );
        assert_eq!(
            should_retry_dir_mtime_cas(file_node(&local_dir), 0o040755, true, Some(&drifted_dir)),
            None
        );
        assert_eq!(
            should_retry_dir_mtime_cas(file_node(&drifted_dir), 0o040755, false, Some(&drifted_dir)),
            None
        );
        assert_eq!(
            should_retry_dir_mtime_cas(file_node(&local_dir), 0o040755, false, Some(&chmod_dir)),
            None
        );
        assert_eq!(
            should_retry_dir_mtime_cas(file_node(&local_dir), 0o040755, false, Some(&file)),
            None
        );
        assert_eq!(
            should_retry_dir_mtime_cas(file_node(&local_dir), 0o040755, false, None),
            None
        );
    }
}
