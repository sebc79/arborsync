use crate::hash::FileNode;
use crate::merkle::DirChild;
use crate::meta::EntryKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkAction {
    Matched,
    Recurse,
    Pull,
    AnnounceCreate,
    AnnounceCas,
    /// Slave-only under a restore epoch. Steady reconcile still announces that path.
    DropLocal,
    /// Authoritative source slave pushes its version (create or force-replace on master).
    AuthoritativePush,
    /// Authoritative source slave instructs master to delete a master-only path.
    AuthoritativeDelete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeAuthority {
    Steady,
    Restore,
    /// Authoritative slave recovery source: refuses central changes and pushes its own state.
    PushSource,
}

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
            (Some((EntryKind::Dir, lh)), Some((EntryKind::Dir, rh))) if lh != rh => {
                WalkAction::Recurse
            }
            (Some(l), Some(r)) if l != r => WalkAction::Pull,
            _ => decide_child(slave, master, last_synced, local_node),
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

pub fn decide_child(
    slave: Option<&DirChild>,
    master: Option<&DirChild>,
    last_synced: Option<FileNode>,
    local_node: Option<FileNode>,
) -> WalkAction {
    match (child_key(slave), child_key(master)) {
        (None, None) => WalkAction::Matched,
        (Some(l), Some(r)) if l == r => WalkAction::Matched,
        (Some((EntryKind::Dir, _)), Some((EntryKind::Dir, _))) => WalkAction::Recurse,
        (None, Some(_)) => WalkAction::Pull,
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
