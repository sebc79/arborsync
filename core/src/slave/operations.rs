use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;

use crate::apply;
use crate::bulk_tracker::{BulkApplyTracker, FinishDecision};
use crate::hash::{ContentHash, FileNode};
use crate::meta::{EntryKind, FileMetadata};
use crate::path::CanonicalPath;
use crate::protocol::{
    BulkHeader, ProtocolMessage, TransferFailure, TransferId, TransferOutcome,
};
use crate::recovery::{EpochId, prefixes_overlap};

use super::outbound::{DirtyMode, RenameHintQueue};
use super::{ApplyBulkOutcome, SidecarPolicy};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LockKind {
    Point,
    Subtree,
}

pub(super) fn locks_conflict(
    a_path: &CanonicalPath,
    a_kind: LockKind,
    b_path: &CanonicalPath,
    b_kind: LockKind,
) -> bool {
    match (a_kind, b_kind) {
        (LockKind::Point, LockKind::Point) => a_path == b_path,
        (LockKind::Point, LockKind::Subtree) => b_path.covers(a_path),
        (LockKind::Subtree, LockKind::Point) => a_path.covers(b_path),
        (LockKind::Subtree, LockKind::Subtree) => prefixes_overlap(a_path, b_path),
    }
}

pub(super) fn announce_lock(kind: EntryKind) -> LockKind {
    if kind == EntryKind::Dir {
        LockKind::Point
    } else {
        LockKind::Subtree
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DirCasBasis {
    pub(super) basis: FileNode,
    pub(super) mode: u32,
    pub(super) retried: bool,
}

fn path_segments(path: &CanonicalPath) -> impl Iterator<Item = &str> {
    let rest = path.as_str().trim_start_matches('/');
    (!rest.is_empty()).then(|| rest.split('/')).into_iter().flatten()
}

#[derive(Default, Debug, PartialEq, Eq)]
struct LockNode {
    point_locks: u32,
    subtree_locks: u32,
    descendant_locks: u32,
    structural_subtree_locks: u32,
    children: HashMap<String, LockNode>,
}

impl LockNode {
    fn is_empty(&self) -> bool {
        self.point_locks == 0
            && self.subtree_locks == 0
            && self.descendant_locks == 0
            && self.structural_subtree_locks == 0
            && self.children.is_empty()
    }

    #[cfg(test)]
    fn node_count(&self) -> usize {
        self.children
            .values()
            .map(|child| 1 + child.node_count())
            .sum()
    }

    #[cfg(test)]
    fn assert_pruned(&self) {
        for (seg, child) in &self.children {
            assert!(
                !child.is_empty(),
                "unpruned empty LockNode child for segment {seg:?}"
            );
            child.assert_pruned();
        }
    }
}

/// Per-checkout path trie supporting O(depth) point/subtree conflict checks,
/// O(depth) structural (rename/delete) cover checks, and automatic node pruning.
#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct CheckoutLockTrie {
    root: LockNode,
}

impl CheckoutLockTrie {
    pub(super) fn is_empty(&self) -> bool {
        self.root.is_empty()
    }

    pub(super) fn insert(&mut self, path: &CanonicalPath, kind: LockKind, structural: bool) {
        debug_assert!(
            !structural || kind == LockKind::Subtree,
            "structural locks must be Subtree locks"
        );
        let mut node = &mut self.root;
        for seg in path_segments(path) {
            node.descendant_locks = node
                .descendant_locks
                .checked_add(1)
                .expect("trie descendant_locks overflow");
            node = node.children.entry(seg.to_string()).or_default();
        }
        match kind {
            LockKind::Point => {
                node.point_locks = node
                    .point_locks
                    .checked_add(1)
                    .expect("trie point_locks overflow");
            }
            LockKind::Subtree => {
                node.subtree_locks = node
                    .subtree_locks
                    .checked_add(1)
                    .expect("trie subtree_locks overflow");
            }
        }
        if structural {
            node.structural_subtree_locks = node
                .structural_subtree_locks
                .checked_add(1)
                .expect("trie structural_subtree_locks overflow");
        }
    }

    pub(super) fn remove(&mut self, path: &CanonicalPath, kind: LockKind, structural: bool) {
        Self::remove_rec(&mut self.root, path_segments(path), kind, structural);
    }

    fn remove_rec<'a>(
        node: &mut LockNode,
        mut segs: impl Iterator<Item = &'a str>,
        kind: LockKind,
        structural: bool,
    ) -> bool {
        if let Some(seg) = segs.next() {
            node.descendant_locks = node
                .descendant_locks
                .checked_sub(1)
                .expect("trie descendant_locks underflow");
            let child_empty = {
                let child = node
                    .children
                    .get_mut(seg)
                    .expect("trie child missing on remove");
                Self::remove_rec(child, segs, kind, structural)
            };
            if child_empty {
                node.children.remove(seg);
            }
        } else {
            match kind {
                LockKind::Point => {
                    node.point_locks = node
                        .point_locks
                        .checked_sub(1)
                        .expect("trie point_locks underflow");
                }
                LockKind::Subtree => {
                    node.subtree_locks = node
                        .subtree_locks
                        .checked_sub(1)
                        .expect("trie subtree_locks underflow");
                }
            }
            if structural {
                node.structural_subtree_locks = node
                    .structural_subtree_locks
                    .checked_sub(1)
                    .expect("trie structural_subtree_locks underflow");
            }
        }
        node.is_empty()
    }

    pub(super) fn conflicts_with(&self, path: &CanonicalPath, kind: LockKind) -> bool {
        let mut node = &self.root;
        for seg in path_segments(path) {
            if node.subtree_locks > 0 {
                return true;
            }
            let Some(child) = node.children.get(seg) else {
                return false;
            };
            node = child;
        }
        if node.subtree_locks > 0 || node.point_locks > 0 {
            return true;
        }
        kind == LockKind::Subtree && node.descendant_locks > 0
    }

    pub(super) fn has_structural_cover(&self, path: &CanonicalPath) -> bool {
        let mut node = &self.root;
        for seg in path_segments(path) {
            if node.structural_subtree_locks > 0 {
                return true;
            }
            let Some(child) = node.children.get(seg) else {
                return false;
            };
            node = child;
        }
        node.structural_subtree_locks > 0
    }

    #[cfg(test)]
    pub(super) fn node_count(&self) -> usize {
        self.root.node_count()
    }

    #[cfg(test)]
    pub(super) fn assert_pruned(&self) {
        self.root.assert_pruned();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct ClaimId(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Blocked;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ClaimOp {
    Hashing {
        path: CanonicalPath,
    },
    Staged {
        path: CanonicalPath,
        kind: EntryKind,
    },
    Announce {
        transfer_id: TransferId,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    },
    Delete {
        root: CanonicalPath,
        remaining: HashMap<TransferId, (CanonicalPath, Option<DirCasBasis>)>,
    },
    Rename {
        transfer_id: TransferId,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    },
    Recovery {
        transfer_id: TransferId,
        epoch_id: EpochId,
        path: CanonicalPath,
    },
    InboundTransfer {
        transfer_id: TransferId,
        path: CanonicalPath,
        sidecar_policy: SidecarPolicy,
    },
    InboundPull {
        path: CanonicalPath,
    },
}

impl ClaimOp {
    fn has_locks(&self) -> bool {
        !matches!(self, Self::Recovery { .. })
    }

    fn for_each_lock(&self, mut f: impl FnMut(&CanonicalPath, LockKind)) {
        match self {
            Self::Hashing { path }
            | Self::InboundTransfer { path, .. }
            | Self::InboundPull { path } => f(path, LockKind::Subtree),
            Self::Staged { path, kind } | Self::Announce { path, kind, .. } => {
                f(path, announce_lock(*kind));
            }
            Self::Delete { root, .. } => f(root, LockKind::Subtree),
            Self::Rename { from, to, .. } => {
                f(from, LockKind::Subtree);
                f(to, LockKind::Subtree);
            }
            Self::Recovery { .. } => {}
        }
    }

    fn conflicts_with(&self, path: &CanonicalPath, kind: LockKind) -> bool {
        let mut hit = false;
        self.for_each_lock(|lock_path, lock_kind| {
            if locks_conflict(lock_path, lock_kind, path, kind) {
                hit = true;
            }
        });
        hit
    }

    fn is_structural(&self) -> bool {
        matches!(self, Self::Delete { .. } | Self::Rename { .. })
    }

    fn is_steady_outbound(&self) -> bool {
        matches!(
            self,
            Self::Hashing { .. }
                | Self::Staged { .. }
                | Self::Announce { .. }
                | Self::Delete { .. }
                | Self::Rename { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReleasedWork {
    pub(super) claim_id: ClaimId,
    pub(super) checkout_id: String,
    pub(super) op: ClaimOp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SettledOperation {
    Inbound {
        checkout_id: String,
        path: CanonicalPath,
    },
    Announce {
        checkout_id: String,
        path: CanonicalPath,
    },
    Delete {
        checkout_id: String,
        path: CanonicalPath,
        dir_basis: Option<DirCasBasis>,
    },
    Rename {
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    },
    Recovery {
        checkout_id: String,
        #[allow(dead_code)]
        epoch_id: EpochId,
        path: CanonicalPath,
    },
}

pub(super) enum InboundBulkFinish {
    Commit {
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
        verified: apply::VerifiedContent,
    },
    CheckLive {
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
    },
    Retry(ProtocolMessage),
    Failed {
        id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        failure: TransferFailure,
        released: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AbortedFulfill {
    None,
    Announce,
    Recovery,
}

struct ClaimRecord {
    checkout_id: String,
    op: ClaimOp,
}

#[derive(Default)]
struct CheckoutLocks {
    trie: CheckoutLockTrie,
    hashing_to_claim: HashMap<CanonicalPath, ClaimId>,
    announce_to_claim: HashMap<CanonicalPath, ClaimId>,
    pull_to_claim: HashMap<CanonicalPath, ClaimId>,
    delete_roots: HashMap<CanonicalPath, Vec<ClaimId>>,
}

impl CheckoutLocks {
    fn is_empty(&self) -> bool {
        self.trie.is_empty()
            && self.hashing_to_claim.is_empty()
            && self.announce_to_claim.is_empty()
            && self.pull_to_claim.is_empty()
            && self.delete_roots.is_empty()
    }
}

/// Single authoritative registry for all in-flight [`Slave`] operations and
/// outbound CAS scheduling state: outbound announces/deletes/renames/hashing/
/// staged claims, recovery ops, inbound bulk transfers, inbound dir-list pulls,
/// parents-before-children dirty paths, and queued rename hints.
///
/// Every secondary index (`checkouts`, `transfer_to_claim`,
/// `recovery_by_checkout`, and `pending_bulk`'s `ClaimId` payload) holds IDs
/// only and is maintained in strict bijection with `claims`.
pub(super) struct OperationRegistry {
    next_claim_id: u64,
    claims: HashMap<ClaimId, ClaimRecord>,
    checkouts: HashMap<String, CheckoutLocks>,
    transfer_to_claim: HashMap<TransferId, ClaimId>,
    recovery_by_checkout: HashMap<String, HashSet<ClaimId>>,
    pending_bulk: BulkApplyTracker<TransferId, ClaimId>,
    rename_count: usize,
    pull_count: usize,
    pub(super) dirty: BTreeMap<(String, usize, CanonicalPath), DirtyMode>,
    pub(super) rename_hints: RenameHintQueue,
}

impl OperationRegistry {
    pub(super) fn new() -> Self {
        Self {
            next_claim_id: 1,
            claims: HashMap::new(),
            checkouts: HashMap::new(),
            transfer_to_claim: HashMap::new(),
            recovery_by_checkout: HashMap::new(),
            pending_bulk: BulkApplyTracker::new(),
            rename_count: 0,
            pull_count: 0,
            dirty: BTreeMap::new(),
            rename_hints: RenameHintQueue::default(),
        }
    }

    fn index_transfer(&mut self, transfer_id: TransferId, claim_id: ClaimId) {
        debug_assert!(!transfer_id.is_none(), "cannot register TransferId::NONE");
        let prev = self.transfer_to_claim.insert(transfer_id, claim_id);
        debug_assert!(
            prev.is_none(),
            "duplicate TransferId {transfer_id:?} in OperationRegistry"
        );
    }

    pub(super) fn acquire_op(&mut self, checkout_id: &str, op: ClaimOp) -> Result<ClaimId, Blocked> {
        debug_assert!(
            !matches!(
                op,
                ClaimOp::InboundTransfer { .. }
                    | ClaimOp::InboundPull { .. }
                    | ClaimOp::Recovery { .. }
            ),
            "use dedicated registration method for inbound/recovery operations"
        );
        let mut blocked = false;
        op.for_each_lock(|path, kind| {
            if self.is_blocked(checkout_id, path, kind) {
                blocked = true;
            }
        });
        if blocked {
            return Err(Blocked);
        }
        Ok(self.insert_claim(checkout_id, op))
    }

    fn insert_claim(&mut self, checkout_id: &str, op: ClaimOp) -> ClaimId {
        let claim_id = ClaimId(self.next_claim_id);
        self.next_claim_id = self.next_claim_id.checked_add(1).expect("ClaimId overflow");
        let structural = op.is_structural();
        if op.has_locks() {
            let ck = self.checkouts.entry(checkout_id.to_string()).or_default();
            op.for_each_lock(|path, kind| ck.trie.insert(path, kind, structural));
            match &op {
                ClaimOp::Hashing { path } => {
                    let prev = ck.hashing_to_claim.insert(path.clone(), claim_id);
                    debug_assert!(prev.is_none(), "duplicate hashing claim for {path:?}");
                }
                ClaimOp::Announce {
                    transfer_id, path, ..
                } => {
                    let prev = ck.announce_to_claim.insert(path.clone(), claim_id);
                    debug_assert!(prev.is_none(), "duplicate announce claim for {path:?}");
                    self.index_transfer(*transfer_id, claim_id);
                }
                ClaimOp::Delete { root, remaining } => {
                    ck.delete_roots
                        .entry(root.clone())
                        .or_default()
                        .push(claim_id);
                    for &tid in remaining.keys() {
                        self.index_transfer(tid, claim_id);
                    }
                }
                ClaimOp::Rename { transfer_id, .. } => {
                    self.rename_count += 1;
                    self.index_transfer(*transfer_id, claim_id);
                }
                ClaimOp::Staged { .. } => {}
                ClaimOp::InboundTransfer { transfer_id, .. } => {
                    self.index_transfer(*transfer_id, claim_id);
                }
                ClaimOp::InboundPull { path } => {
                    let prev = ck.pull_to_claim.insert(path.clone(), claim_id);
                    debug_assert!(prev.is_none(), "duplicate pull claim for {path:?}");
                    self.pull_count += 1;
                }
                ClaimOp::Recovery { .. } => unreachable!(),
            }
        } else if let ClaimOp::Recovery { transfer_id, .. } = &op {
            self.index_transfer(*transfer_id, claim_id);
            self.recovery_by_checkout
                .entry(checkout_id.to_string())
                .or_default()
                .insert(claim_id);
        }
        self.claims.insert(
            claim_id,
            ClaimRecord {
                checkout_id: checkout_id.to_string(),
                op,
            },
        );
        claim_id
    }

    pub(super) fn release(&mut self, claim_id: ClaimId) -> Option<ReleasedWork> {
        let record = self.claims.remove(&claim_id)?;
        let structural = record.op.is_structural();
        if record.op.has_locks() {
            if let Some(ck) = self.checkouts.get_mut(&record.checkout_id) {
                record
                    .op
                    .for_each_lock(|path, kind| ck.trie.remove(path, kind, structural));
                match &record.op {
                    ClaimOp::Hashing { path } => {
                        if ck.hashing_to_claim.get(path) == Some(&claim_id) {
                            ck.hashing_to_claim.remove(path);
                        }
                    }
                    ClaimOp::Announce {
                        transfer_id, path, ..
                    } => {
                        if self.transfer_to_claim.get(transfer_id) == Some(&claim_id) {
                            self.transfer_to_claim.remove(transfer_id);
                        }
                        if ck.announce_to_claim.get(path) == Some(&claim_id) {
                            ck.announce_to_claim.remove(path);
                        }
                    }
                    ClaimOp::Delete { root, remaining } => {
                        for tid in remaining.keys() {
                            if self.transfer_to_claim.get(tid) == Some(&claim_id) {
                                self.transfer_to_claim.remove(tid);
                            }
                        }
                        if let Some(ids) = ck.delete_roots.get_mut(root) {
                            ids.retain(|&id| id != claim_id);
                            if ids.is_empty() {
                                ck.delete_roots.remove(root);
                            }
                        }
                    }
                    ClaimOp::Rename { transfer_id, .. } => {
                        if self.transfer_to_claim.get(transfer_id) == Some(&claim_id) {
                            self.transfer_to_claim.remove(transfer_id);
                        }
                        self.rename_count = self
                            .rename_count
                            .checked_sub(1)
                            .expect("rename_count underflow");
                    }
                    ClaimOp::Staged { .. } => {}
                    ClaimOp::InboundTransfer { transfer_id, .. } => {
                        if self.transfer_to_claim.get(transfer_id) == Some(&claim_id) {
                            self.transfer_to_claim.remove(transfer_id);
                        }
                        if self
                            .pending_bulk
                            .get(transfer_id)
                            .is_some_and(|e| e.extra == claim_id)
                        {
                            self.pending_bulk.remove(transfer_id);
                        }
                    }
                    ClaimOp::InboundPull { path } => {
                        if ck.pull_to_claim.get(path) == Some(&claim_id) {
                            ck.pull_to_claim.remove(path);
                        }
                        self.pull_count = self
                            .pull_count
                            .checked_sub(1)
                            .expect("pull_count underflow");
                    }
                    ClaimOp::Recovery { .. } => unreachable!(),
                }
                if ck.is_empty() {
                    self.checkouts.remove(&record.checkout_id);
                }
            }
        } else if let ClaimOp::Recovery { transfer_id, .. } = &record.op {
            if self.transfer_to_claim.get(transfer_id) == Some(&claim_id) {
                self.transfer_to_claim.remove(transfer_id);
            }
            if let Some(ids) = self.recovery_by_checkout.get_mut(&record.checkout_id) {
                ids.remove(&claim_id);
                if ids.is_empty() {
                    self.recovery_by_checkout.remove(&record.checkout_id);
                }
            }
        }
        Some(ReleasedWork {
            claim_id,
            checkout_id: record.checkout_id,
            op: record.op,
        })
    }

    pub(super) fn is_blocked(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        kind: LockKind,
    ) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.trie.conflicts_with(path, kind))
            || self.rename_hints.conflicts_with(checkout_id, path, kind)
    }

    pub(super) fn has_subtree_rename_or_delete(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.trie.has_structural_cover(path))
            || self.rename_hints.has_structural_cover(checkout_id, path)
    }

    pub(super) fn rename_count(&self) -> usize {
        self.rename_count
    }

    pub(super) fn pending_inbound_count(&self) -> usize {
        self.pending_bulk.len()
    }

    pub(super) fn pending_pull_count(&self) -> usize {
        self.pull_count
    }

    pub(super) fn has_inbound_for_checkout(&self, checkout_id: &str) -> bool {
        self.pending_bulk.has_checkout(&(), checkout_id)
            || self
                .checkouts
                .get(checkout_id)
                .is_some_and(|ck| !ck.pull_to_claim.is_empty())
    }

    pub(super) fn pending_recovery_count(&self, checkout_id: &str) -> usize {
        self.recovery_by_checkout
            .get(checkout_id)
            .map_or(0, HashSet::len)
    }

    pub(super) fn has_pending_recovery(&self, checkout_id: &str) -> bool {
        self.pending_recovery_count(checkout_id) > 0
    }

    pub(super) fn acquire_staged(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
    ) -> Result<ClaimId, Blocked> {
        self.acquire_op(checkout_id, ClaimOp::Staged { path, kind })
    }

    pub(super) fn record_hashing(&mut self, checkout_id: &str, path: CanonicalPath) -> bool {
        if self.has_hashing(checkout_id, &path) {
            return false;
        }
        self.insert_claim(checkout_id, ClaimOp::Hashing { path });
        true
    }

    pub(super) fn has_hashing(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.hashing_to_claim.contains_key(path))
    }

    pub(super) fn release_hashing(&mut self, checkout_id: &str, path: &CanonicalPath) -> bool {
        let Some(claim_id) = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.hashing_to_claim.get(path).copied())
        else {
            return false;
        };
        self.release(claim_id).is_some()
    }

    pub(super) fn register_announce(
        &mut self,
        claim_id: Option<ClaimId>,
        transfer_id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    ) -> ClaimId {
        match claim_id {
            Some(cid) => self.promote_staged_to_announce(
                cid,
                transfer_id,
                checkout_id,
                path,
                kind,
                content_hash,
            ),
            None => self.record_announce(transfer_id, checkout_id, path, kind, content_hash),
        }
    }

    fn record_announce(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    ) -> ClaimId {
        if let Some(prev) = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.announce_to_claim.get(&path).copied())
        {
            self.release(prev);
        }
        self.insert_claim(
            checkout_id,
            ClaimOp::Announce {
                transfer_id,
                path,
                kind,
                content_hash,
            },
        )
    }

    fn promote_staged_to_announce(
        &mut self,
        claim_id: ClaimId,
        transfer_id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    ) -> ClaimId {
        if let Some(prev) = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.announce_to_claim.get(&path).copied())
            .filter(|&prev| prev != claim_id)
        {
            self.release(prev);
        }
        let can_promote = self.claims.get(&claim_id).is_some_and(|rec| {
            rec.checkout_id == checkout_id
                && matches!(
                    &rec.op,
                    ClaimOp::Staged { path: p, kind: k }
                        if p == &path && announce_lock(*k) == announce_lock(kind)
                )
        });
        if can_promote {
            let rec = self.claims.get_mut(&claim_id).expect("checked");
            rec.op = ClaimOp::Announce {
                transfer_id,
                path: path.clone(),
                kind,
                content_hash,
            };
            self.index_transfer(transfer_id, claim_id);
            self.checkouts
                .get_mut(checkout_id)
                .expect("staged claim holds checkout entry")
                .announce_to_claim
                .insert(path, claim_id);
            claim_id
        } else {
            self.release(claim_id);
            self.record_announce(transfer_id, checkout_id, path, kind, content_hash)
        }
    }

    pub(super) fn record_delete(
        &mut self,
        checkout_id: &str,
        root: CanonicalPath,
        remaining: HashMap<TransferId, (CanonicalPath, Option<DirCasBasis>)>,
    ) {
        if !remaining.is_empty() {
            self.insert_claim(checkout_id, ClaimOp::Delete { root, remaining });
        }
    }

    pub(super) fn record_delete_dir_retry(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        dir_basis: DirCasBasis,
    ) -> ClaimId {
        if let Some(claim_id) = self.find_covering_delete(checkout_id, &path) {
            if let Some(ClaimRecord {
                op: ClaimOp::Delete { remaining, .. },
                ..
            }) = self.claims.get_mut(&claim_id)
            {
                remaining.insert(transfer_id, (path, Some(dir_basis)));
                self.index_transfer(transfer_id, claim_id);
                return claim_id;
            }
        }
        let mut remaining = HashMap::with_capacity(1);
        remaining.insert(transfer_id, (path.clone(), Some(dir_basis)));
        self.insert_claim(checkout_id, ClaimOp::Delete { root: path, remaining })
    }

    fn find_covering_delete(&self, checkout_id: &str, path: &CanonicalPath) -> Option<ClaimId> {
        let ck = self.checkouts.get(checkout_id)?;
        if ck.delete_roots.is_empty() {
            return None;
        }
        if let Some(&first) = ck.delete_roots.get(path).and_then(|v| v.first()) {
            return Some(first);
        }
        for anc in path.ancestors() {
            if let Some(&first) = ck.delete_roots.get(&anc).and_then(|v| v.first()) {
                return Some(first);
            }
        }
        None
    }

    pub(super) fn record_rename(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    ) -> ClaimId {
        self.insert_claim(
            checkout_id,
            ClaimOp::Rename {
                transfer_id,
                from,
                to,
                from_dir,
            },
        )
    }

    pub(super) fn record_recovery(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        epoch_id: EpochId,
        path: CanonicalPath,
    ) -> ClaimId {
        self.insert_claim(
            checkout_id,
            ClaimOp::Recovery {
                transfer_id,
                epoch_id,
                path,
            },
        )
    }

    pub(super) fn clear_recovery(&mut self, checkout_id: &str) {
        let Some(ids) = self.recovery_by_checkout.remove(checkout_id) else {
            return;
        };
        for claim_id in ids {
            let released = self.release(claim_id);
            debug_assert!(matches!(
                released,
                Some(ReleasedWork {
                    op: ClaimOp::Recovery { .. },
                    ..
                })
            ));
        }
    }

    pub(super) fn track_inbound_transfer(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
    ) -> ClaimId {
        self.drop_inbound_at_path(checkout_id, &path);
        let claim_id = self.insert_claim(
            checkout_id,
            ClaimOp::InboundTransfer {
                transfer_id,
                path: path.clone(),
                sidecar_policy,
            },
        );
        self.pending_bulk.track(
            transfer_id,
            transfer_id,
            checkout_id.to_string(),
            path,
            new,
            claim_id,
            Instant::now(),
        );
        claim_id
    }

    pub(super) fn prepare_inbound_bulk(&self, header: &BulkHeader) -> Option<EntryKind> {
        self.pending_bulk
            .matching_pending(&header.transfer_id, header)
            .map(|entry| entry.new.kind())
    }

    pub(super) fn finish_inbound_bulk(&mut self, outcome: ApplyBulkOutcome) -> InboundBulkFinish {
        match self.pending_bulk.finish(outcome) {
            FinishDecision::Commit { entry, verified } => {
                let released = self
                    .release(entry.extra)
                    .expect("pending_bulk entry missing authoritative claim");
                let ClaimOp::InboundTransfer { sidecar_policy, .. } = released.op else {
                    unreachable!("pending_bulk claim must be InboundTransfer");
                };
                InboundBulkFinish::Commit {
                    checkout_id: entry.checkout_id,
                    path: entry.path,
                    new: entry.new,
                    sidecar_policy,
                    verified,
                }
            }
            FinishDecision::CheckLive {
                transfer_id,
                checkout_id,
                path,
                want_hash,
                ..
            } => InboundBulkFinish::CheckLive {
                transfer_id,
                checkout_id,
                path,
                want_hash,
            },
            FinishDecision::Retry(msg) => InboundBulkFinish::Retry(msg),
            FinishDecision::Failed {
                id,
                checkout_id,
                path,
                failure,
            } => {
                let released = if self.pending_bulk.get(&id).is_none() {
                    self.cancel_inbound_transfer_if_matches(id, &checkout_id, &path)
                } else {
                    false
                };
                InboundBulkFinish::Failed {
                    id,
                    checkout_id,
                    path,
                    failure,
                    released,
                }
            }
        }
    }

    pub(super) fn cancel_inbound_transfer_if_matches(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        let Some(&claim_id) = self.transfer_to_claim.get(&transfer_id) else {
            return false;
        };
        let matches = self.claims.get(&claim_id).is_some_and(|rec| {
            rec.checkout_id == checkout_id
                && matches!(
                    &rec.op,
                    ClaimOp::InboundTransfer {
                        transfer_id: tid,
                        path: p,
                        ..
                    } if *tid == transfer_id && p == path
                )
        });
        matches && self.release(claim_id).is_some()
    }

    pub(super) fn drop_inbound_at_path(&mut self, checkout_id: &str, path: &CanonicalPath) {
        for transfer_id in self.pending_bulk.remove_by_slot(&(), checkout_id, path) {
            if let Some(&claim_id) = self.transfer_to_claim.get(&transfer_id) {
                self.release(claim_id);
            }
        }
    }

    pub(super) fn clear_inbound_under(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        for (_transfer_id, entry) in self
            .pending_bulk
            .remove_by_checkout_under(&(), checkout_id, prefix)
        {
            self.release(entry.extra);
        }
        let pull_claims: Vec<ClaimId> = self
            .checkouts
            .get(checkout_id)
            .map(|ck| {
                ck.pull_to_claim
                    .iter()
                    .filter_map(|(path, &claim_id)| prefix.covers(path).then_some(claim_id))
                    .collect()
            })
            .unwrap_or_default();
        for claim_id in pull_claims {
            self.release(claim_id);
        }
    }

    pub(super) fn insert_inbound_pull(&mut self, checkout_id: &str, path: CanonicalPath) -> bool {
        if self
            .checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.pull_to_claim.contains_key(&path))
        {
            return false;
        }
        self.insert_claim(checkout_id, ClaimOp::InboundPull { path });
        true
    }

    pub(super) fn remove_inbound_pull(&mut self, checkout_id: &str, path: &CanonicalPath) -> bool {
        let Some(claim_id) = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.pull_to_claim.get(path).copied())
        else {
            return false;
        };
        self.release(claim_id).is_some()
    }

    /// Atomically validate and consume a single transfer-bearing operation from
    /// an inbound `TransferResult`. Mismatched `(checkout_id, path)` or
    /// disallowed outcomes (e.g. `Accepted`/`Rejected` on `InboundTransfer`)
    /// return `None` without mutating any state.
    pub(super) fn settle_transfer(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        outcome: &TransferOutcome,
    ) -> Option<SettledOperation> {
        if id.is_none() {
            return None;
        }
        let &claim_id = self.transfer_to_claim.get(&id)?;
        enum Action {
            Release,
            Inbound,
            DeleteStep {
                checkout_id: String,
                path: CanonicalPath,
                dir_basis: Option<DirCasBasis>,
                now_empty: bool,
            },
            Ignore,
        }
        let action = match self.claims.get_mut(&claim_id) {
            Some(rec) if rec.checkout_id != checkout_id => Action::Ignore,
            Some(ClaimRecord {
                op:
                    ClaimOp::InboundTransfer {
                        transfer_id,
                        path: p,
                        ..
                    },
                ..
            }) if *transfer_id == id && p == path => Action::Inbound,
            Some(ClaimRecord {
                op:
                    ClaimOp::Announce {
                        transfer_id,
                        path: p,
                        ..
                    },
                ..
            }) if *transfer_id == id && p == path => Action::Release,
            Some(ClaimRecord {
                op:
                    ClaimOp::Rename {
                        transfer_id,
                        from,
                        to,
                        ..
                    },
                ..
            }) if *transfer_id == id && (path == from || path == to) => Action::Release,
            Some(ClaimRecord {
                op:
                    ClaimOp::Recovery {
                        transfer_id,
                        path: p,
                        ..
                    },
                ..
            }) if *transfer_id == id && p == path => Action::Release,
            Some(ClaimRecord {
                checkout_id: rec_ck,
                op: ClaimOp::Delete { remaining, .. },
            }) => {
                if remaining.get(&id).is_some_and(|(p, _)| p == path) {
                    let (entry_path, dir_basis) = remaining.remove(&id).expect("checked");
                    self.transfer_to_claim.remove(&id);
                    Action::DeleteStep {
                        checkout_id: rec_ck.clone(),
                        path: entry_path,
                        dir_basis,
                        now_empty: remaining.is_empty(),
                    }
                } else {
                    Action::Ignore
                }
            }
            _ => Action::Ignore,
        };

        match action {
            Action::Ignore => None,
            Action::Inbound => {
                let entry = self
                    .pending_bulk
                    .settle_matching(&id, checkout_id, path, outcome)?;
                debug_assert_eq!(entry.extra, claim_id);
                let released = self.release(claim_id);
                debug_assert!(matches!(
                    released,
                    Some(ReleasedWork {
                        op: ClaimOp::InboundTransfer { .. },
                        ..
                    })
                ));
                Some(SettledOperation::Inbound {
                    checkout_id: entry.checkout_id,
                    path: entry.path,
                })
            }
            Action::DeleteStep {
                checkout_id,
                path,
                dir_basis,
                now_empty,
            } => {
                if now_empty {
                    self.release(claim_id);
                }
                Some(SettledOperation::Delete {
                    checkout_id,
                    path,
                    dir_basis,
                })
            }
            Action::Release => {
                let released = self.release(claim_id)?;
                match released.op {
                    ClaimOp::Announce { path, .. } => Some(SettledOperation::Announce {
                        checkout_id: released.checkout_id,
                        path,
                    }),
                    ClaimOp::Rename {
                        from, to, from_dir, ..
                    } => Some(SettledOperation::Rename {
                        checkout_id: released.checkout_id,
                        from,
                        to,
                        from_dir,
                    }),
                    ClaimOp::Recovery { epoch_id, path, .. } => Some(SettledOperation::Recovery {
                        checkout_id: released.checkout_id,
                        epoch_id,
                        path,
                    }),
                    _ => None,
                }
            }
        }
    }

    pub(super) fn abort_outbound_fulfill(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> AbortedFulfill {
        let Some(&claim_id) = self.transfer_to_claim.get(&transfer_id) else {
            return AbortedFulfill::None;
        };
        let kind = self.claims.get(&claim_id).and_then(|rec| {
            if rec.checkout_id != checkout_id {
                return None;
            }
            match &rec.op {
                ClaimOp::Announce {
                    transfer_id: tid,
                    path: p,
                    content_hash,
                    ..
                } if *tid == transfer_id && p == path && *content_hash == want_hash => {
                    Some(AbortedFulfill::Announce)
                }
                ClaimOp::Recovery {
                    transfer_id: tid,
                    path: p,
                    ..
                } if *tid == transfer_id && p == path => Some(AbortedFulfill::Recovery),
                _ => None,
            }
        });
        match kind {
            Some(aborted) => {
                self.release(claim_id);
                aborted
            }
            None => AbortedFulfill::None,
        }
    }

    pub(super) fn clear_all(&mut self) {
        self.claims.clear();
        self.checkouts.clear();
        self.transfer_to_claim.clear();
        self.recovery_by_checkout.clear();
        self.pending_bulk.clear();
        self.rename_count = 0;
        self.pull_count = 0;
        self.dirty.clear();
        self.rename_hints.clear();
    }

    pub(super) fn clear_outbound_checkout(&mut self, checkout_id: &str) {
        if self.checkouts.contains_key(checkout_id) {
            let ids: Vec<ClaimId> = self
                .claims
                .iter()
                .filter_map(|(&id, rec)| {
                    (rec.checkout_id == checkout_id && rec.op.is_steady_outbound()).then_some(id)
                })
                .collect();
            for id in ids {
                self.release(id);
            }
        }
        self.dirty.retain(|(ck, _, _), _| ck != checkout_id);
        self.rename_hints.drop_checkout(checkout_id);
    }

    pub(super) fn clear_outbound_under(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        if self
            .checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.trie.conflicts_with(prefix, LockKind::Subtree))
        {
            let ids: Vec<ClaimId> = self
                .claims
                .iter()
                .filter_map(|(&id, rec)| {
                    (rec.checkout_id == checkout_id
                        && rec.op.is_steady_outbound()
                        && rec.op.conflicts_with(prefix, LockKind::Subtree))
                    .then_some(id)
                })
                .collect();
            for id in ids {
                self.release(id);
            }
        }
        if !self.dirty.is_empty() {
            self.dirty
                .retain(|(ck, _, p), _| !(ck == checkout_id && prefixes_overlap(prefix, p)));
        }
        self.rename_hints.retain_for_checkout(checkout_id, |h| {
            prefixes_overlap(prefix, &h.from) || prefixes_overlap(prefix, &h.to)
        });
    }

    pub(super) fn drop_checkout(&mut self, checkout_id: &str) {
        if self.checkouts.contains_key(checkout_id)
            || self.recovery_by_checkout.contains_key(checkout_id)
        {
            let ids: Vec<ClaimId> = self
                .claims
                .iter()
                .filter_map(|(&id, rec)| (rec.checkout_id == checkout_id).then_some(id))
                .collect();
            for id in ids {
                self.release(id);
            }
        }
        self.dirty.retain(|(ck, _, _), _| ck != checkout_id);
        self.rename_hints.drop_checkout(checkout_id);
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.claims.is_empty()
            && self.checkouts.is_empty()
            && self.transfer_to_claim.is_empty()
            && self.recovery_by_checkout.is_empty()
            && self.pending_bulk.len() == 0
            && self.rename_count == 0
            && self.pull_count == 0
    }

    #[cfg(test)]
    pub(super) fn transfer_count(&self) -> usize {
        self.transfer_to_claim.len()
    }

    #[cfg(test)]
    pub(super) fn contains_transfer(&self, id: TransferId) -> bool {
        self.transfer_to_claim.contains_key(&id)
    }

    #[cfg(test)]
    pub(super) fn claim_checkouts(&self) -> impl Iterator<Item = &str> {
        self.claims.values().map(|rec| rec.checkout_id.as_str())
    }

    #[cfg(test)]
    pub(super) fn recovery_ops(
        &self,
    ) -> impl Iterator<Item = (&str, TransferId, EpochId, &CanonicalPath)> {
        self.claims.values().filter_map(|rec| match &rec.op {
            ClaimOp::Recovery {
                transfer_id,
                epoch_id,
                path,
            } => Some((rec.checkout_id.as_str(), *transfer_id, *epoch_id, path)),
            _ => None,
        })
    }

    #[cfg(test)]
    pub(super) fn assert_invariants(&self) {
        self.pending_bulk.assert_index_invariants();

        let mut expected_tries: HashMap<String, CheckoutLockTrie> = HashMap::new();
        let mut expected_hashing: HashMap<(String, CanonicalPath), ClaimId> = HashMap::new();
        let mut expected_announce: HashMap<(String, CanonicalPath), ClaimId> = HashMap::new();
        let mut expected_pulls: HashMap<(String, CanonicalPath), ClaimId> = HashMap::new();
        let mut expected_delete_roots: HashMap<(String, CanonicalPath), HashSet<ClaimId>> =
            HashMap::new();
        let mut expected_transfers: HashMap<TransferId, ClaimId> = HashMap::new();
        let mut expected_recovery: HashMap<String, HashSet<ClaimId>> = HashMap::new();
        let mut expected_inbound_bulk: HashMap<TransferId, (String, CanonicalPath, ClaimId)> =
            HashMap::new();
        let mut expected_renames = 0usize;
        let mut expected_pull_count = 0usize;

        for (&claim_id, rec) in &self.claims {
            let structural = rec.op.is_structural();
            if rec.op.has_locks() {
                let trie = expected_tries.entry(rec.checkout_id.clone()).or_default();
                rec.op
                    .for_each_lock(|path, kind| trie.insert(path, kind, structural));
            }
            match &rec.op {
                ClaimOp::Hashing { path } => {
                    assert!(
                        expected_hashing
                            .insert((rec.checkout_id.clone(), path.clone()), claim_id)
                            .is_none()
                    );
                }
                ClaimOp::Staged { .. } => {}
                ClaimOp::Announce {
                    transfer_id, path, ..
                } => {
                    assert!(!transfer_id.is_none());
                    assert!(expected_transfers.insert(*transfer_id, claim_id).is_none());
                    assert!(
                        expected_announce
                            .insert((rec.checkout_id.clone(), path.clone()), claim_id)
                            .is_none()
                    );
                }
                ClaimOp::Delete { root, remaining } => {
                    assert!(!remaining.is_empty(), "empty Delete claim left in registry");
                    expected_delete_roots
                        .entry((rec.checkout_id.clone(), root.clone()))
                        .or_default()
                        .insert(claim_id);
                    for &tid in remaining.keys() {
                        assert!(!tid.is_none());
                        assert!(expected_transfers.insert(tid, claim_id).is_none());
                    }
                }
                ClaimOp::Rename { transfer_id, .. } => {
                    assert!(!transfer_id.is_none());
                    assert!(expected_transfers.insert(*transfer_id, claim_id).is_none());
                    expected_renames += 1;
                }
                ClaimOp::Recovery { transfer_id, .. } => {
                    assert!(!transfer_id.is_none());
                    assert!(expected_transfers.insert(*transfer_id, claim_id).is_none());
                    assert!(
                        expected_recovery
                            .entry(rec.checkout_id.clone())
                            .or_default()
                            .insert(claim_id)
                    );
                }
                ClaimOp::InboundTransfer {
                    transfer_id, path, ..
                } => {
                    assert!(!transfer_id.is_none());
                    assert!(expected_transfers.insert(*transfer_id, claim_id).is_none());
                    assert!(
                        expected_inbound_bulk
                            .insert(
                                *transfer_id,
                                (rec.checkout_id.clone(), path.clone(), claim_id),
                            )
                            .is_none()
                    );
                }
                ClaimOp::InboundPull { path } => {
                    assert!(
                        expected_pulls
                            .insert((rec.checkout_id.clone(), path.clone()), claim_id)
                            .is_none()
                    );
                    expected_pull_count += 1;
                }
            }
        }

        assert_eq!(self.rename_count, expected_renames);
        assert_eq!(self.pull_count, expected_pull_count);
        assert_eq!(self.transfer_to_claim, expected_transfers);
        assert_eq!(self.recovery_by_checkout, expected_recovery);
        for (ck_id, set) in &self.recovery_by_checkout {
            assert!(!set.is_empty(), "empty recovery set left for {ck_id}");
        }

        assert_eq!(self.checkouts.len(), expected_tries.len());
        let mut actual_hashing = 0usize;
        let mut actual_announce = 0usize;
        let mut actual_pulls = 0usize;
        let mut actual_delete_roots = 0usize;
        for (ck_id, ck) in &self.checkouts {
            assert!(!ck.is_empty(), "empty CheckoutLocks left for {ck_id}");
            ck.trie.assert_pruned();
            assert_eq!(
                &ck.trie,
                expected_tries.get(ck_id).expect("expected trie"),
                "trie diverged from claims for checkout {ck_id}"
            );
            for (path, &cid) in &ck.hashing_to_claim {
                assert_eq!(
                    expected_hashing.get(&(ck_id.clone(), path.clone())),
                    Some(&cid)
                );
                actual_hashing += 1;
            }
            for (path, &cid) in &ck.announce_to_claim {
                assert_eq!(
                    expected_announce.get(&(ck_id.clone(), path.clone())),
                    Some(&cid)
                );
                actual_announce += 1;
            }
            for (path, &cid) in &ck.pull_to_claim {
                assert_eq!(
                    expected_pulls.get(&(ck_id.clone(), path.clone())),
                    Some(&cid)
                );
                actual_pulls += 1;
            }
            for (root, ids) in &ck.delete_roots {
                assert!(!ids.is_empty(), "empty delete_roots vec left for {root:?}");
                let expected_set = expected_delete_roots
                    .get(&(ck_id.clone(), root.clone()))
                    .expect("unexpected delete_roots entry");
                let actual_set: HashSet<ClaimId> = ids.iter().copied().collect();
                assert_eq!(
                    actual_set.len(),
                    ids.len(),
                    "duplicate ClaimId in delete_roots"
                );
                assert_eq!(&actual_set, expected_set);
                actual_delete_roots += 1;
            }
        }
        assert_eq!(actual_hashing, expected_hashing.len());
        assert_eq!(actual_announce, expected_announce.len());
        assert_eq!(actual_pulls, expected_pulls.len());
        assert_eq!(actual_delete_roots, expected_delete_roots.len());

        assert_eq!(self.pending_bulk.len(), expected_inbound_bulk.len());
        for entry in self.pending_bulk.values() {
            assert_eq!(
                expected_inbound_bulk.get(&entry.transfer_id),
                Some(&(entry.checkout_id.clone(), entry.path.clone(), entry.extra)),
                "pending_bulk entry {:?} diverged from claims",
                entry.transfer_id
            );
        }
    }
}
