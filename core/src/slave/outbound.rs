use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::hash::{ContentHash, FileNode};
use crate::hashing::{HashKey, HashNeed, HashPlan};
use crate::meta::{self, EntryKind, FileMetadata, Inspected};
use crate::path::CanonicalPath;
use crate::protocol::{ProtocolMessage, TransferId};
use crate::recovery::prefixes_overlap;
use crate::watch::LocalEvent;

use super::{PendingOperation, Slave, SlaveError, StagedAnnounce, is_reserved};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DirtyMode {
    pub(super) recurse_dirs: bool,
    pub(super) skip_unchanged: bool,
    pub(super) force_rehash: bool,
}

impl DirtyMode {
    const fn new(recurse_dirs: bool, skip_unchanged: bool, force_rehash: bool) -> Self {
        Self {
            recurse_dirs,
            skip_unchanged,
            force_rehash,
        }
    }

    pub(super) const CHANGED: Self = Self::new(true, false, true);
    pub(super) const RECONCILE: Self = Self::new(true, false, false);
    pub(super) const METADATA: Self = Self::new(false, true, false);
    pub(super) const CHILD_SCAN: Self = Self::new(true, true, false);
    pub(super) const SINGLE_ENTRY: Self = Self::new(false, false, false);

    pub(super) fn merge(self, other: Self) -> Self {
        Self {
            recurse_dirs: self.recurse_dirs || other.recurse_dirs,
            skip_unchanged: self.skip_unchanged && other.skip_unchanged,
            force_rehash: self.force_rehash || other.force_rehash,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RenameHint {
    pub(super) checkout_id: String,
    pub(super) from: CanonicalPath,
    pub(super) to: CanonicalPath,
}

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

fn announce_lock(kind: EntryKind) -> LockKind {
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
    fn node_count(&self) -> usize {
        self.root.node_count()
    }

    #[cfg(test)]
    fn assert_pruned(&self) {
        self.root.assert_pruned();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct ClaimId(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Blocked;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum InboundLockKind {
    Transfer {
        id: TransferId,
        path: CanonicalPath,
    },
    Pull {
        path: CanonicalPath,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ClaimOp {
    Hashing {
        path: CanonicalPath,
    },
    Announce {
        id: TransferId,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    },
    Delete {
        root: CanonicalPath,
        remaining: HashMap<TransferId, (CanonicalPath, Option<DirCasBasis>)>,
    },
    Rename {
        id: TransferId,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    },
    Staged {
        path: CanonicalPath,
        kind: EntryKind,
    },
    Inbound(InboundLockKind),
}

impl ClaimOp {
    fn is_structural(&self) -> bool {
        matches!(self, Self::Delete { .. } | Self::Rename { .. })
    }

    fn is_inbound(&self) -> bool {
        matches!(self, Self::Inbound(_))
    }

    fn collect_transfer_ids(&self, out: &mut Vec<TransferId>) {
        match self {
            Self::Announce { id, .. }
            | Self::Rename { id, .. }
            | Self::Inbound(InboundLockKind::Transfer { id, .. }) => out.push(*id),
            Self::Delete { remaining, .. } => out.extend(remaining.keys().copied()),
            Self::Hashing { .. }
            | Self::Staged { .. }
            | Self::Inbound(InboundLockKind::Pull { .. }) => {}
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct LockRequest {
    pub(super) checkout_id: String,
    pub(super) locks: Vec<(CanonicalPath, LockKind)>,
    pub(super) op: ClaimOp,
}

impl LockRequest {
    pub(super) fn hashing(checkout_id: String, path: CanonicalPath) -> Self {
        Self {
            checkout_id,
            locks: vec![(path.clone(), LockKind::Subtree)],
            op: ClaimOp::Hashing { path },
        }
    }

    pub(super) fn announce(
        checkout_id: String,
        id: TransferId,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    ) -> Self {
        Self {
            checkout_id,
            locks: vec![(path.clone(), announce_lock(kind))],
            op: ClaimOp::Announce {
                id,
                path,
                kind,
                content_hash,
            },
        }
    }

    pub(super) fn delete(
        checkout_id: String,
        root: CanonicalPath,
        remaining: HashMap<TransferId, (CanonicalPath, Option<DirCasBasis>)>,
    ) -> Self {
        Self {
            checkout_id,
            locks: vec![(root.clone(), LockKind::Subtree)],
            op: ClaimOp::Delete { root, remaining },
        }
    }

    pub(super) fn rename(
        checkout_id: String,
        id: TransferId,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    ) -> Self {
        Self {
            checkout_id,
            locks: vec![
                (from.clone(), LockKind::Subtree),
                (to.clone(), LockKind::Subtree),
            ],
            op: ClaimOp::Rename {
                id,
                from,
                to,
                from_dir,
            },
        }
    }

    pub(super) fn staged(checkout_id: String, path: CanonicalPath, kind: EntryKind) -> Self {
        Self {
            checkout_id,
            locks: vec![(path.clone(), announce_lock(kind))],
            op: ClaimOp::Staged { path, kind },
        }
    }

    pub(super) fn inbound_transfer(
        checkout_id: String,
        id: TransferId,
        path: CanonicalPath,
    ) -> Self {
        Self {
            checkout_id,
            locks: vec![(path.clone(), LockKind::Subtree)],
            op: ClaimOp::Inbound(InboundLockKind::Transfer { id, path }),
        }
    }

    pub(super) fn inbound_pull(checkout_id: String, path: CanonicalPath) -> Self {
        Self {
            checkout_id,
            locks: vec![(path.clone(), LockKind::Subtree)],
            op: ClaimOp::Inbound(InboundLockKind::Pull { path }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReleasedWork {
    pub(super) claim_id: ClaimId,
    pub(super) checkout_id: String,
    pub(super) op: ClaimOp,
}

struct ClaimRecord {
    checkout_id: String,
    locks: Vec<(CanonicalPath, LockKind)>,
    op: ClaimOp,
}

impl ClaimRecord {
    fn conflicts_with(&self, path: &CanonicalPath, kind: LockKind) -> bool {
        self.locks
            .iter()
            .any(|(lock_path, lock_kind)| locks_conflict(lock_path, *lock_kind, path, kind))
    }
}

#[derive(Default)]
struct CheckoutLocks {
    trie: CheckoutLockTrie,
    hashing_to_claim: HashMap<CanonicalPath, ClaimId>,
    announce_to_claim: HashMap<CanonicalPath, ClaimId>,
    inbound_pull_to_claim: HashMap<CanonicalPath, ClaimId>,
    inbound_transfer_by_path: HashMap<CanonicalPath, Vec<TransferId>>,
    delete_roots: HashMap<CanonicalPath, Vec<ClaimId>>,
}

impl CheckoutLocks {
    fn is_empty(&self) -> bool {
        self.trie.is_empty()
            && self.hashing_to_claim.is_empty()
            && self.announce_to_claim.is_empty()
            && self.inbound_pull_to_claim.is_empty()
            && self.inbound_transfer_by_path.is_empty()
            && self.delete_roots.is_empty()
    }
}

/// Unified checkout-scoped path lock index for all in-flight outbound claims,
/// staged batch entries, hashing work, and authoritative inbound transfers/pulls.
pub(super) struct PathLockIndex {
    next_claim_id: u64,
    checkouts: HashMap<String, CheckoutLocks>,
    claims: HashMap<ClaimId, ClaimRecord>,
    transfer_to_claim: HashMap<TransferId, ClaimId>,
    rename_count: usize,
}

impl PathLockIndex {
    pub(super) fn new() -> Self {
        Self {
            next_claim_id: 1,
            checkouts: HashMap::new(),
            claims: HashMap::new(),
            transfer_to_claim: HashMap::new(),
            rename_count: 0,
        }
    }

    pub(super) fn acquire(&mut self, request: LockRequest) -> Result<ClaimId, Blocked> {
        if let Some(ck) = self.checkouts.get(&request.checkout_id) {
            for (path, kind) in &request.locks {
                if ck.trie.conflicts_with(path, *kind) {
                    return Err(Blocked);
                }
            }
        }
        Ok(self.insert_claim(request))
    }

    pub(super) fn acquire_authoritative(&mut self, request: LockRequest) -> ClaimId {
        self.insert_claim(request)
    }

    fn insert_claim(&mut self, request: LockRequest) -> ClaimId {
        let claim_id = ClaimId(self.next_claim_id);
        self.next_claim_id = self.next_claim_id.checked_add(1).expect("ClaimId overflow");
        let structural = request.op.is_structural();
        let ck = self
            .checkouts
            .entry(request.checkout_id.clone())
            .or_default();
        for (path, kind) in &request.locks {
            ck.trie.insert(path, *kind, structural);
        }
        match &request.op {
            ClaimOp::Hashing { path } => {
                ck.hashing_to_claim.insert(path.clone(), claim_id);
            }
            ClaimOp::Announce { id, path, .. } => {
                self.transfer_to_claim.insert(*id, claim_id);
                ck.announce_to_claim.insert(path.clone(), claim_id);
            }
            ClaimOp::Delete { root, remaining } => {
                for &tid in remaining.keys() {
                    self.transfer_to_claim.insert(tid, claim_id);
                }
                ck.delete_roots
                    .entry(root.clone())
                    .or_default()
                    .push(claim_id);
            }
            ClaimOp::Rename { id, .. } => {
                self.transfer_to_claim.insert(*id, claim_id);
                self.rename_count += 1;
            }
            ClaimOp::Staged { .. } => {}
            ClaimOp::Inbound(InboundLockKind::Transfer { id, path }) => {
                self.transfer_to_claim.insert(*id, claim_id);
                ck.inbound_transfer_by_path
                    .entry(path.clone())
                    .or_default()
                    .push(*id);
            }
            ClaimOp::Inbound(InboundLockKind::Pull { path }) => {
                ck.inbound_pull_to_claim.insert(path.clone(), claim_id);
            }
        }
        self.claims.insert(
            claim_id,
            ClaimRecord {
                checkout_id: request.checkout_id,
                locks: request.locks,
                op: request.op,
            },
        );
        claim_id
    }

    pub(super) fn release(&mut self, claim_id: ClaimId) -> Option<ReleasedWork> {
        let record = self.claims.remove(&claim_id)?;
        let structural = record.op.is_structural();
        if let Some(ck) = self.checkouts.get_mut(&record.checkout_id) {
            for (path, kind) in &record.locks {
                ck.trie.remove(path, *kind, structural);
            }
            match &record.op {
                ClaimOp::Hashing { path } => {
                    if ck.hashing_to_claim.get(path) == Some(&claim_id) {
                        ck.hashing_to_claim.remove(path);
                    }
                }
                ClaimOp::Announce { id, path, .. } => {
                    if self.transfer_to_claim.get(id) == Some(&claim_id) {
                        self.transfer_to_claim.remove(id);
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
                ClaimOp::Rename { id, .. } => {
                    if self.transfer_to_claim.get(id) == Some(&claim_id) {
                        self.transfer_to_claim.remove(id);
                    }
                    self.rename_count = self
                        .rename_count
                        .checked_sub(1)
                        .expect("rename_count underflow");
                }
                ClaimOp::Staged { .. } => {}
                ClaimOp::Inbound(InboundLockKind::Transfer { id, path }) => {
                    if self.transfer_to_claim.get(id) == Some(&claim_id) {
                        self.transfer_to_claim.remove(id);
                    }
                    if let Some(tids) = ck.inbound_transfer_by_path.get_mut(path) {
                        tids.retain(|t| t != id);
                        if tids.is_empty() {
                            ck.inbound_transfer_by_path.remove(path);
                        }
                    }
                }
                ClaimOp::Inbound(InboundLockKind::Pull { path }) => {
                    if ck.inbound_pull_to_claim.get(path) == Some(&claim_id) {
                        ck.inbound_pull_to_claim.remove(path);
                    }
                }
            }
            if ck.is_empty() {
                self.checkouts.remove(&record.checkout_id);
            }
        }
        Some(ReleasedWork {
            claim_id,
            checkout_id: record.checkout_id,
            op: record.op,
        })
    }

    pub(super) fn conflicts_with(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        kind: LockKind,
    ) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.trie.conflicts_with(path, kind))
    }

    pub(super) fn has_structural_cover(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.trie.has_structural_cover(path))
    }

    pub(super) fn rename_count(&self) -> usize {
        self.rename_count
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

    pub(super) fn record_announce(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    ) -> (ClaimId, Option<TransferId>) {
        let replaced = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.announce_to_claim.get(&path).copied())
            .and_then(|prev| self.release(prev))
            .and_then(|work| match work.op {
                ClaimOp::Announce { id, .. } => Some(id),
                _ => None,
            });
        let claim_id = self.acquire_authoritative(LockRequest::announce(
            checkout_id.to_string(),
            id,
            path,
            kind,
            content_hash,
        ));
        (claim_id, replaced)
    }

    pub(super) fn promote_staged_to_announce(
        &mut self,
        claim_id: ClaimId,
        id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    ) -> (ClaimId, Option<TransferId>) {
        let mut replaced = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.announce_to_claim.get(&path).copied())
            .filter(|&prev| prev != claim_id)
            .and_then(|prev| self.release(prev))
            .and_then(|work| match work.op {
                ClaimOp::Announce { id, .. } => Some(id),
                _ => None,
            });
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
                id,
                path: path.clone(),
                kind,
                content_hash,
            };
            self.transfer_to_claim.insert(id, claim_id);
            self.checkouts
                .get_mut(checkout_id)
                .expect("staged claim holds checkout entry")
                .announce_to_claim
                .insert(path, claim_id);
            (claim_id, replaced)
        } else {
            self.release(claim_id);
            let (new_claim, also_replaced) =
                self.record_announce(id, checkout_id, path, kind, content_hash);
            if replaced.is_none() {
                replaced = also_replaced;
            }
            (new_claim, replaced)
        }
    }

    pub(super) fn record_delete_dir_retry(
        &mut self,
        id: TransferId,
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
                remaining.insert(id, (path, Some(dir_basis)));
                self.transfer_to_claim.insert(id, claim_id);
                return claim_id;
            }
        }
        let mut remaining = HashMap::with_capacity(1);
        remaining.insert(id, (path.clone(), Some(dir_basis)));
        self.acquire_authoritative(LockRequest::delete(
            checkout_id.to_string(),
            path,
            remaining,
        ))
    }

    fn find_covering_delete(&self, checkout_id: &str, path: &CanonicalPath) -> Option<ClaimId> {
        let ck = self.checkouts.get(checkout_id)?;
        if ck.delete_roots.is_empty() {
            return None;
        }
        if let Some(ids) = ck.delete_roots.get(path) {
            if let Some(&first) = ids.first() {
                return Some(first);
            }
        }
        for anc in path.ancestors() {
            if let Some(ids) = ck.delete_roots.get(&anc) {
                if let Some(&first) = ids.first() {
                    return Some(first);
                }
            }
        }
        None
    }

    pub(super) fn take_outbound_by_transfer_id(&mut self, id: TransferId) -> ResolvedClaim {
        if id.is_none() {
            return ResolvedClaim::None;
        }
        let Some(&claim_id) = self.transfer_to_claim.get(&id) else {
            return ResolvedClaim::None;
        };
        enum Action {
            Release,
            DeleteStep {
                checkout_id: String,
                path: CanonicalPath,
                dir_basis: Option<DirCasBasis>,
                now_empty: bool,
            },
            Ignore,
        }
        let action = match self.claims.get_mut(&claim_id) {
            Some(ClaimRecord {
                checkout_id,
                op: ClaimOp::Delete { remaining, .. },
                ..
            }) => {
                if let Some((path, dir_basis)) = remaining.remove(&id) {
                    self.transfer_to_claim.remove(&id);
                    Action::DeleteStep {
                        checkout_id: checkout_id.clone(),
                        path,
                        dir_basis,
                        now_empty: remaining.is_empty(),
                    }
                } else {
                    Action::Ignore
                }
            }
            Some(ClaimRecord {
                op: ClaimOp::Announce { .. } | ClaimOp::Rename { .. },
                ..
            }) => Action::Release,
            _ => Action::Ignore,
        };
        match action {
            Action::DeleteStep {
                checkout_id,
                path,
                dir_basis,
                now_empty,
            } => {
                if now_empty {
                    self.release(claim_id);
                }
                ResolvedClaim::Delete {
                    checkout_id,
                    path,
                    dir_basis,
                }
            }
            Action::Release => match self.release(claim_id) {
                Some(ReleasedWork {
                    checkout_id,
                    op: ClaimOp::Announce { path, .. },
                    ..
                }) => ResolvedClaim::Announce { checkout_id, path },
                Some(ReleasedWork {
                    checkout_id,
                    op:
                        ClaimOp::Rename {
                            from,
                            to,
                            from_dir,
                            ..
                        },
                    ..
                }) => ResolvedClaim::Rename {
                    checkout_id,
                    from,
                    to,
                    from_dir,
                },
                _ => ResolvedClaim::None,
            },
            Action::Ignore => ResolvedClaim::None,
        }
    }

    pub(super) fn release_announce_by_id(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> bool {
        let Some(&claim_id) = self.transfer_to_claim.get(&transfer_id) else {
            return false;
        };
        let matches = self.claims.get(&claim_id).is_some_and(|rec| {
            rec.checkout_id == checkout_id
                && matches!(
                    &rec.op,
                    ClaimOp::Announce { id, path: p, content_hash, .. }
                        if *id == transfer_id && p == path && *content_hash == want_hash
                )
        });
        if matches {
            self.release(claim_id);
            true
        } else {
            false
        }
    }

    pub(super) fn release_inbound_transfer(&mut self, transfer_id: TransferId) -> bool {
        let Some(&claim_id) = self.transfer_to_claim.get(&transfer_id) else {
            return false;
        };
        let is_inbound = self.claims.get(&claim_id).is_some_and(|rec| {
            matches!(
                &rec.op,
                ClaimOp::Inbound(InboundLockKind::Transfer { id, .. }) if *id == transfer_id
            )
        });
        if is_inbound {
            self.release(claim_id).is_some()
        } else {
            false
        }
    }

    pub(super) fn release_inbound_pull(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        let Some(claim_id) = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.inbound_pull_to_claim.get(path).copied())
        else {
            return false;
        };
        self.release(claim_id).is_some()
    }

    pub(super) fn inbound_transfer_ids_at(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Vec<TransferId> {
        self.checkouts
            .get(checkout_id)
            .and_then(|ck| ck.inbound_transfer_by_path.get(path))
            .cloned()
            .unwrap_or_default()
    }

    pub(super) fn clear_all(&mut self) {
        self.checkouts.clear();
        self.claims.clear();
        self.transfer_to_claim.clear();
        self.rename_count = 0;
    }

    pub(super) fn clear_outbound_checkout(&mut self, checkout_id: &str) -> Vec<TransferId> {
        if !self.checkouts.contains_key(checkout_id) {
            return Vec::new();
        }
        let ids: Vec<ClaimId> = self
            .claims
            .iter()
            .filter_map(|(&id, rec)| {
                (rec.checkout_id == checkout_id && !rec.op.is_inbound()).then_some(id)
            })
            .collect();
        let mut released = Vec::new();
        for id in ids {
            if let Some(work) = self.release(id) {
                work.op.collect_transfer_ids(&mut released);
            }
        }
        released
    }

    pub(super) fn drop_checkout(&mut self, checkout_id: &str) -> Vec<TransferId> {
        if !self.checkouts.contains_key(checkout_id) {
            return Vec::new();
        }
        let ids: Vec<ClaimId> = self
            .claims
            .iter()
            .filter_map(|(&id, rec)| (rec.checkout_id == checkout_id).then_some(id))
            .collect();
        let mut released = Vec::new();
        for id in ids {
            if let Some(work) = self.release(id) {
                work.op.collect_transfer_ids(&mut released);
            }
        }
        released
    }

    pub(super) fn clear_outbound_under(
        &mut self,
        checkout_id: &str,
        prefix: &CanonicalPath,
    ) -> Vec<TransferId> {
        if !self.conflicts_with(checkout_id, prefix, LockKind::Subtree) {
            return Vec::new();
        }
        let ids: Vec<ClaimId> = self
            .claims
            .iter()
            .filter_map(|(&id, rec)| {
                (rec.checkout_id == checkout_id
                    && !rec.op.is_inbound()
                    && rec.conflicts_with(prefix, LockKind::Subtree))
                .then_some(id)
            })
            .collect();
        let mut released = Vec::new();
        for id in ids {
            if let Some(work) = self.release(id) {
                work.op.collect_transfer_ids(&mut released);
            }
        }
        released
    }

    #[cfg(test)]
    pub(super) fn transfer_operations(&self) -> HashMap<TransferId, PendingOperation> {
        let mut out = HashMap::new();
        for rec in self.claims.values() {
            match &rec.op {
                ClaimOp::Announce { id, path, .. } => {
                    out.insert(
                        *id,
                        PendingOperation::Announce {
                            checkout_id: rec.checkout_id.clone(),
                            path: path.clone(),
                        },
                    );
                }
                ClaimOp::Delete { remaining, .. } => {
                    for (&id, (path, _)) in remaining {
                        out.insert(
                            id,
                            PendingOperation::Delete {
                                checkout_id: rec.checkout_id.clone(),
                                path: path.clone(),
                            },
                        );
                    }
                }
                ClaimOp::Rename { id, from, to, .. } => {
                    out.insert(
                        *id,
                        PendingOperation::Rename {
                            checkout_id: rec.checkout_id.clone(),
                            from: from.clone(),
                            to: to.clone(),
                        },
                    );
                }
                ClaimOp::Inbound(InboundLockKind::Transfer { id, path }) => {
                    out.insert(
                        *id,
                        PendingOperation::Inbound {
                            checkout_id: rec.checkout_id.clone(),
                            path: path.clone(),
                        },
                    );
                }
                ClaimOp::Hashing { .. }
                | ClaimOp::Staged { .. }
                | ClaimOp::Inbound(InboundLockKind::Pull { .. }) => {}
            }
        }
        out
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.claims.is_empty()
            && self.checkouts.is_empty()
            && self.transfer_to_claim.is_empty()
            && self.rename_count == 0
    }

    #[cfg(test)]
    fn assert_invariants(&self) {
        let mut expected_tries: HashMap<String, CheckoutLockTrie> = HashMap::new();
        let mut expected_renames = 0usize;
        let mut expected_transfers = 0usize;
        for (&claim_id, rec) in &self.claims {
            let structural = rec.op.is_structural();
            let trie = expected_tries.entry(rec.checkout_id.clone()).or_default();
            for (path, kind) in &rec.locks {
                trie.insert(path, *kind, structural);
            }
            let ck = self
                .checkouts
                .get(&rec.checkout_id)
                .expect("claim checkout missing from checkouts map");
            match &rec.op {
                ClaimOp::Hashing { path } => {
                    assert_eq!(ck.hashing_to_claim.get(path), Some(&claim_id));
                }
                ClaimOp::Announce { id, path, .. } => {
                    assert_eq!(self.transfer_to_claim.get(id), Some(&claim_id));
                    assert_eq!(ck.announce_to_claim.get(path), Some(&claim_id));
                    expected_transfers += 1;
                }
                ClaimOp::Delete { root, remaining } => {
                    assert!(
                        ck.delete_roots
                            .get(root)
                            .is_some_and(|v| v.contains(&claim_id))
                    );
                    for tid in remaining.keys() {
                        assert_eq!(self.transfer_to_claim.get(tid), Some(&claim_id));
                        expected_transfers += 1;
                    }
                }
                ClaimOp::Rename { id, .. } => {
                    assert_eq!(self.transfer_to_claim.get(id), Some(&claim_id));
                    expected_transfers += 1;
                    expected_renames += 1;
                }
                ClaimOp::Staged { .. } => {}
                ClaimOp::Inbound(InboundLockKind::Transfer { id, path }) => {
                    assert_eq!(self.transfer_to_claim.get(id), Some(&claim_id));
                    assert!(
                        ck.inbound_transfer_by_path
                            .get(path)
                            .is_some_and(|v| v.contains(id))
                    );
                    expected_transfers += 1;
                }
                ClaimOp::Inbound(InboundLockKind::Pull { path }) => {
                    assert_eq!(ck.inbound_pull_to_claim.get(path), Some(&claim_id));
                }
            }
        }
        assert_eq!(self.rename_count, expected_renames);
        assert_eq!(self.transfer_to_claim.len(), expected_transfers);
        assert_eq!(self.checkouts.len(), expected_tries.len());
        for (ck_id, ck) in &self.checkouts {
            assert!(!ck.is_empty(), "empty CheckoutLocks left for {ck_id}");
            ck.trie.assert_pruned();
            assert_eq!(
                &ck.trie,
                expected_tries.get(ck_id).expect("expected trie"),
                "trie diverged from claims for checkout {ck_id}"
            );
        }
    }
}

#[derive(Default)]
struct RenameHintQueue {
    hints: VecDeque<RenameHint>,
    tries: HashMap<String, CheckoutLockTrie>,
}

impl RenameHintQueue {
    fn push_back(&mut self, hint: RenameHint) {
        if self.hints.back() != Some(&hint) {
            let trie = self.tries.entry(hint.checkout_id.clone()).or_default();
            trie.insert(&hint.from, LockKind::Subtree, true);
            trie.insert(&hint.to, LockKind::Subtree, true);
            self.hints.push_back(hint);
        }
    }

    fn take_all(&mut self) -> VecDeque<RenameHint> {
        self.tries.clear();
        std::mem::take(&mut self.hints)
    }

    fn conflicts_with(&self, checkout_id: &str, path: &CanonicalPath, kind: LockKind) -> bool {
        self.tries
            .get(checkout_id)
            .is_some_and(|trie| trie.conflicts_with(path, kind))
    }

    fn has_structural_cover(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.tries
            .get(checkout_id)
            .is_some_and(|trie| trie.has_structural_cover(path))
    }

    fn clear(&mut self) {
        self.hints.clear();
        self.tries.clear();
    }

    fn drop_checkout(&mut self, checkout_id: &str) {
        if self.tries.remove(checkout_id).is_some() {
            self.hints.retain(|h| h.checkout_id != checkout_id);
        }
    }

    fn retain_for_checkout(
        &mut self,
        checkout_id: &str,
        mut should_drop: impl FnMut(&RenameHint) -> bool,
    ) {
        let Some(trie) = self.tries.get_mut(checkout_id) else {
            return;
        };
        self.hints.retain(|h| {
            if h.checkout_id == checkout_id && should_drop(h) {
                trie.remove(&h.from, LockKind::Subtree, true);
                trie.remove(&h.to, LockKind::Subtree, true);
                false
            } else {
                true
            }
        });
        if trie.is_empty() {
            self.tries.remove(checkout_id);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ResolvedClaim {
    None,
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
}

/// Outbound CAS scheduler state: checkout-scoped path lock index,
/// parents-before-children dirty paths `(checkout_id, depth, path)`, and
/// trie-indexed queued rename hints.
pub(super) struct OutboundState {
    locks: PathLockIndex,
    dirty: BTreeMap<(String, usize, CanonicalPath), DirtyMode>,
    rename_hints: RenameHintQueue,
}

impl OutboundState {
    pub(super) fn new() -> Self {
        Self {
            locks: PathLockIndex::new(),
            dirty: BTreeMap::new(),
            rename_hints: RenameHintQueue::default(),
        }
    }

    pub(super) fn rename_count(&self) -> usize {
        self.locks.rename_count()
    }

    pub(super) fn mark_dirty(&mut self, checkout_id: &str, path: CanonicalPath, mode: DirtyMode) {
        let key = (checkout_id.to_string(), path.depth(), path);
        self.dirty
            .entry(key)
            .and_modify(|existing| *existing = existing.merge(mode))
            .or_insert(mode);
    }

    pub(super) fn pop_dirty(&mut self) -> Option<(String, CanonicalPath, DirtyMode)> {
        let ((checkout_id, _, path), mode) = self.dirty.pop_first()?;
        Some((checkout_id, path, mode))
    }

    pub(super) fn push_rename_hint(
        &mut self,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
    ) {
        self.rename_hints.push_back(RenameHint {
            checkout_id: checkout_id.to_string(),
            from,
            to,
        });
    }

    pub(super) fn record_hashing(&mut self, checkout_id: &str, path: CanonicalPath) -> bool {
        if self.has_hashing(checkout_id, &path) {
            return false;
        }
        self.locks
            .acquire_authoritative(LockRequest::hashing(checkout_id.to_string(), path));
        true
    }

    pub(super) fn has_hashing(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.locks.has_hashing(checkout_id, path)
    }

    pub(super) fn release_hashing(&mut self, checkout_id: &str, path: &CanonicalPath) {
        self.locks.release_hashing(checkout_id, path);
    }

    pub(super) fn acquire_staged(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
    ) -> Result<ClaimId, Blocked> {
        if self
            .rename_hints
            .conflicts_with(checkout_id, &path, announce_lock(kind))
        {
            return Err(Blocked);
        }
        self.locks
            .acquire(LockRequest::staged(checkout_id.to_string(), path, kind))
    }

    pub(super) fn release(&mut self, claim_id: ClaimId) -> Option<ReleasedWork> {
        self.locks.release(claim_id)
    }

    pub(super) fn promote_staged_to_announce(
        &mut self,
        claim_id: ClaimId,
        id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    ) -> Option<TransferId> {
        self.locks
            .promote_staged_to_announce(claim_id, id, checkout_id, path, kind, content_hash)
            .1
    }

    pub(super) fn record_announce(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
    ) -> Option<TransferId> {
        self.locks
            .record_announce(id, checkout_id, path, kind, content_hash)
            .1
    }

    pub(super) fn record_delete(
        &mut self,
        checkout_id: &str,
        root: CanonicalPath,
        remaining: HashMap<TransferId, (CanonicalPath, Option<DirCasBasis>)>,
    ) {
        if !remaining.is_empty() {
            self.locks.acquire_authoritative(LockRequest::delete(
                checkout_id.to_string(),
                root,
                remaining,
            ));
        }
    }

    pub(super) fn record_delete_dir_retry(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        dir_basis: DirCasBasis,
    ) {
        self.locks
            .record_delete_dir_retry(id, checkout_id, path, dir_basis);
    }

    pub(super) fn record_rename(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    ) {
        self.locks.acquire_authoritative(LockRequest::rename(
            checkout_id.to_string(),
            id,
            from,
            to,
            from_dir,
        ));
    }

    pub(super) fn record_inbound_transfer(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
    ) -> ClaimId {
        self.locks
            .acquire_authoritative(LockRequest::inbound_transfer(
                checkout_id.to_string(),
                id,
                path,
            ))
    }

    pub(super) fn release_inbound_transfer(&mut self, id: TransferId) -> bool {
        self.locks.release_inbound_transfer(id)
    }

    pub(super) fn inbound_transfer_ids_at(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Vec<TransferId> {
        self.locks.inbound_transfer_ids_at(checkout_id, path)
    }

    pub(super) fn record_inbound_pull(&mut self, checkout_id: &str, path: CanonicalPath) -> ClaimId {
        self.locks
            .acquire_authoritative(LockRequest::inbound_pull(checkout_id.to_string(), path))
    }

    pub(super) fn release_inbound_pull(&mut self, checkout_id: &str, path: &CanonicalPath) {
        self.locks.release_inbound_pull(checkout_id, path);
    }

    pub(super) fn is_blocked(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        lock: LockKind,
    ) -> bool {
        self.locks.conflicts_with(checkout_id, path, lock)
            || self.rename_hints.conflicts_with(checkout_id, path, lock)
    }

    pub(super) fn has_subtree_rename_or_delete(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        self.locks.has_structural_cover(checkout_id, path)
            || self.rename_hints.has_structural_cover(checkout_id, path)
    }

    pub(super) fn take_claim_by_id(&mut self, id: TransferId) -> ResolvedClaim {
        self.locks.take_outbound_by_transfer_id(id)
    }

    pub(super) fn release_announce_by_id(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> bool {
        self.locks
            .release_announce_by_id(transfer_id, checkout_id, path, want_hash)
    }

    pub(super) fn clear_all(&mut self) {
        self.locks.clear_all();
        self.dirty.clear();
        self.rename_hints.clear();
    }

    pub(super) fn clear_outbound_checkout(&mut self, checkout_id: &str) -> Vec<TransferId> {
        let released = self.locks.clear_outbound_checkout(checkout_id);
        self.dirty.retain(|(ck, _, _), _| ck != checkout_id);
        self.rename_hints.drop_checkout(checkout_id);
        released
    }

    pub(super) fn drop_checkout(&mut self, checkout_id: &str) -> Vec<TransferId> {
        let released = self.locks.drop_checkout(checkout_id);
        self.dirty.retain(|(ck, _, _), _| ck != checkout_id);
        self.rename_hints.drop_checkout(checkout_id);
        released
    }

    pub(super) fn clear_under(
        &mut self,
        checkout_id: &str,
        prefix: &CanonicalPath,
    ) -> Vec<TransferId> {
        let released = self.locks.clear_outbound_under(checkout_id, prefix);
        if !self.dirty.is_empty() {
            self.dirty
                .retain(|(ck, _, p), _| !(ck == checkout_id && prefixes_overlap(prefix, p)));
        }
        self.rename_hints.retain_for_checkout(checkout_id, |h| {
            prefixes_overlap(prefix, &h.from) || prefixes_overlap(prefix, &h.to)
        });
        released
    }

    #[cfg(test)]
    pub(super) fn transfer_operations(&self) -> HashMap<TransferId, PendingOperation> {
        self.locks.transfer_operations()
    }

    pub(super) fn clear_dirty_for_path(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        keep_strict_descendants: bool,
    ) {
        let superseded = |p: &CanonicalPath| {
            if keep_strict_descendants {
                p == path
            } else {
                path.covers(p)
            }
        };
        if !self.dirty.is_empty() {
            self.dirty
                .retain(|(ck, _, p), _| !(ck == checkout_id && superseded(p)));
        }
        self.rename_hints
            .retain_for_checkout(checkout_id, |h| superseded(&h.from) || superseded(&h.to));
    }
}

pub(super) enum StageMode<'a> {
    /// Batch staging during `drain_dirty_paths`: acquires a `Staged` lock in
    /// `PathLockIndex` so subsequent entries in the same batch see conflicts in O(depth).
    Locked(&'a mut Vec<StagedAnnounce>),
    /// Single-entry staging during `dispatch_path`: committed immediately on return.
    Direct(&'a mut Vec<StagedAnnounce>),
}

impl Slave {
    pub fn plan_local_batch(
        &mut self,
        checkout_id: &str,
        events: impl IntoIterator<Item = LocalEvent>,
    ) -> Result<HashPlan, SlaveError> {
        let _ = self.checkout(checkout_id)?;
        let mut count = 0usize;
        for event in events {
            match event {
                LocalEvent::Changed(path) | LocalEvent::Removed(path) => {
                    self.outbound
                        .mark_dirty(checkout_id, path, DirtyMode::CHANGED);
                }
                LocalEvent::Metadata(path) => {
                    self.outbound
                        .mark_dirty(checkout_id, path, DirtyMode::METADATA);
                }
                LocalEvent::Renamed { from, to } => {
                    self.outbound.push_rename_hint(checkout_id, from, to);
                }
            }
            count += 1;
        }
        let plan = self.pump_outbound()?;
        for _ in 0..count {
            self.status.local(None);
        }
        for msg in &plan.send {
            self.status.outbound(None, msg);
        }
        Ok(plan)
    }

    pub fn note_local_batch(
        &mut self,
        checkout_id: &str,
        events: impl IntoIterator<Item = LocalEvent>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let plan = self.plan_local_batch(checkout_id, events)?;
        self.drain_plan(plan)
    }

    /// Notify the slave that fulfilling a master `SignatureRequest` for
    /// `(transfer_id, checkout_id, path, want_hash)` aborted with `missing_hash`
    /// (e.g. the live file changed or vanished before the bulk read). Releases
    /// the matching in-flight announce claim, marks `path` for forced
    /// re-inspection, and pumps any newly unblocked outbound work.
    pub fn on_outbound_fulfill_aborted(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        if !self.checkouts.contains_key(checkout_id) {
            return Ok(Vec::new());
        }
        let msgs =
            self.on_outbound_fulfill_aborted_inner(transfer_id, checkout_id, path, want_hash)?;
        for msg in &msgs {
            self.status.outbound(None, msg);
        }
        Ok(msgs)
    }

    pub(super) fn on_outbound_fulfill_aborted_inner(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut was_recovery = false;
        match self.operations.get(&transfer_id) {
            Some(PendingOperation::Announce {
                checkout_id: ck,
                path: p,
            }) if ck == checkout_id && p == path => {
                if self
                    .outbound
                    .release_announce_by_id(transfer_id, checkout_id, path, want_hash)
                {
                    self.operations.remove(&transfer_id);
                }
            }
            Some(PendingOperation::Recovery {
                checkout_id: ck,
                path: p,
            }) if ck == checkout_id && p == path => {
                self.operations.remove(&transfer_id);
                was_recovery = self.note_recovery_op_finished(checkout_id, transfer_id);
            }
            _ => {}
        }
        self.outbound
            .mark_dirty(checkout_id, path.clone(), DirtyMode::CHANGED);
        let mut out = self.pump_outbound_to_pending()?;
        if was_recovery {
            out.extend(self.maybe_emit_convergence_reports()?);
        }
        Ok(out)
    }

    fn is_dirty_blocked(&self, checkout_id: &str, path: &CanonicalPath, lock: LockKind) -> bool {
        self.outbound.is_blocked(checkout_id, path, lock)
    }

    pub(super) fn pump_outbound_to_pending(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let plan = self.pump_outbound()?;
        self.pending_hash.extend(plan.hash);
        Ok(plan.send)
    }

    pub(super) fn pump_and_report(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = self.pump_outbound_to_pending()?;
        out.extend(self.maybe_emit_convergence_reports()?);
        Ok(out)
    }

    /// Always drain rename hints BEFORE shallower-first dirty paths so a
    /// same-window `mv old old.bak; mkdir old` records its Rename claim first
    /// and holds recreated paths until the Rename CAS settles.
    pub(super) fn pump_outbound(&mut self) -> Result<HashPlan, SlaveError> {
        let mut plan = HashPlan::default();
        self.drain_rename_hints(&mut plan)?;
        self.drain_dirty_paths(&mut plan)?;
        Ok(plan)
    }

    fn drain_rename_hints(&mut self, plan: &mut HashPlan) -> Result<(), SlaveError> {
        let hints = self.outbound.rename_hints.take_all();
        for hint in hints {
            if !self.checkouts.contains_key(&hint.checkout_id) {
                continue;
            }
            let blocked = [&hint.from, &hint.to]
                .iter()
                .any(|p| self.outbound.is_blocked(&hint.checkout_id, p, LockKind::Subtree));
            if blocked {
                self.outbound.rename_hints.push_back(hint);
                continue;
            }
            plan.send
                .extend(self.dispatch_rename(&hint.checkout_id, hint.from, hint.to)?);
        }
        Ok(())
    }

    pub(super) fn apply_inspected_dirty(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        mode: DirtyMode,
        previous: Option<FileMetadata>,
        inspected: Inspected,
        stage: StageMode<'_>,
    ) -> Result<(HashPlan, bool), SlaveError> {
        let (staged, lock_staged) = match stage {
            StageMode::Locked(staged) => (staged, true),
            StageMode::Direct(staged) => (staged, false),
        };
        match inspected {
            Inspected::Ready(found) => {
                let recurse = found.is_dir() && mode.recurse_dirs;
                if !mode.skip_unchanged || previous.as_ref() != Some(&found) {
                    if let Some(mut row) = self.stage_announce(checkout_id, path.clone(), found)? {
                        if lock_staged {
                            let claim_id = self
                                .outbound
                                .acquire_staged(checkout_id, row.path.clone(), row.found.kind())
                                .expect("dirty path already checked unblocked");
                            row.claim_id = Some(claim_id);
                        }
                        staged.push(row);
                    }
                }
                if recurse {
                    self.mark_existing_children_dirty(checkout_id, &path)?;
                }
                Ok((HashPlan::default(), recurse))
            }
            Inspected::NeedHash(host) => Ok((
                self.enqueue_hash(HashNeed {
                    key: HashKey::Checkout {
                        id: checkout_id.into(),
                        path,
                    },
                    host,
                    previous,
                    generation: 0,
                }),
                false,
            )),
            Inspected::Absent => {
                let mut send = if !staged.is_empty() {
                    self.commit_staged(std::mem::take(staged))?
                } else {
                    Vec::new()
                };
                send.extend(self.note_removed(checkout_id, &path)?);
                Ok((HashPlan::send(send), false))
            }
            Inspected::Skipped => Ok((HashPlan::default(), false)),
        }
    }

    fn drain_dirty_paths(&mut self, plan: &mut HashPlan) -> Result<(), SlaveError> {
        let mut blocked_dirty = Vec::new();
        let mut staged = Vec::new();
        let res = (|| -> Result<(), SlaveError> {
            while let Some((checkout_id, path, mode)) = self.outbound.pop_dirty() {
                if !self.checkouts.contains_key(&checkout_id) {
                    continue;
                }
                if self.is_dirty_blocked(&checkout_id, &path, LockKind::Point) {
                    blocked_dirty.push((checkout_id, path, mode));
                    continue;
                }
                let central = self.checkout(&checkout_id)?.central.clone();
                if is_reserved(&central, &path) {
                    continue;
                }
                let host = self.host_for(&checkout_id, &path)?;
                let previous = self.meta(&checkout_id, &path)?;
                let hash_hint = if mode.force_rehash {
                    None
                } else {
                    previous.as_ref()
                };
                let inspected =
                    meta::inspect_for_hash(&host, hash_hint).map_err(SlaveError::io(&host))?;
                // Directory announces only need a Point lock so children can pipeline;
                // files, symlinks, hashes, and deletes require a Subtree lock.
                let needs_subtree = !matches!(&inspected, Inspected::Skipped)
                    && !matches!(&inspected, Inspected::Ready(m) if m.is_dir());
                if needs_subtree && self.is_dirty_blocked(&checkout_id, &path, LockKind::Subtree) {
                    blocked_dirty.push((checkout_id, path, mode));
                    continue;
                }
                let (step, _) = self.apply_inspected_dirty(
                    &checkout_id,
                    path,
                    mode,
                    previous,
                    inspected,
                    StageMode::Locked(&mut staged),
                )?;
                plan.append(step);
            }
            if !staged.is_empty() {
                plan.send.extend(self.commit_staged(std::mem::take(&mut staged))?);
            }
            Ok(())
        })();
        if !staged.is_empty() {
            self.release_staged(staged);
        }
        for (checkout_id, path, mode) in blocked_dirty {
            self.outbound.mark_dirty(&checkout_id, path, mode);
        }
        res
    }

    pub(super) fn mark_existing_children_dirty(
        &mut self,
        checkout_id: &str,
        dir: &CanonicalPath,
    ) -> Result<(), SlaveError> {
        let (local, central) = {
            let checkout = self.checkout(checkout_id)?;
            (checkout.local.clone(), checkout.central.clone())
        };
        crate::crawl::walk_children(
            &local,
            &central,
            dir,
            true,
            true,
            true,
            |p, err| SlaveError::io(p)(err),
            SlaveError::from,
            |child, _| {
                self.outbound
                    .mark_dirty(checkout_id, child, DirtyMode::CHILD_SCAN);
                Ok(false)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(raw: &str) -> CanonicalPath {
        CanonicalPath::parse(raw).unwrap()
    }

    #[test]
    fn dirty_pop_yields_parents_before_children() {
        let mut state = OutboundState::new();
        state.mark_dirty("src", p("/src/d/child"), DirtyMode::CHANGED);
        state.mark_dirty("src", p("/src"), DirtyMode::METADATA);
        state.mark_dirty("src", p("/src/d"), DirtyMode::CHANGED);
        let order: Vec<_> =
            std::iter::from_fn(|| state.pop_dirty().map(|(_, path, _)| path)).collect();
        assert_eq!(order, vec![p("/src"), p("/src/d"), p("/src/d/child")]);
    }

    #[test]
    fn dirty_mode_merge_is_commutative_associative_and_idempotent() {
        let modes = [
            DirtyMode::CHANGED,
            DirtyMode::RECONCILE,
            DirtyMode::METADATA,
            DirtyMode::CHILD_SCAN,
            DirtyMode::SINGLE_ENTRY,
        ];
        for &a in &modes {
            assert_eq!(a.merge(a), a);
            for &b in &modes {
                assert_eq!(a.merge(b), b.merge(a));
                for &c in &modes {
                    assert_eq!(a.merge(b).merge(c), a.merge(b.merge(c)));
                }
            }
        }
        const {
            assert!(DirtyMode::CHANGED.force_rehash);
            assert!(!DirtyMode::RECONCILE.force_rehash);
            assert!(!DirtyMode::METADATA.force_rehash);
            assert!(!DirtyMode::CHILD_SCAN.force_rehash);
            assert!(!DirtyMode::SINGLE_ENTRY.force_rehash);
        }
        assert_eq!(
            DirtyMode::METADATA.merge(DirtyMode::CHANGED),
            DirtyMode::CHANGED
        );
        assert_eq!(
            DirtyMode::CHILD_SCAN.merge(DirtyMode::CHANGED),
            DirtyMode::CHANGED
        );
        assert_eq!(
            DirtyMode::RECONCILE.merge(DirtyMode::CHANGED),
            DirtyMode::CHANGED
        );
        assert_eq!(
            DirtyMode::CHILD_SCAN.merge(DirtyMode::METADATA),
            DirtyMode::CHILD_SCAN
        );
        assert_eq!(
            DirtyMode::METADATA.merge(DirtyMode::RECONCILE),
            DirtyMode::RECONCILE
        );
    }

    #[test]
    fn hierarchical_lock_matrix() {
        assert!(locks_conflict(
            &p("/src/d"),
            LockKind::Point,
            &p("/src/d"),
            LockKind::Point
        ));
        assert!(!locks_conflict(
            &p("/src/d"),
            LockKind::Point,
            &p("/src/d/child"),
            LockKind::Point
        ));
        assert!(!locks_conflict(
            &p("/src/d/child"),
            LockKind::Point,
            &p("/src/d"),
            LockKind::Point
        ));

        assert!(locks_conflict(
            &p("/src/d/child"),
            LockKind::Point,
            &p("/src/d"),
            LockKind::Subtree
        ));
        assert!(locks_conflict(
            &p("/src/d"),
            LockKind::Point,
            &p("/src/d"),
            LockKind::Subtree
        ));
        assert!(!locks_conflict(
            &p("/src/d"),
            LockKind::Point,
            &p("/src/d/child"),
            LockKind::Subtree
        ));
        assert!(!locks_conflict(
            &p("/src/d/child"),
            LockKind::Subtree,
            &p("/src/d"),
            LockKind::Point
        ));

        assert!(locks_conflict(
            &p("/src/d"),
            LockKind::Subtree,
            &p("/src/d/child"),
            LockKind::Subtree
        ));
        assert!(locks_conflict(
            &p("/src/d/child"),
            LockKind::Subtree,
            &p("/src/d"),
            LockKind::Subtree
        ));
        assert!(!locks_conflict(
            &p("/src/d1"),
            LockKind::Subtree,
            &p("/src/d2"),
            LockKind::Subtree
        ));
    }

    #[test]
    fn dir_announce_point_lock_pipelines_children_but_blocks_duplicate_and_subtree_ops() {
        let mut state = OutboundState::new();
        let id = TransferId(1);
        state.record_announce(id, "src", p("/src/d"), EntryKind::Dir, ContentHash::ZERO);

        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Point));
        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Subtree));
        assert!(state.is_blocked("src", &p("/src"), LockKind::Subtree));
        assert!(!state.is_blocked("src", &p("/src/d/a.txt"), LockKind::Point));
        assert!(!state.is_blocked("src", &p("/src/d/a.txt"), LockKind::Subtree));

        assert_eq!(
            state.take_claim_by_id(id),
            ResolvedClaim::Announce {
                checkout_id: "src".into(),
                path: p("/src/d"),
            }
        );
        assert!(!state.is_blocked("src", &p("/src/d"), LockKind::Point));
    }

    #[test]
    fn rename_claim_resolves_on_single_transfer_result() {
        let mut state = OutboundState::new();
        let id = TransferId(7);
        state.record_rename(id, "src", p("/src/a"), p("/src/b"), None);
        assert_eq!(state.rename_count(), 1);
        assert!(state.is_blocked("src", &p("/src/a/child"), LockKind::Point));
        assert!(state.is_blocked("src", &p("/src/b/child"), LockKind::Point));

        assert_eq!(state.take_claim_by_id(TransferId(99)), ResolvedClaim::None);
        assert_eq!(state.rename_count(), 1);

        assert_eq!(
            state.take_claim_by_id(id),
            ResolvedClaim::Rename {
                checkout_id: "src".into(),
                from: p("/src/a"),
                to: p("/src/b"),
                from_dir: None,
            }
        );
        assert_eq!(state.rename_count(), 0);
        assert!(!state.is_blocked("src", &p("/src/a"), LockKind::Point));
        assert!(!state.is_blocked("src", &p("/src/b"), LockKind::Point));
    }

    #[test]
    fn delete_claim_stays_locked_until_all_remaining_paths_resolve() {
        let mut state = OutboundState::new();
        let (id_a, id_b, id_d) = (TransferId(10), TransferId(11), TransferId(12));
        state.record_delete(
            "src",
            p("/src/d"),
            HashMap::from([
                (id_a, (p("/src/d/a"), None)),
                (id_b, (p("/src/d/b"), None)),
                (id_d, (p("/src/d"), None)),
            ]),
        );
        assert!(state.is_blocked("src", &p("/src/d/new"), LockKind::Point));

        assert_eq!(
            state.take_claim_by_id(id_a),
            ResolvedClaim::Delete {
                checkout_id: "src".into(),
                path: p("/src/d/a"),
                dir_basis: None,
            }
        );
        assert!(
            state.is_blocked("src", &p("/src/d/b"), LockKind::Point),
            "remaining deletes under /src/d must keep the subtree locked"
        );

        assert_eq!(
            state.take_claim_by_id(id_b),
            ResolvedClaim::Delete {
                checkout_id: "src".into(),
                path: p("/src/d/b"),
                dir_basis: None,
            }
        );
        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Point));

        assert_eq!(
            state.take_claim_by_id(id_d),
            ResolvedClaim::Delete {
                checkout_id: "src".into(),
                path: p("/src/d"),
                dir_basis: None,
            }
        );
        assert!(!state.is_blocked("src", &p("/src/d"), LockKind::Point));
    }

    #[test]
    fn release_announce_by_id_matches_exact_id_and_hash_only() {
        let mut state = OutboundState::new();
        let h1 = crate::meta::hash_bytes(b"v1");
        let h2 = crate::meta::hash_bytes(b"v2");
        let id = TransferId(5);
        state.record_announce(id, "src", p("/src/f.txt"), EntryKind::File, h1);

        assert!(!state.release_announce_by_id(TransferId(6), "src", &p("/src/f.txt"), h1));
        assert!(!state.release_announce_by_id(id, "src", &p("/src/f.txt"), h2));
        assert!(state.is_blocked("src", &p("/src/f.txt"), LockKind::Point));

        assert!(state.release_announce_by_id(id, "src", &p("/src/f.txt"), h1));
        assert!(!state.is_blocked("src", &p("/src/f.txt"), LockKind::Point));
        assert!(state.locks.is_empty());
        state.locks.assert_invariants();
    }

    #[test]
    fn checkout_lock_trie_matches_locks_conflict_exhaustively() {
        let universe: Vec<CanonicalPath> = [
            "/",
            "/a",
            "/a2",
            "/a/b",
            "/a/b2",
            "/a/bb",
            "/a/b/c",
            "/a/b/c/d",
            "/src",
            "/src2",
            "/src/d",
            "/src/d/a.txt",
            "/src/d/sub",
            "/src/d/sub/x.rs",
            "/docs/readme.md",
        ]
        .into_iter()
        .map(p)
        .collect();
        let kinds = [LockKind::Point, LockKind::Subtree];

        // 1. Exhaustive single-lock equivalence across every path & lock-kind pair.
        for e_path in &universe {
            for &e_kind in &kinds {
                let structural_opts: &[bool] = match e_kind {
                    LockKind::Point => &[false],
                    LockKind::Subtree => &[false, true],
                };
                for &structural in structural_opts {
                    let mut trie = CheckoutLockTrie::default();
                    trie.insert(e_path, e_kind, structural);
                    trie.assert_pruned();
                    for q_path in &universe {
                        for &q_kind in &kinds {
                            assert_eq!(
                                trie.conflicts_with(q_path, q_kind),
                                locks_conflict(e_path, e_kind, q_path, q_kind),
                                "mismatch for existing=({e_path:?}, {e_kind:?}) query=({q_path:?}, {q_kind:?})"
                            );
                        }
                        assert_eq!(
                            trie.has_structural_cover(q_path),
                            structural && e_path.covers(q_path),
                            "structural mismatch for existing=({e_path:?}, {structural}) query={q_path:?}"
                        );
                    }
                    trie.remove(e_path, e_kind, structural);
                    assert!(trie.is_empty());
                    assert_eq!(trie.node_count(), 0);
                }
            }
        }

        // 2. Multi-lock deterministic fuzzing against brute-force oracle.
        let mut trie = CheckoutLockTrie::default();
        let mut oracle: Vec<(CanonicalPath, LockKind, bool)> = Vec::new();
        let mut rng: u64 = 0x5eed_cafe_1234_5678;
        let next_u64 = |state: &mut u64| -> u64 {
            let mut x = *state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *state = x;
            x
        };

        for _ in 0..300 {
            let do_insert = oracle.is_empty() || (oracle.len() < 8 && (next_u64(&mut rng) % 3) != 0);
            if do_insert {
                let path = universe[(next_u64(&mut rng) as usize) % universe.len()].clone();
                let kind = kinds[(next_u64(&mut rng) as usize) % kinds.len()];
                let structural = kind == LockKind::Subtree && (next_u64(&mut rng) & 1) == 1;
                trie.insert(&path, kind, structural);
                oracle.push((path, kind, structural));
            } else {
                let idx = (next_u64(&mut rng) as usize) % oracle.len();
                let (path, kind, structural) = oracle.swap_remove(idx);
                trie.remove(&path, kind, structural);
            }
            trie.assert_pruned();
            for q_path in &universe {
                for &q_kind in &kinds {
                    let expected = oracle
                        .iter()
                        .any(|(ep, ek, _)| locks_conflict(ep, *ek, q_path, q_kind));
                    assert_eq!(trie.conflicts_with(q_path, q_kind), expected);
                }
                let expected_struct = oracle.iter().any(|(ep, _, s)| *s && ep.covers(q_path));
                assert_eq!(trie.has_structural_cover(q_path), expected_struct);
            }
        }
        for (path, kind, structural) in oracle {
            trie.remove(&path, kind, structural);
        }
        assert!(trie.is_empty());
        assert_eq!(trie.node_count(), 0);
    }

    #[test]
    fn path_lock_index_acquire_release_matrix_and_pruning() {
        let mut index = PathLockIndex::new();

        // 1. Root Point lock pipelines children, blocks duplicate root and root Subtree.
        let root_pt = index
            .acquire(LockRequest::staged("src".into(), p("/"), EntryKind::Dir))
            .expect("root point lock");
        assert_eq!(
            index.acquire(LockRequest::staged("src".into(), p("/"), EntryKind::Dir)),
            Err(Blocked)
        );
        assert_eq!(
            index.acquire(LockRequest::staged("src".into(), p("/"), EntryKind::File)),
            Err(Blocked)
        );
        // Child /src/a acquires cleanly under root Point lock.
        let child_file = index
            .acquire(LockRequest::staged(
                "src".into(),
                p("/src/a"),
                EntryKind::File,
            ))
            .expect("child file under root point lock");
        // Sibling prefix /src2 and other checkout "bak" never conflict.
        let sibling_prefix = index
            .acquire(LockRequest::staged(
                "src".into(),
                p("/src2/a"),
                EntryKind::File,
            ))
            .expect("sibling prefix /src2");
        let other_ck = index
            .acquire(LockRequest::staged(
                "bak".into(),
                p("/src/a"),
                EntryKind::File,
            ))
            .expect("other checkout isolated");
        // Ancestor Subtree lock on /src is blocked by descendant /src/a.
        assert_eq!(
            index.acquire(LockRequest::hashing("src".into(), p("/src"))),
            Err(Blocked)
        );
        // Point lock on /src is NOT blocked by descendant /src/a!
        let dir_pt = index
            .acquire(LockRequest::staged("src".into(), p("/src"), EntryKind::Dir))
            .expect("ancestor point lock allowed with locked child");
        index.assert_invariants();

        // Promote Staged dir_pt -> Announce and verify transfer resolution.
        index.promote_staged_to_announce(
            dir_pt,
            TransferId(10),
            "src",
            p("/src"),
            EntryKind::Dir,
            ContentHash::ZERO,
        );
        index.assert_invariants();
        assert_eq!(
            index.take_outbound_by_transfer_id(TransferId(10)),
            ResolvedClaim::Announce {
                checkout_id: "src".into(),
                path: p("/src"),
            }
        );
        // Release remaining locks from phase 1.
        for claim in [root_pt, child_file, sibling_prefix, other_ck] {
            assert!(index.release(claim).is_some());
        }
        assert!(index.is_empty());
        index.assert_invariants();

        // 2. Multi-lock Rename: atomic conflict check (if `to` conflicts, `from` is NOT leaked).
        let blocker = index
            .acquire(LockRequest::hashing("src".into(), p("/src/dst/busy")))
            .expect("blocker");
        assert_eq!(
            index.acquire(LockRequest::rename(
                "src".into(),
                TransferId(20),
                p("/src/old"),
                p("/src/dst"),
                None,
            )),
            Err(Blocked)
        );
        assert!(!index.conflicts_with("src", &p("/src/old"), LockKind::Subtree));
        assert_eq!(index.rename_count(), 0);
        index.assert_invariants();

        assert!(index.release(blocker).is_some());
        let ren = index
            .acquire(LockRequest::rename(
                "src".into(),
                TransferId(20),
                p("/src/old"),
                p("/src/dst"),
                None,
            ))
            .expect("rename acquires atomically");
        assert_eq!(index.rename_count(), 1);
        assert!(index.has_structural_cover("src", &p("/src/old/child")));
        assert!(index.has_structural_cover("src", &p("/src/dst/child")));
        assert!(!index.has_structural_cover("src", &p("/src")));
        index.assert_invariants();
        let released = index.release(ren).expect("release rename");
        assert_eq!(released.claim_id, ren);
        assert_eq!(index.rename_count(), 0);
        assert!(index.is_empty());

        // 3. Multi-TransferId Delete + record_delete_dir_retry attachment and fallback.
        let basis = DirCasBasis {
            basis: crate::hash::FileNode::from_bytes([1; 32]),
            mode: 0o040755,
            retried: false,
        };
        let mut rem = HashMap::new();
        rem.insert(TransferId(30), (p("/src/d/sub"), Some(basis.clone())));
        rem.insert(TransferId(31), (p("/src/d"), Some(basis.clone())));
        let _del = index
            .acquire(LockRequest::delete("src".into(), p("/src/d"), rem))
            .expect("delete claim");
        assert!(index.has_structural_cover("src", &p("/src/d/sub/x")));
        assert!(!index.has_structural_cover("src", &p("/src")));
        index.assert_invariants();

        assert_eq!(
            index.take_outbound_by_transfer_id(TransferId(30)),
            ResolvedClaim::Delete {
                checkout_id: "src".into(),
                path: p("/src/d/sub"),
                dir_basis: Some(basis.clone()),
            }
        );
        // Attach retry onto the existing covering /src/d delete claim.
        let retry_basis = DirCasBasis {
            retried: true,
            ..basis.clone()
        };
        index.record_delete_dir_retry(TransferId(32), "src", p("/src/d/sub"), retry_basis.clone());
        index.assert_invariants();
        assert_eq!(
            index.take_outbound_by_transfer_id(TransferId(31)),
            ResolvedClaim::Delete {
                checkout_id: "src".into(),
                path: p("/src/d"),
                dir_basis: Some(basis.clone()),
            }
        );
        // Still locked while TransferId(32) remains!
        assert!(index.conflicts_with("src", &p("/src/d/other"), LockKind::Point));
        assert_eq!(
            index.take_outbound_by_transfer_id(TransferId(32)),
            ResolvedClaim::Delete {
                checkout_id: "src".into(),
                path: p("/src/d/sub"),
                dir_basis: Some(retry_basis.clone()),
            }
        );
        assert!(index.is_empty());

        // Retry with no covering delete claim creates a fresh Delete claim on that path.
        index.record_delete_dir_retry(TransferId(33), "src", p("/src/d"), retry_basis.clone());
        assert!(index.has_structural_cover("src", &p("/src/d/child")));
        assert_eq!(
            index.take_outbound_by_transfer_id(TransferId(33)),
            ResolvedClaim::Delete {
                checkout_id: "src".into(),
                path: p("/src/d"),
                dir_basis: Some(retry_basis),
            }
        );
        assert!(index.is_empty());

        // 4. Authoritative Inbound (Transfer + Pull) coexists with outbound yet blocks new acquires
        //    and survives clear_outbound_under / clear_outbound_checkout.
        let (out_ann, _) = index.record_announce(
            TransferId(40),
            "src",
            p("/src/f.txt"),
            EntryKind::File,
            ContentHash::ZERO,
        );
        let in_xfer = index.acquire_authoritative(LockRequest::inbound_transfer(
            "src".into(),
            TransferId(41),
            p("/src/f.txt"),
        ));
        let in_pull = index.acquire_authoritative(LockRequest::inbound_pull(
            "src".into(),
            p("/src/f.txt"),
        ));
        assert!(!index.has_structural_cover("src", &p("/src/f.txt")));
        assert_eq!(
            index.acquire(LockRequest::hashing("src".into(), p("/src/f.txt"))),
            Err(Blocked)
        );
        assert_eq!(
            index.inbound_transfer_ids_at("src", &p("/src/f.txt")),
            vec![TransferId(41)]
        );
        index.assert_invariants();

        // clear_outbound_under drops outbound Announce but keeps authoritative Inbound locks.
        index.clear_outbound_under("src", &p("/src"));
        assert!(index.release(out_ann).is_none());
        assert!(index.conflicts_with("src", &p("/src/f.txt"), LockKind::Point));
        index.assert_invariants();

        // Releasing both inbound locks empties and prunes the trie completely.
        assert!(index.release_inbound_transfer(TransferId(41)));
        assert!(index.release(in_xfer).is_none());
        assert!(index.conflicts_with("src", &p("/src/f.txt"), LockKind::Point));
        assert!(index.release_inbound_pull("src", &p("/src/f.txt")));
        assert!(index.release(in_pull).is_none());
        assert!(index.is_empty());
        index.assert_invariants();
    }

    #[test]
    fn rename_hint_queue_trie_stays_consistent_across_all_mutations() {
        let mut queue = RenameHintQueue::default();
        let assert_matches_linear = |q: &RenameHintQueue| {
            for trie in q.tries.values() {
                trie.assert_pruned();
            }
            let probes = [
                p("/"),
                p("/src"),
                p("/src2"),
                p("/src/a"),
                p("/src/a/child"),
                p("/src/b"),
                p("/src/b/child"),
                p("/src/c"),
                p("/src/d"),
            ];
            for ck in ["src", "bak"] {
                for probe in &probes {
                    for kind in [LockKind::Point, LockKind::Subtree] {
                        let expected = q.hints.iter().any(|h| {
                            h.checkout_id == ck
                                && (locks_conflict(&h.from, LockKind::Subtree, probe, kind)
                                    || locks_conflict(&h.to, LockKind::Subtree, probe, kind))
                        });
                        assert_eq!(q.conflicts_with(ck, probe, kind), expected);
                    }
                    let expected_struct = q.hints.iter().any(|h| {
                        h.checkout_id == ck && (h.from.covers(probe) || h.to.covers(probe))
                    });
                    assert_eq!(q.has_structural_cover(ck, probe), expected_struct);
                }
            }
        };

        let h1 = RenameHint {
            checkout_id: "src".into(),
            from: p("/src/a"),
            to: p("/src/b"),
        };
        let h2 = RenameHint {
            checkout_id: "src".into(),
            from: p("/src/c"),
            to: p("/src/d"),
        };
        let h3 = RenameHint {
            checkout_id: "bak".into(),
            from: p("/src/a"),
            to: p("/src/b"),
        };
        queue.push_back(h1.clone());
        // Duplicate back push is ignored and must not double-count in trie.
        queue.push_back(h1.clone());
        queue.push_back(h2.clone());
        queue.push_back(h3);
        assert_eq!(queue.hints.len(), 3);
        assert_matches_linear(&queue);

        queue.retain_for_checkout("src", |h| {
            prefixes_overlap(&p("/src/a"), &h.from) || prefixes_overlap(&p("/src/a"), &h.to)
        });
        assert_eq!(queue.hints.len(), 2);
        assert_matches_linear(&queue);

        queue.drop_checkout("bak");
        assert_eq!(queue.hints.len(), 1);
        assert!(!queue.tries.contains_key("bak"));
        assert_matches_linear(&queue);

        let drained = queue.take_all();
        assert_eq!(drained.len(), 1);
        assert!(queue.tries.is_empty());
        assert_matches_linear(&queue);

        queue.push_back(h2);
        queue.clear();
        assert!(queue.hints.is_empty());
        assert!(queue.tries.is_empty());
    }

    #[test]
    fn large_independent_batch_schedules_without_quadratic_blowup() {
        use std::time::{Duration, Instant};

        fn run_batch(n: usize) -> Duration {
            let paths: Vec<CanonicalPath> = (0..n)
                .map(|i| p(&format!("/src/pkg_{:02}/mod_{:03}/file_{:05}.rs", i / 100, i / 20, i)))
                .collect();
            let probes: Vec<CanonicalPath> = (0..n)
                .map(|i| p(&format!("/src/pkg_{:02}/mod_{:03}/other_{:05}.rs", i / 100, i / 20, i)))
                .collect();

            let mut state = OutboundState::new();
            let start = Instant::now();

            for path in &paths {
                state.mark_dirty("src", path.clone(), DirtyMode::CHANGED);
            }

            let mut staged = Vec::with_capacity(n);
            while let Some((ck, path, _mode)) = state.pop_dirty() {
                assert!(!state.is_blocked(&ck, &path, LockKind::Point));
                assert!(!state.is_blocked(&ck, &path, LockKind::Subtree));
                let claim_id = state
                    .acquire_staged(&ck, path.clone(), EntryKind::File)
                    .expect("independent file must not block");
                staged.push((claim_id, ck, path));
            }
            assert_eq!(staged.len(), n);

            let mut transfer_ids = Vec::with_capacity(n);
            for (idx, (claim_id, ck, path)) in staged.into_iter().enumerate() {
                let tid = TransferId((idx + 1) as u64);
                state.promote_staged_to_announce(
                    claim_id,
                    tid,
                    &ck,
                    path,
                    EntryKind::File,
                    ContentHash::ZERO,
                );
                transfer_ids.push(tid);
            }

            for (locked, free) in paths.iter().zip(probes.iter()) {
                assert!(state.is_blocked("src", locked, LockKind::Point));
                assert!(!state.is_blocked("src", free, LockKind::Subtree));
                assert!(!state.has_subtree_rename_or_delete("src", locked));
            }

            for tid in transfer_ids {
                assert!(matches!(
                    state.take_claim_by_id(tid),
                    ResolvedClaim::Announce { .. }
                ));
            }

            let elapsed = start.elapsed();
            assert!(state.locks.is_empty());
            state.locks.assert_invariants();
            elapsed
        }

        // Warm up allocator once.
        let _ = run_batch(200);
        let t_1k = run_batch(1_000);
        let t_4k = run_batch(4_000);
        eprintln!(
            "outbound scheduler benchmark: 1,000 files = {:?}, 4,000 files = {:?} (ratio = {:.2}x)",
            t_1k,
            t_4k,
            t_4k.as_secs_f64() / t_1k.as_secs_f64().max(1e-9),
        );

        assert!(
            t_4k < Duration::from_secs(2),
            "4,000 independent files took too long: {t_4k:?}"
        );
        // 4x input scales ~4x linearly (vs ~16x quadratically). Allow generous jitter headroom.
        let max_linear = t_1k.saturating_mul(10) + Duration::from_millis(50);
        assert!(
            t_4k <= max_linear,
            "suspected super-linear scaling: 1k={t_1k:?}, 4k={t_4k:?} (limit {max_linear:?})"
        );
    }
}
