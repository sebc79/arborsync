use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::apply::{self, ActiveJobGuard, PendingGen};
use crate::bulk_tracker::{BulkApplyTracker, CompletedTransferCache, FinishDecision};
use crate::hash::{ContentHash, FileNode};
use crate::merkle::{DirChild, file_node};
use crate::meta::{EntryKind, FileMetadata};
use crate::path::CanonicalPath;
use crate::protocol::{
    BulkHeader, OperationId, ProtocolMessage, TransferFailure, TransferId, TransferOutcome,
};
use crate::recovery::{EpochId, prefixes_overlap};

use super::outbound::{DirtyMode, RenameHintQueue};
use super::{ApplyBulkOutcome, SidecarPolicy};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LockKind {
    Point,
    Subtree,
}

/// Checkout- and operation-scoped key for session-scoped journal dispatch
/// tracking in [`OperationRegistry`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct JournalKey {
    checkout_id: String,
    op_id: OperationId,
}

impl JournalKey {
    fn new(checkout_id: &str, op_id: OperationId) -> Self {
        Self {
            checkout_id: checkout_id.to_string(),
            op_id,
        }
    }
}

/// Authoritative recovery footprint for an `AwaitingRecovery` durable journal
/// operation. Re-evaluated against checkout recovery policy whenever recovery
/// state changes on any overlapping prefix, unblocking the operation only when
/// every endpoint in its footprint is clear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RecoveryDependency {
    Entry(CanonicalPath),
    Rename {
        from: CanonicalPath,
        to: CanonicalPath,
    },
}

impl RecoveryDependency {
    pub(super) fn overlaps_prefix(&self, prefix: &CanonicalPath) -> bool {
        match self {
            Self::Entry(path) => prefixes_overlap(prefix, path),
            Self::Rename { from, to } => {
                prefixes_overlap(prefix, from) || prefixes_overlap(prefix, to)
            }
        }
    }

    pub(super) fn all_endpoints_clear(&self, mut is_clear: impl FnMut(&CanonicalPath) -> bool) -> bool {
        match self {
            Self::Entry(path) => is_clear(path),
            Self::Rename { from, to } => is_clear(from) && is_clear(to),
        }
    }
}

/// Explicit session-scoped dispatch eligibility for a durable
/// `PENDING_OUTBOUND` operation identified by `(checkout_id, op_id)`.
///
/// Only `Ready` operations may be dispatched on the current session;
/// failures transition the operation out of `Ready` so dirty pumping,
/// rescanning, or admission checks can never spin in an unbounded retry loop.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum JournalDispatchState {
    Ready,
    AwaitingSubscription,
    /// Waiting for recovery overlapping `dep` in `checkout_id` to clear across
    /// every endpoint in its footprint.
    AwaitingRecovery { dep: RecoveryDependency },
    /// Deferred after a transient failure in `attempted_in`; ineligible for
    /// retry until a fresh reconciliation round advances past `attempted_in`.
    Deferred { attempted_in: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JournalBlockedState {
    AwaitingSubscription,
    AwaitingRecovery(RecoveryDependency),
    Deferred { attempted_in: u64 },
}

/// Consolidated session-scoped scheduler for durable `PENDING_OUTBOUND`
/// operations.
///
/// Maintains three invariants:
/// 1. Disjointness: a `(checkout_id, op_id)` is never simultaneously in
///    `blocked` and `ready_queue[checkout_id]`.
/// 2. Guaranteed scheduling obligation: every op released from
///    `AwaitingRecovery` or `Deferred` (or explicitly queued via
///    `enqueue_ready`) is placed into `ready_queue[checkout_id]` until
///    dispatched (`on_dispatched`), settled (`on_settled`), re-blocked
///    (`defer_*`), or pruned as absent from `PENDING_OUTBOUND`.
/// 3. Strict single-retry-per-round bound: an op deferred in round `R`
///    remains `Deferred { attempted_in: R }` until `advance_reconcile_round`
///    advances past `R`; there is no unguarded bypass to clear `Deferred`
///    within the same round.
#[derive(Default, Debug)]
pub(super) struct JournalScheduler {
    blocked: HashMap<JournalKey, JournalBlockedState>,
    ready_queue: HashMap<String, HashSet<OperationId>>,
    reconcile_round: HashMap<String, u64>,
}

impl JournalScheduler {
    pub(super) fn new() -> Self {
        Self::default()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn dispatch_state(
        &self,
        checkout_id: &str,
        op_id: OperationId,
    ) -> JournalDispatchState {
        if self.blocked.is_empty() {
            return JournalDispatchState::Ready;
        }
        match self.blocked.get(&JournalKey::new(checkout_id, op_id)) {
            None => JournalDispatchState::Ready,
            Some(JournalBlockedState::AwaitingSubscription) => {
                JournalDispatchState::AwaitingSubscription
            }
            Some(JournalBlockedState::AwaitingRecovery(dep)) => {
                JournalDispatchState::AwaitingRecovery { dep: dep.clone() }
            }
            Some(JournalBlockedState::Deferred { attempted_in }) => {
                JournalDispatchState::Deferred {
                    attempted_in: *attempted_in,
                }
            }
        }
    }

    pub(super) fn is_ready(&self, checkout_id: &str, op_id: OperationId) -> bool {
        self.blocked.is_empty() || !self.blocked.contains_key(&JournalKey::new(checkout_id, op_id))
    }

    pub(super) fn reconcile_round(&self, checkout_id: &str) -> u64 {
        self.reconcile_round.get(checkout_id).copied().unwrap_or(0)
    }

    fn remove_from_ready_queue(&mut self, checkout_id: &str, op_id: OperationId) {
        if let Some(ops) = self.ready_queue.get_mut(checkout_id) {
            ops.remove(&op_id);
            if ops.is_empty() {
                self.ready_queue.remove(checkout_id);
            }
        }
    }

    pub(super) fn defer_until_subscription(&mut self, checkout_id: &str, op_id: OperationId) {
        self.blocked.insert(
            JournalKey::new(checkout_id, op_id),
            JournalBlockedState::AwaitingSubscription,
        );
        self.remove_from_ready_queue(checkout_id, op_id);
    }

    pub(super) fn defer_until_recovery(
        &mut self,
        checkout_id: &str,
        op_id: OperationId,
        dep: RecoveryDependency,
    ) {
        self.blocked.insert(
            JournalKey::new(checkout_id, op_id),
            JournalBlockedState::AwaitingRecovery(dep),
        );
        self.remove_from_ready_queue(checkout_id, op_id);
    }

    pub(super) fn defer_for_reconciliation(&mut self, checkout_id: &str, op_id: OperationId) {
        let attempted_in = self.reconcile_round(checkout_id);
        self.blocked.insert(
            JournalKey::new(checkout_id, op_id),
            JournalBlockedState::Deferred { attempted_in },
        );
        self.remove_from_ready_queue(checkout_id, op_id);
    }

    pub(super) fn enqueue_ready(&mut self, checkout_id: &str, op_id: OperationId) {
        if self.is_ready(checkout_id, op_id) {
            self.ready_queue
                .entry(checkout_id.to_string())
                .or_default()
                .insert(op_id);
        }
    }

    pub(super) fn on_dispatched(&mut self, checkout_id: &str, op_id: OperationId) {
        self.remove_from_ready_queue(checkout_id, op_id);
    }

    pub(super) fn on_settled(&mut self, checkout_id: &str, op_id: OperationId) {
        if !self.blocked.is_empty() {
            self.blocked.remove(&JournalKey::new(checkout_id, op_id));
        }
        self.remove_from_ready_queue(checkout_id, op_id);
    }

    pub(super) fn on_recovery_cleared(
        &mut self,
        checkout_id: &str,
        changed_prefix: &CanonicalPath,
        mut is_endpoint_clear: impl FnMut(&CanonicalPath) -> bool,
    ) -> Vec<OperationId> {
        if self.blocked.is_empty() {
            return Vec::new();
        }
        let mut released = Vec::new();
        self.blocked.retain(|key, state| {
            if key.checkout_id == checkout_id {
                if let JournalBlockedState::AwaitingRecovery(dep) = state {
                    if dep.overlaps_prefix(changed_prefix)
                        && dep.all_endpoints_clear(&mut is_endpoint_clear)
                    {
                        released.push(key.op_id);
                        return false;
                    }
                }
            }
            true
        });
        if !released.is_empty() {
            self.ready_queue
                .entry(checkout_id.to_string())
                .or_default()
                .extend(released.iter().copied());
        }
        released
    }

    pub(super) fn advance_reconcile_round(&mut self, checkout_id: &str) -> Vec<OperationId> {
        let round = self
            .reconcile_round
            .entry(checkout_id.to_string())
            .or_insert(0);
        *round = round.saturating_add(1);
        let new_round = *round;
        if self.blocked.is_empty() {
            return Vec::new();
        }
        let mut released = Vec::new();
        self.blocked.retain(|key, state| {
            if key.checkout_id == checkout_id {
                if let JournalBlockedState::Deferred { attempted_in } = state {
                    if *attempted_in < new_round {
                        released.push(key.op_id);
                        return false;
                    }
                }
            }
            true
        });
        if !released.is_empty() {
            self.ready_queue
                .entry(checkout_id.to_string())
                .or_default()
                .extend(released.iter().copied());
        }
        released
    }

    pub(super) fn ready_ops(&self, checkout_id: &str) -> Option<&HashSet<OperationId>> {
        self.ready_queue.get(checkout_id)
    }

    pub(super) fn retain_ready_ops(
        &mut self,
        checkout_id: &str,
        mut keep: impl FnMut(OperationId) -> bool,
    ) {
        if let Some(ops) = self.ready_queue.get_mut(checkout_id) {
            ops.retain(|&op_id| keep(op_id));
            if ops.is_empty() {
                self.ready_queue.remove(checkout_id);
            }
        }
    }

    pub(super) fn clear_ready_ops(&mut self, checkout_id: &str) {
        self.ready_queue.remove(checkout_id);
    }

    pub(super) fn on_session_cleared(&mut self) {
        self.blocked.clear();
        self.ready_queue.clear();
        // Keep `reconcile_round` monotonic across session resets.
    }

    pub(super) fn drop_checkout(&mut self, checkout_id: &str) {
        self.blocked.retain(|key, _| key.checkout_id != checkout_id);
        self.ready_queue.remove(checkout_id);
        self.reconcile_round.remove(checkout_id);
    }

    #[cfg(test)]
    pub(super) fn assert_invariants(&self) {
        for (checkout_id, ops) in &self.ready_queue {
            assert!(
                !ops.is_empty(),
                "empty ready_queue entry left for checkout {checkout_id}"
            );
            for &op_id in ops {
                assert!(
                    !self
                        .blocked
                        .contains_key(&JournalKey::new(checkout_id, op_id)),
                    "op {op_id:?} in checkout {checkout_id} is both blocked and ready-queued"
                );
            }
        }
    }
}

/// Executable disposition produced when an outbound transfer fails with a
/// `TransferFailure`, owning the next state transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FailureDisposition {
    /// Session/checkout not subscribed (`NoSession`, `UnknownCheckout`):
    /// block `(checkout_id, op_id)` until a fresh `SubscribeAck`.
    AwaitSubscription,
    /// Recovery fence active (`RecoveryInProgress`, `EpochUnapplied`):
    /// block `(checkout_id, op_id)` until recovery overlapping `path` clears.
    AwaitRecovery,
    /// Permanent structural refusal (`InvalidRename`, `InvalidRoot`,
    /// `OutsideCentral`, `ReservedName`) or non-empty directory delete
    /// (`DirNotEmpty`): atomically retire the refused journal row and
    /// execute its reconciliation plan (fallback deletes / endpoint
    /// rediscovery / `DirListRequest`) so subsequent edits progress.
    RetireAndReconcile,
    /// Transient/session failure (`KeepLive`, `SizeMismatch`, `MissingHash`,
    /// `UnknownTransfer`, `Wiping`, `Other`): retain journal row under
    /// `Deferred { attempted_in }` (preventing tight retry loops) until a fresh
    /// reconciliation round (`RootAck`) or reconnect authorizes a single replay.
    DeferForReconciliation,
}

pub(super) fn classify_failure_disposition(failure: &TransferFailure) -> FailureDisposition {
    match failure {
        TransferFailure::NoSession | TransferFailure::UnknownCheckout => {
            FailureDisposition::AwaitSubscription
        }
        TransferFailure::RecoveryInProgress | TransferFailure::EpochUnapplied => {
            FailureDisposition::AwaitRecovery
        }
        TransferFailure::InvalidRename
        | TransferFailure::InvalidRoot
        | TransferFailure::OutsideCentral
        | TransferFailure::ReservedName
        | TransferFailure::DirNotEmpty => FailureDisposition::RetireAndReconcile,
        TransferFailure::KeepLive
        | TransferFailure::SizeMismatch { .. }
        | TransferFailure::MissingHash
        | TransferFailure::UnknownTransfer
        | TransferFailure::Wiping
        | TransferFailure::Other { .. } => FailureDisposition::DeferForReconciliation,
    }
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

    pub(super) fn conflicts_with_excluding_one_at(
        &self,
        path: &CanonicalPath,
        kind: LockKind,
    ) -> bool {
        let mut node = &self.root;
        for seg in path_segments(path) {
            if node.subtree_locks > 0 {
                return true;
            }
            let Some(child) = node.children.get(seg) else {
                debug_assert!(false, "excluded lock missing from trie along {path:?}");
                return false;
            };
            node = child;
        }
        let (other_point, other_subtree) = match kind {
            LockKind::Point => {
                debug_assert!(node.point_locks > 0, "excluded Point lock missing at {path:?}");
                (node.point_locks.saturating_sub(1), node.subtree_locks)
            }
            LockKind::Subtree => {
                debug_assert!(
                    node.subtree_locks > 0,
                    "excluded Subtree lock missing at {path:?}"
                );
                (node.point_locks, node.subtree_locks.saturating_sub(1))
            }
        };
        if other_subtree > 0 || other_point > 0 {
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

#[derive(Debug)]
pub(super) struct MetaJobGuard {
    job_id: u64,
    live: Arc<AtomicBool>,
    dropped_jobs: Arc<Mutex<Vec<u64>>>,
    has_dropped: Arc<AtomicBool>,
    disarmed: bool,
}

impl MetaJobGuard {
    pub(super) fn new(
        job_id: u64,
        dropped_jobs: Arc<Mutex<Vec<u64>>>,
        has_dropped: Arc<AtomicBool>,
    ) -> (Self, Arc<AtomicBool>) {
        let live = Arc::new(AtomicBool::new(true));
        (
            Self {
                job_id,
                live: Arc::clone(&live),
                dropped_jobs,
                has_dropped,
                disarmed: false,
            },
            live,
        )
    }

    pub(super) fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for MetaJobGuard {
    fn drop(&mut self) {
        self.live.store(false, Ordering::Release);
        if !self.disarmed {
            if let Ok(mut queue) = self.dropped_jobs.lock() {
                queue.push(self.job_id);
                self.has_dropped.store(true, Ordering::Release);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ClaimId(u64);

/// Compile-time handle for a non-durable in-memory claim (`Hashing`, `Staged`,
/// `Announce`, `RecoveryPush`, `RecoveryDelete`, `InboundTransfer`,
/// `InboundMeta`, `InboundPull`). Can be released via
/// [`OperationRegistry::release_ephemeral`] without a [`ReleaseDisposition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct EphemeralClaimId(ClaimId);

/// Compile-time handle for a durable `PENDING_OUTBOUND`-owning claim
/// (`ClaimOp::Delete`, `ClaimOp::Rename`). Cannot be passed to
/// `release_ephemeral`; MUST be released via
/// [`OperationRegistry::release_durable`] with an explicit
/// [`ReleaseDisposition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct DurableClaimId(ClaimId);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ClaimHandle {
    Ephemeral(EphemeralClaimId),
    Durable(DurableClaimId),
    DeleteRetryTransfer {
        claim_id: DurableClaimId,
        transfer_id: TransferId,
        path: CanonicalPath,
        op_id: OperationId,
        dir_basis: Option<DirCasBasis>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransferState {
    InFlight(ClaimId),
    Settling(ClaimId),
}

impl TransferState {
    fn claim_id(self) -> ClaimId {
        match self {
            Self::InFlight(id) | Self::Settling(id) => id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DurableTokenKind {
    Delete,
    Rename,
}

struct PendingDurableSettlement {
    claim_id: ClaimId,
    transfer_id: TransferId,
    checkout_id: String,
    op_id: OperationId,
    kind: DurableTokenKind,
}

struct DurableSettlementGuard<'a> {
    registry: &'a mut OperationRegistry,
    pending: Option<PendingDurableSettlement>,
}

impl DurableSettlementGuard<'_> {
    fn finish(mut self, disposition: ReleaseDisposition) {
        if let Some(pending) = self.pending.take() {
            self.registry.finish_durable_settlement(pending, disposition);
        }
    }
}

impl Drop for DurableSettlementGuard<'_> {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.take() {
            self.registry
                .finish_durable_settlement(pending, ReleaseDisposition::Requeue);
        }
    }
}

/// Outcome returned by the caller's settlement closure in
/// [`OperationRegistry::settle_transfer_scoped`].
pub(super) enum SettlementCommit<T> {
    /// Ephemeral transfer (already finalized before closure ran): no
    /// durable disposition needed.
    Ephemeral(T),
    /// Durable transfer (`Delete`/`Rename`): finalize the `Settling`
    /// transfer with `disposition` before returning `value`.
    Durable {
        disposition: ReleaseDisposition,
        value: T,
    },
}

/// Explicit journal-scheduler disposition required whenever releasing a claim
/// that may own durable `PENDING_OUTBOUND` operations (`ClaimOp::Delete` or
/// `ClaimOp::Rename`).
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ReleaseDisposition {
    Settled,
    Requeue,
    AwaitRecovery(RecoveryDependency),
    AwaitSubscription,
    DeferForReconciliation,
    Superseded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Blocked;

#[derive(Clone, Debug)]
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
        expected_node: FileNode,
    },
    Delete {
        root: CanonicalPath,
        remaining: HashMap<TransferId, (CanonicalPath, OperationId, Option<DirCasBasis>)>,
    },
    Rename {
        transfer_id: TransferId,
        op_id: OperationId,
        from: CanonicalPath,
        to: CanonicalPath,
        expected_to_node: FileNode,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    },
    RecoveryPush {
        transfer_id: TransferId,
        epoch_id: EpochId,
        path: CanonicalPath,
        expected_node: FileNode,
    },
    RecoveryDelete {
        transfer_id: TransferId,
        epoch_id: EpochId,
        path: CanonicalPath,
    },
    InboundTransfer {
        transfer_id: TransferId,
        path: CanonicalPath,
        sidecar_policy: SidecarPolicy,
    },
    InboundMeta {
        job_id: u64,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
        fail_on_unreadable: bool,
        live: Arc<AtomicBool>,
    },
    InboundPull {
        path: CanonicalPath,
    },
}

impl ClaimOp {
    fn has_locks(&self) -> bool {
        !matches!(
            self,
            Self::RecoveryPush { .. } | Self::RecoveryDelete { .. }
        )
    }

    fn for_each_lock(&self, mut f: impl FnMut(&CanonicalPath, LockKind)) {
        match self {
            Self::Hashing { path }
            | Self::InboundTransfer { path, .. }
            | Self::InboundMeta { path, .. }
            | Self::InboundPull { path } => f(path, LockKind::Subtree),
            Self::Staged { path, kind } | Self::Announce { path, kind, .. } => {
                f(path, announce_lock(*kind));
            }
            Self::Delete { root, .. } => f(root, LockKind::Subtree),
            Self::Rename { from, to, .. } => {
                f(from, LockKind::Subtree);
                f(to, LockKind::Subtree);
            }
            Self::RecoveryPush { .. } | Self::RecoveryDelete { .. } => {}
        }
    }

    fn accepts_result(
        &self,
        id: TransferId,
        path: &CanonicalPath,
        outcome: &TransferOutcome,
    ) -> bool {
        match self {
            Self::Announce {
                transfer_id,
                path: op_path,
                expected_node,
                ..
            } => {
                *transfer_id == id
                    && path == op_path
                    && match outcome {
                        TransferOutcome::Accepted(node) => *node == Some(*expected_node),
                        TransferOutcome::Rejected(_) | TransferOutcome::Failed(_) => true,
                    }
            }
            Self::Delete { remaining, .. } => {
                remaining.get(&id).is_some_and(|(p, _, _)| p == path)
                    && match outcome {
                        TransferOutcome::Accepted(node) => node.is_none(),
                        TransferOutcome::Rejected(_) | TransferOutcome::Failed(_) => true,
                    }
            }
            Self::Rename {
                transfer_id,
                from,
                to,
                expected_to_node,
                ..
            } => {
                *transfer_id == id
                    && match outcome {
                        TransferOutcome::Accepted(Some(got)) => {
                            path == to && *got == *expected_to_node
                        }
                        TransferOutcome::Accepted(None) => false,
                        TransferOutcome::Rejected(_) | TransferOutcome::Failed(_) => {
                            path == from || path == to
                        }
                    }
            }
            Self::RecoveryPush {
                transfer_id,
                path: op_path,
                expected_node,
                ..
            } => {
                *transfer_id == id
                    && path == op_path
                    && match outcome {
                        TransferOutcome::Accepted(node) => *node == Some(*expected_node),
                        TransferOutcome::Rejected(_) => false,
                        TransferOutcome::Failed(_) => true,
                    }
            }
            Self::RecoveryDelete {
                transfer_id,
                path: op_path,
                ..
            } => {
                *transfer_id == id
                    && path == op_path
                    && match outcome {
                        TransferOutcome::Accepted(node) => node.is_none(),
                        TransferOutcome::Rejected(_) => false,
                        TransferOutcome::Failed(_) => true,
                    }
            }
            Self::InboundTransfer {
                transfer_id,
                path: op_path,
                ..
            } => {
                *transfer_id == id
                    && path == op_path
                    && matches!(outcome, TransferOutcome::Failed(_))
            }
            Self::Hashing { .. }
            | Self::Staged { .. }
            | Self::InboundMeta { .. }
            | Self::InboundPull { .. } => false,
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

    fn is_durable(&self) -> bool {
        matches!(self, Self::Delete { .. } | Self::Rename { .. })
    }

    fn for_each_durable_op_id(&self, mut f: impl FnMut(OperationId)) {
        match self {
            Self::Delete { remaining, .. } => {
                for &(_, op_id, _) in remaining.values() {
                    f(op_id);
                }
            }
            Self::Rename { op_id, .. } => f(*op_id),
            Self::Hashing { .. }
            | Self::Staged { .. }
            | Self::Announce { .. }
            | Self::RecoveryPush { .. }
            | Self::RecoveryDelete { .. }
            | Self::InboundTransfer { .. }
            | Self::InboundMeta { .. }
            | Self::InboundPull { .. } => {}
        }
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

#[derive(Clone, Debug)]
pub(super) struct ReleasedWork {
    #[cfg_attr(not(test), allow(dead_code))]
    claim_id: ClaimId,
    pub(super) checkout_id: String,
    pub(super) op: ClaimOp,
}

#[cfg(test)]
impl ReleasedWork {
    pub(super) fn matches_durable(&self, id: DurableClaimId) -> bool {
        self.claim_id == id.0
    }
}

#[derive(Debug)]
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
        op_id: OperationId,
        dir_basis: Option<DirCasBasis>,
    },
    Rename {
        checkout_id: String,
        op_id: OperationId,
        from: CanonicalPath,
        to: CanonicalPath,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    },
    RecoveryPush {
        checkout_id: String,
        #[allow(dead_code)]
        epoch_id: EpochId,
        path: CanonicalPath,
    },
    RecoveryDelete {
        checkout_id: String,
        #[allow(dead_code)]
        epoch_id: EpochId,
        path: CanonicalPath,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SlaveCompletedInbound {
    Applied,
    Failed(TransferFailure),
}

pub(super) enum InboundBulkFinish {
    Commit {
        entry_gen: PendingGen,
        transfer_id: TransferId,
        checkout_id: String,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
        verified: apply::VerifiedContent,
    },
    NotPending {
        entry_gen: PendingGen,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FinishedInboundMeta {
    pub(super) checkout_id: String,
    pub(super) path: CanonicalPath,
    pub(super) new: FileMetadata,
    pub(super) sidecar_policy: SidecarPolicy,
    pub(super) fail_on_unreadable: bool,
}

#[derive(Default)]
struct CheckoutLocks {
    trie: CheckoutLockTrie,
    hashing_to_claim: HashMap<CanonicalPath, ClaimId>,
    announce_to_claim: HashMap<CanonicalPath, ClaimId>,
    meta_to_claim: HashMap<CanonicalPath, ClaimId>,
    pull_to_claim: HashMap<CanonicalPath, ClaimId>,
    delete_roots: HashMap<CanonicalPath, Vec<ClaimId>>,
}

impl CheckoutLocks {
    fn is_empty(&self) -> bool {
        self.trie.is_empty()
            && self.hashing_to_claim.is_empty()
            && self.announce_to_claim.is_empty()
            && self.meta_to_claim.is_empty()
            && self.pull_to_claim.is_empty()
            && self.delete_roots.is_empty()
    }
}

/// Single authoritative registry for all in-flight [`Slave`] operations and
/// outbound CAS scheduling state: outbound announces/deletes/renames/hashing/
/// staged claims, recovery ops, inbound bulk transfers, inbound meta verifies,
/// inbound dir-list pulls, parents-before-children dirty paths, and queued
/// rename hints.
///
/// Every secondary index (`checkouts`, `transfer_to_claim`,
/// `meta_job_to_claim`, `recovery_by_checkout`, and `pending_bulk`'s `ClaimId`
/// payload) holds IDs only and is maintained in strict bijection with `claims`.
pub(super) struct OperationRegistry {
    next_claim_id: u64,
    next_meta_job_id: u64,
    claims: HashMap<ClaimId, ClaimRecord>,
    checkouts: HashMap<String, CheckoutLocks>,
    transfer_to_claim: HashMap<TransferId, TransferState>,
    meta_job_to_claim: HashMap<u64, ClaimId>,
    recovery_by_checkout: HashMap<String, HashSet<ClaimId>>,
    pending_bulk: BulkApplyTracker<TransferId, ClaimId>,
    completed_inbound: CompletedTransferCache<TransferId, SlaveCompletedInbound>,
    rename_count: usize,
    meta_count: usize,
    pull_count: usize,
    dropped_meta_jobs: Arc<Mutex<Vec<u64>>>,
    has_dropped_meta_jobs: Arc<AtomicBool>,
    needs_pump: bool,
    journal_scheduler: JournalScheduler,
    pub(super) dirty: BTreeMap<(String, usize, CanonicalPath), DirtyMode>,
    pub(super) rename_hints: RenameHintQueue,
}

impl OperationRegistry {
    pub(super) fn new() -> Self {
        Self {
            next_claim_id: 1,
            next_meta_job_id: 1,
            claims: HashMap::new(),
            checkouts: HashMap::new(),
            transfer_to_claim: HashMap::new(),
            meta_job_to_claim: HashMap::new(),
            recovery_by_checkout: HashMap::new(),
            pending_bulk: BulkApplyTracker::new(),
            completed_inbound: CompletedTransferCache::new(),
            rename_count: 0,
            meta_count: 0,
            pull_count: 0,
            dropped_meta_jobs: Arc::new(Mutex::new(Vec::new())),
            has_dropped_meta_jobs: Arc::new(AtomicBool::new(false)),
            needs_pump: false,
            journal_scheduler: JournalScheduler::new(),
            dirty: BTreeMap::new(),
            rename_hints: RenameHintQueue::default(),
        }
    }

    #[cfg(test)]
    pub(super) fn journal_dispatch_state(
        &self,
        checkout_id: &str,
        op_id: OperationId,
    ) -> JournalDispatchState {
        self.journal_scheduler.dispatch_state(checkout_id, op_id)
    }

    pub(super) fn is_journal_op_ready(&self, checkout_id: &str, op_id: OperationId) -> bool {
        self.journal_scheduler.is_ready(checkout_id, op_id)
    }

    #[cfg(test)]
    pub(super) fn reconcile_round(&self, checkout_id: &str) -> u64 {
        self.journal_scheduler.reconcile_round(checkout_id)
    }

    #[cfg(test)]
    pub(super) fn defer_journal_until_subscription(
        &mut self,
        checkout_id: &str,
        op_id: OperationId,
    ) {
        self.journal_scheduler
            .defer_until_subscription(checkout_id, op_id);
    }

    #[cfg(test)]
    pub(super) fn defer_journal_until_recovery(
        &mut self,
        checkout_id: &str,
        op_id: OperationId,
        dep: RecoveryDependency,
    ) {
        self.journal_scheduler
            .defer_until_recovery(checkout_id, op_id, dep);
    }

    #[cfg(test)]
    pub(super) fn defer_journal_for_reconciliation(
        &mut self,
        checkout_id: &str,
        op_id: OperationId,
    ) {
        self.journal_scheduler
            .defer_for_reconciliation(checkout_id, op_id);
    }

    pub(super) fn enqueue_journal_ready(&mut self, checkout_id: &str, op_id: OperationId) {
        self.journal_scheduler.enqueue_ready(checkout_id, op_id);
    }

    pub(super) fn on_journal_dispatched(&mut self, checkout_id: &str, op_id: OperationId) {
        self.journal_scheduler.on_dispatched(checkout_id, op_id);
    }

    #[cfg(test)]
    pub(super) fn on_journal_settled(&mut self, checkout_id: &str, op_id: OperationId) {
        self.journal_scheduler.on_settled(checkout_id, op_id);
    }

    pub(super) fn on_journal_recovery_cleared(
        &mut self,
        checkout_id: &str,
        changed_prefix: &CanonicalPath,
        is_endpoint_clear: impl FnMut(&CanonicalPath) -> bool,
    ) -> Vec<OperationId> {
        self.journal_scheduler
            .on_recovery_cleared(checkout_id, changed_prefix, is_endpoint_clear)
    }

    pub(super) fn advance_reconcile_round(&mut self, checkout_id: &str) -> Vec<OperationId> {
        self.journal_scheduler.advance_reconcile_round(checkout_id)
    }

    pub(super) fn ready_journal_ops(&self, checkout_id: &str) -> Option<&HashSet<OperationId>> {
        self.journal_scheduler.ready_ops(checkout_id)
    }

    pub(super) fn retain_ready_journal_ops(
        &mut self,
        checkout_id: &str,
        keep: impl FnMut(OperationId) -> bool,
    ) {
        self.journal_scheduler.retain_ready_ops(checkout_id, keep);
    }

    pub(super) fn clear_ready_journal_ops(&mut self, checkout_id: &str) {
        self.journal_scheduler.clear_ready_ops(checkout_id);
    }

    fn index_transfer(&mut self, transfer_id: TransferId, claim_id: ClaimId) {
        debug_assert!(!transfer_id.is_none(), "cannot register TransferId::NONE");
        let prev = self
            .transfer_to_claim
            .insert(transfer_id, TransferState::InFlight(claim_id));
        debug_assert!(
            prev.is_none(),
            "duplicate TransferId {transfer_id:?} in OperationRegistry"
        );
    }

    fn remove_transfer_if_owned(
        transfer_to_claim: &mut HashMap<TransferId, TransferState>,
        transfer_id: &TransferId,
        claim_id: ClaimId,
    ) {
        if transfer_to_claim
            .get(transfer_id)
            .is_some_and(|state| state.claim_id() == claim_id)
        {
            transfer_to_claim.remove(transfer_id);
        }
    }

    fn acquire_op(&mut self, checkout_id: &str, op: ClaimOp) -> Result<ClaimId, Blocked> {
        debug_assert!(
            !matches!(
                op,
                ClaimOp::InboundTransfer { .. }
                    | ClaimOp::InboundMeta { .. }
                    | ClaimOp::InboundPull { .. }
                    | ClaimOp::RecoveryPush { .. }
                    | ClaimOp::RecoveryDelete { .. }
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

    #[cfg(test)]
    pub(super) fn acquire_ephemeral(
        &mut self,
        checkout_id: &str,
        op: ClaimOp,
    ) -> Result<EphemeralClaimId, Blocked> {
        assert!(!op.is_durable(), "acquire_ephemeral requires non-durable ClaimOp");
        self.acquire_op(checkout_id, op).map(EphemeralClaimId)
    }

    #[cfg(test)]
    pub(super) fn acquire_durable(
        &mut self,
        checkout_id: &str,
        op: ClaimOp,
    ) -> Result<DurableClaimId, Blocked> {
        assert!(op.is_durable(), "acquire_durable requires durable ClaimOp");
        self.acquire_op(checkout_id, op).map(DurableClaimId)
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
                ClaimOp::InboundMeta { job_id, path, .. } => {
                    let prev_path = ck.meta_to_claim.insert(path.clone(), claim_id);
                    debug_assert!(prev_path.is_none(), "duplicate meta claim for {path:?}");
                    let prev_job = self.meta_job_to_claim.insert(*job_id, claim_id);
                    debug_assert!(prev_job.is_none(), "duplicate meta job_id {job_id}");
                    self.meta_count += 1;
                }
                ClaimOp::InboundPull { path } => {
                    let prev = ck.pull_to_claim.insert(path.clone(), claim_id);
                    debug_assert!(prev.is_none(), "duplicate pull claim for {path:?}");
                    self.pull_count += 1;
                }
                ClaimOp::RecoveryPush { .. } | ClaimOp::RecoveryDelete { .. } => unreachable!(),
            }
        } else if let ClaimOp::RecoveryPush { transfer_id, .. }
        | ClaimOp::RecoveryDelete { transfer_id, .. } = &op
        {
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

    fn apply_op_disposition(
        &mut self,
        checkout_id: &str,
        op_id: OperationId,
        disposition: &ReleaseDisposition,
    ) {
        match disposition {
            ReleaseDisposition::Settled | ReleaseDisposition::Superseded => {
                self.journal_scheduler.on_settled(checkout_id, op_id);
            }
            ReleaseDisposition::Requeue => {
                self.journal_scheduler.enqueue_ready(checkout_id, op_id);
            }
            ReleaseDisposition::AwaitRecovery(dep) => {
                self.journal_scheduler
                    .defer_until_recovery(checkout_id, op_id, dep.clone());
            }
            ReleaseDisposition::AwaitSubscription => {
                self.journal_scheduler
                    .defer_until_subscription(checkout_id, op_id);
            }
            ReleaseDisposition::DeferForReconciliation => {
                self.journal_scheduler
                    .defer_for_reconciliation(checkout_id, op_id);
            }
        }
    }

    fn apply_release_disposition(
        &mut self,
        checkout_id: &str,
        op: &ClaimOp,
        disposition: &ReleaseDisposition,
    ) {
        op.for_each_durable_op_id(|op_id| {
            self.apply_op_disposition(checkout_id, op_id, disposition);
        });
    }

    fn release_raw_with_disposition(
        &mut self,
        claim_id: ClaimId,
        disposition: ReleaseDisposition,
    ) -> Option<ReleasedWork> {
        let released = self.remove_claim_raw(claim_id)?;
        self.apply_release_disposition(&released.checkout_id, &released.op, &disposition);
        Some(released)
    }

    fn release_raw_ephemeral(&mut self, claim_id: ClaimId) -> Option<ReleasedWork> {
        debug_assert!(
            !self
                .claims
                .get(&claim_id)
                .is_some_and(|rec| rec.op.is_durable()),
            "durable claims must be released via release_durable / finish_durable_settlement"
        );
        self.remove_claim_raw(claim_id)
    }

    /// Release a durable (`ClaimOp::Delete` / `ClaimOp::Rename`) claim,
    /// requiring an explicit [`ReleaseDisposition`] at compile time so its
    /// durable `PENDING_OUTBOUND` operations can never be silently dropped.
    pub(super) fn release_durable(
        &mut self,
        id: DurableClaimId,
        disposition: ReleaseDisposition,
    ) -> Option<ReleasedWork> {
        self.release_raw_with_disposition(id.0, disposition)
    }

    /// Release an ephemeral (non-durable) claim. Durable [`DurableClaimId`]s
    /// are rejected at compile time.
    pub(super) fn release_ephemeral(&mut self, id: EphemeralClaimId) -> Option<ReleasedWork> {
        self.release_raw_ephemeral(id.0)
    }

    fn remove_claim_raw(&mut self, claim_id: ClaimId) -> Option<ReleasedWork> {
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
                        Self::remove_transfer_if_owned(
                            &mut self.transfer_to_claim,
                            transfer_id,
                            claim_id,
                        );
                        if ck.announce_to_claim.get(path) == Some(&claim_id) {
                            ck.announce_to_claim.remove(path);
                        }
                    }
                    ClaimOp::Delete { root, remaining } => {
                        for tid in remaining.keys() {
                            Self::remove_transfer_if_owned(
                                &mut self.transfer_to_claim,
                                tid,
                                claim_id,
                            );
                        }
                        if let Some(ids) = ck.delete_roots.get_mut(root) {
                            ids.retain(|&id| id != claim_id);
                            if ids.is_empty() {
                                ck.delete_roots.remove(root);
                            }
                        }
                    }
                    ClaimOp::Rename { transfer_id, .. } => {
                        Self::remove_transfer_if_owned(
                            &mut self.transfer_to_claim,
                            transfer_id,
                            claim_id,
                        );
                        self.rename_count = self
                            .rename_count
                            .checked_sub(1)
                            .expect("rename_count underflow");
                    }
                    ClaimOp::Staged { .. } => {}
                    ClaimOp::InboundTransfer { transfer_id, .. } => {
                        Self::remove_transfer_if_owned(
                            &mut self.transfer_to_claim,
                            transfer_id,
                            claim_id,
                        );
                        if self
                            .pending_bulk
                            .get(transfer_id)
                            .is_some_and(|e| e.extra == claim_id)
                        {
                            self.pending_bulk.remove(transfer_id);
                        }
                    }
                    ClaimOp::InboundMeta { job_id, path, .. } => {
                        if ck.meta_to_claim.get(path) == Some(&claim_id) {
                            ck.meta_to_claim.remove(path);
                        }
                        if self.meta_job_to_claim.get(job_id) == Some(&claim_id) {
                            self.meta_job_to_claim.remove(job_id);
                        }
                        self.meta_count = self
                            .meta_count
                            .checked_sub(1)
                            .expect("meta_count underflow");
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
                    ClaimOp::RecoveryPush { .. } | ClaimOp::RecoveryDelete { .. } => {
                        unreachable!()
                    }
                }
                if ck.is_empty() {
                    self.checkouts.remove(&record.checkout_id);
                }
            }
        } else if let ClaimOp::RecoveryPush { transfer_id, .. }
        | ClaimOp::RecoveryDelete { transfer_id, .. } = &record.op
        {
            Self::remove_transfer_if_owned(&mut self.transfer_to_claim, transfer_id, claim_id);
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

    pub(super) fn rollback_claim_handle(&mut self, handle: ClaimHandle) -> Option<ReleasedWork> {
        match handle {
            ClaimHandle::Ephemeral(id) => self.release_ephemeral(id),
            ClaimHandle::Durable(id) => self.release_durable(id, ReleaseDisposition::Requeue),
            ClaimHandle::DeleteRetryTransfer {
                claim_id,
                transfer_id,
                ..
            } => {
                let raw_id = claim_id.0;
                let (removed_entry, now_empty, checkout_id) = {
                    let record = self.claims.get_mut(&raw_id)?;
                    let ClaimOp::Delete { remaining, .. } = &mut record.op else {
                        return None;
                    };
                    let removed = remaining.remove(&transfer_id)?;
                    (removed, remaining.is_empty(), record.checkout_id.clone())
                };
                Self::remove_transfer_if_owned(&mut self.transfer_to_claim, &transfer_id, raw_id);
                let (path, op_id, dir_basis) = removed_entry;
                self.journal_scheduler.enqueue_ready(&checkout_id, op_id);
                if now_empty {
                    let _ = self.remove_claim_raw(raw_id);
                }
                let mut remaining = HashMap::with_capacity(1);
                remaining.insert(transfer_id, (path.clone(), op_id, dir_basis));
                Some(ReleasedWork {
                    claim_id: raw_id,
                    checkout_id,
                    op: ClaimOp::Delete {
                        root: path,
                        remaining,
                    },
                })
            }
        }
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

    /// Returns `true` if `path` is blocked by any in-memory claim or queued
    /// rename hint OTHER than a single exact-path `ClaimOp::Announce` on
    /// `path` with matching `(kind, expected_node)`.
    pub(super) fn is_blocked_except_matching_announce(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        kind: EntryKind,
        node: FileNode,
    ) -> bool {
        let lock = announce_lock(kind);
        if self.rename_hints.conflicts_with(checkout_id, path, lock) {
            return true;
        }
        let Some(ck) = self.checkouts.get(checkout_id) else {
            return false;
        };
        if !ck.trie.conflicts_with(path, lock) {
            return false;
        }
        let Some(&claim_id) = ck.announce_to_claim.get(path) else {
            return true;
        };
        let matches = self.claims.get(&claim_id).is_some_and(|rec| {
            rec.checkout_id == checkout_id
                && matches!(
                    &rec.op,
                    ClaimOp::Announce {
                        path: p,
                        kind: k,
                        expected_node: n,
                        ..
                    } if p == path && *k == kind && *n == node
                )
        });
        if !matches {
            return true;
        }
        ck.trie.conflicts_with_excluding_one_at(path, lock)
    }

    pub(super) fn has_active_structural_cover(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.trie.has_structural_cover(path))
    }

    pub(super) fn has_subtree_rename_or_delete(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        self.has_active_structural_cover(checkout_id, path)
            || self.rename_hints.has_structural_cover(checkout_id, path)
    }

    pub(super) fn rename_count(&self) -> usize {
        self.rename_count
    }

    pub(super) fn pending_inbound_count(&self) -> usize {
        let live_meta = if self.meta_job_to_claim.is_empty() {
            0
        } else {
            self.meta_job_to_claim
                .values()
                .filter(|&&id| self.is_meta_claim_live(id))
                .count()
        };
        self.pending_bulk.len() + live_meta
    }

    pub(super) fn pending_pull_count(&self) -> usize {
        self.pull_count
    }

    pub(super) fn has_inbound_for_checkout(&self, checkout_id: &str) -> bool {
        self.pending_bulk.has_checkout(&(), checkout_id)
            || self.checkouts.get(checkout_id).is_some_and(|ck| {
                !ck.pull_to_claim.is_empty()
                    || ck
                        .meta_to_claim
                        .values()
                        .any(|&id| self.is_meta_claim_live(id))
            })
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
    ) -> Result<EphemeralClaimId, Blocked> {
        self.acquire_op(checkout_id, ClaimOp::Staged { path, kind })
            .map(EphemeralClaimId)
    }

    pub(super) fn record_staged_subtree(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
    ) -> EphemeralClaimId {
        EphemeralClaimId(self.insert_claim(
            checkout_id,
            ClaimOp::Staged {
                path,
                kind: EntryKind::File,
            },
        ))
    }

    pub(super) fn record_hashing(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
    ) -> Option<EphemeralClaimId> {
        if self.has_hashing(checkout_id, &path) {
            return None;
        }
        Some(EphemeralClaimId(
            self.insert_claim(checkout_id, ClaimOp::Hashing { path }),
        ))
    }

    pub(super) fn has_hashing(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.hashing_to_claim.contains_key(path))
    }

    pub(super) fn active_hashing_paths(&self, checkout_id: &str) -> Vec<CanonicalPath> {
        self.checkouts
            .get(checkout_id)
            .map(|ck| ck.hashing_to_claim.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub(super) fn release_hashing(&mut self, checkout_id: &str, path: &CanonicalPath) -> bool {
        let Some(claim_id) = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.hashing_to_claim.get(path).copied())
        else {
            return false;
        };
        self.release_raw_ephemeral(claim_id).is_some()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn register_announce(
        &mut self,
        claim_id: Option<EphemeralClaimId>,
        transfer_id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
        expected_node: FileNode,
    ) -> EphemeralClaimId {
        EphemeralClaimId(match claim_id {
            Some(cid) => self.promote_staged_to_announce(
                cid.0,
                transfer_id,
                checkout_id,
                path,
                kind,
                content_hash,
                expected_node,
            ),
            None => self.record_announce(
                transfer_id,
                checkout_id,
                path,
                kind,
                content_hash,
                expected_node,
            ),
        })
    }

    fn record_announce(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
        expected_node: FileNode,
    ) -> ClaimId {
        if let Some(prev) = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.announce_to_claim.get(&path).copied())
        {
            self.release_raw_ephemeral(prev);
        }
        self.insert_claim(
            checkout_id,
            ClaimOp::Announce {
                transfer_id,
                path,
                kind,
                content_hash,
                expected_node,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn promote_staged_to_announce(
        &mut self,
        claim_id: ClaimId,
        transfer_id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        kind: EntryKind,
        content_hash: ContentHash,
        expected_node: FileNode,
    ) -> ClaimId {
        if let Some(prev) = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.announce_to_claim.get(&path).copied())
            .filter(|&prev| prev != claim_id)
        {
            self.release_raw_ephemeral(prev);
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
                expected_node,
            };
            self.index_transfer(transfer_id, claim_id);
            self.checkouts
                .get_mut(checkout_id)
                .expect("staged claim holds checkout entry")
                .announce_to_claim
                .insert(path, claim_id);
            claim_id
        } else {
            self.release_raw_ephemeral(claim_id);
            self.record_announce(
                transfer_id,
                checkout_id,
                path,
                kind,
                content_hash,
                expected_node,
            )
        }
    }

    pub(super) fn record_delete(
        &mut self,
        checkout_id: &str,
        root: CanonicalPath,
        remaining: HashMap<TransferId, (CanonicalPath, OperationId, Option<DirCasBasis>)>,
    ) -> Option<DurableClaimId> {
        if remaining.is_empty() {
            return None;
        }
        Some(DurableClaimId(
            self.insert_claim(checkout_id, ClaimOp::Delete { root, remaining }),
        ))
    }

    pub(super) fn record_delete_dir_retry(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: CanonicalPath,
        op_id: OperationId,
        dir_basis: DirCasBasis,
    ) -> ClaimHandle {
        if let Some(claim_id) = self.find_covering_delete(checkout_id, &path) {
            if let Some(ClaimRecord {
                op: ClaimOp::Delete { remaining, .. },
                ..
            }) = self.claims.get_mut(&claim_id)
            {
                remaining.insert(transfer_id, (path.clone(), op_id, Some(dir_basis.clone())));
                self.index_transfer(transfer_id, claim_id);
                return ClaimHandle::DeleteRetryTransfer {
                    claim_id: DurableClaimId(claim_id),
                    transfer_id,
                    path,
                    op_id,
                    dir_basis: Some(dir_basis),
                };
            }
        }
        let mut remaining = HashMap::with_capacity(1);
        remaining.insert(transfer_id, (path.clone(), op_id, Some(dir_basis)));
        ClaimHandle::Durable(DurableClaimId(self.insert_claim(
            checkout_id,
            ClaimOp::Delete { root: path, remaining },
        )))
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_rename(
        &mut self,
        transfer_id: TransferId,
        op_id: OperationId,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
        expected_to_node: FileNode,
        from_dir: Option<(DirCasBasis, FileMetadata)>,
    ) -> DurableClaimId {
        DurableClaimId(self.insert_claim(
            checkout_id,
            ClaimOp::Rename {
                transfer_id,
                op_id,
                from,
                to,
                expected_to_node,
                from_dir,
            },
        ))
    }

    pub(super) fn record_recovery_push(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        epoch_id: EpochId,
        path: CanonicalPath,
        expected_node: FileNode,
    ) -> EphemeralClaimId {
        EphemeralClaimId(self.insert_claim(
            checkout_id,
            ClaimOp::RecoveryPush {
                transfer_id,
                epoch_id,
                path,
                expected_node,
            },
        ))
    }

    pub(super) fn record_recovery_delete(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        epoch_id: EpochId,
        path: CanonicalPath,
    ) -> EphemeralClaimId {
        EphemeralClaimId(self.insert_claim(
            checkout_id,
            ClaimOp::RecoveryDelete {
                transfer_id,
                epoch_id,
                path,
            },
        ))
    }

    pub(super) fn clear_recovery(&mut self, checkout_id: &str) {
        let Some(ids) = self.recovery_by_checkout.remove(checkout_id) else {
            return;
        };
        for claim_id in ids {
            let released = self.release_raw_ephemeral(claim_id);
            debug_assert!(matches!(
                released,
                Some(ReleasedWork {
                    op: ClaimOp::RecoveryPush { .. } | ClaimOp::RecoveryDelete { .. },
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
    ) -> EphemeralClaimId {
        self.drop_inbound_at_path(checkout_id, &path);
        let claim_id = self.insert_claim(
            checkout_id,
            ClaimOp::InboundTransfer {
                transfer_id,
                path: path.clone(),
                sidecar_policy,
            },
        );
        self.completed_inbound.remove(&transfer_id);
        self.pending_bulk.track(
            transfer_id,
            transfer_id,
            checkout_id.to_string(),
            path,
            new,
            claim_id,
            Instant::now(),
        );
        EphemeralClaimId(claim_id)
    }

    fn is_meta_claim_live(&self, claim_id: ClaimId) -> bool {
        matches!(
            self.claims.get(&claim_id).map(|r| &r.op),
            Some(ClaimOp::InboundMeta { live, .. }) if live.load(Ordering::Acquire)
        )
    }

    /// Release any `InboundMeta` claims whose [`super::ApplyMetaJob`] /
    /// [`super::ApplyMetaOutcome`] was dropped without reaching
    /// [`super::Slave::finish_apply_meta`], freeing their `CheckoutLockTrie`
    /// locks and secondary indices in O(dropped) time (O(1) lock-free when no
    /// job has been dropped).
    pub(super) fn reap_dead_inbound_meta(&mut self) -> bool {
        if !self.has_dropped_meta_jobs.load(Ordering::Acquire) {
            return false;
        }
        let drained = {
            let Ok(mut queue) = self.dropped_meta_jobs.lock() else {
                return false;
            };
            let items = std::mem::take(&mut *queue);
            self.has_dropped_meta_jobs.store(false, Ordering::Release);
            items
        };
        let mut reaped = false;
        for job_id in drained {
            if let Some(claim_id) = self.meta_job_to_claim.get(&job_id).copied() {
                if !self.is_meta_claim_live(claim_id) {
                    self.release_raw_ephemeral(claim_id);
                    self.needs_pump = true;
                    reaped = true;
                }
            }
        }
        reaped
    }

    pub(super) fn needs_pump(&self) -> bool {
        self.needs_pump
    }

    pub(super) fn mark_needs_pump(&mut self) {
        self.needs_pump = true;
    }

    pub(super) fn clear_needs_pump(&mut self) {
        self.needs_pump = false;
    }

    pub(super) fn track_inbound_meta(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        new: FileMetadata,
        sidecar_policy: SidecarPolicy,
        fail_on_unreadable: bool,
    ) -> (u64, EphemeralClaimId, MetaJobGuard) {
        self.drop_inbound_at_path(checkout_id, &path);
        let job_id = self.next_meta_job_id;
        self.next_meta_job_id = self
            .next_meta_job_id
            .checked_add(1)
            .expect("meta job_id overflow");
        let (guard, live) = MetaJobGuard::new(
            job_id,
            Arc::clone(&self.dropped_meta_jobs),
            Arc::clone(&self.has_dropped_meta_jobs),
        );
        let claim_id = self.insert_claim(
            checkout_id,
            ClaimOp::InboundMeta {
                job_id,
                path,
                new,
                sidecar_policy,
                fail_on_unreadable,
                live,
            },
        );
        (job_id, EphemeralClaimId(claim_id), guard)
    }

    pub(super) fn finish_inbound_meta(&mut self, job_id: u64) -> Option<FinishedInboundMeta> {
        let claim_id = self.meta_job_to_claim.get(&job_id).copied()?;
        let released = self.release_raw_ephemeral(claim_id)?;
        let ClaimOp::InboundMeta {
            path,
            new,
            sidecar_policy,
            fail_on_unreadable,
            ..
        } = released.op
        else {
            unreachable!("meta_job_to_claim must point to InboundMeta");
        };
        Some(FinishedInboundMeta {
            checkout_id: released.checkout_id,
            path,
            new,
            sidecar_policy,
            fail_on_unreadable,
        })
    }

    /// If an inbound bulk transfer is already pending at `(checkout_id, path)`
    /// for the exact same target [`FileMetadata`], merge its sidecar policy in
    /// place instead of evicting and restarting the download.
    pub(super) fn reuse_matching_inbound_transfer(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
        sidecar_policy: SidecarPolicy,
    ) -> bool {
        let matching_tid = self
            .pending_bulk
            .slot_keys(&(), checkout_id, path)
            .copied()
            .find(|tid| {
                self.pending_bulk
                    .get(tid)
                    .is_some_and(|entry| &entry.new == new)
            });
        let Some(tid) = matching_tid else {
            return false;
        };
        let claim_id = self
            .pending_bulk
            .get(&tid)
            .expect("slot_keys entry must exist in waiting")
            .extra;
        if let Some(rec) = self.claims.get_mut(&claim_id) {
            if let ClaimOp::InboundTransfer {
                sidecar_policy: existing_policy,
                ..
            } = &mut rec.op
            {
                *existing_policy = merge_sidecar_policy(*existing_policy, sidecar_policy);
            }
        }
        true
    }

    /// If an off-actor `InboundMeta` verification job is already in flight at
    /// `(checkout_id, path)` for the exact same target [`FileMetadata`], merge
    /// its policies in place without spawning a duplicate file hash.
    ///
    /// If the tracked `InboundMeta` job was dropped (its [`MetaJobGuard`]
    /// flipped `live` to `false`), immediately reap its stale claim and return
    /// `false` so the caller spawns a fresh job right away.
    pub(super) fn reuse_matching_inbound_meta(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        new: &FileMetadata,
        sidecar_policy: SidecarPolicy,
        fail_on_unreadable: bool,
    ) -> bool {
        let Some(claim_id) = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.meta_to_claim.get(path).copied())
        else {
            return false;
        };
        if !self.is_meta_claim_live(claim_id) {
            self.release_raw_ephemeral(claim_id);
            self.needs_pump = true;
            return false;
        }
        let Some(rec) = self.claims.get_mut(&claim_id) else {
            return false;
        };
        let ClaimOp::InboundMeta {
            new: existing,
            sidecar_policy: existing_policy,
            fail_on_unreadable: existing_fail,
            ..
        } = &mut rec.op
        else {
            return false;
        };
        if existing != new {
            return false;
        }
        *existing_policy = merge_sidecar_policy(*existing_policy, sidecar_policy);
        *existing_fail |= fail_on_unreadable;
        true
    }

    /// True if `path` already has an active inbound operation (`InboundTransfer`,
    /// `InboundMeta`, `InboundPull`) covering it, an active `Hashing` claim, or
    /// a covering structural `Delete`/`Rename`. Intentionally does NOT treat
    /// `ClaimOp::Announce` as blocking so reconcile can re-announce leftover
    /// creates when master does not yet have them.
    pub(super) fn has_active_inbound_or_hashing(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        if self.has_hashing(checkout_id, path)
            || self.has_subtree_rename_or_delete(checkout_id, path)
        {
            return true;
        }
        let ck = self.checkouts.get(checkout_id);
        let check_path = |p: &CanonicalPath| {
            self.pending_bulk.has_slot(&(), checkout_id, p)
                || ck.is_some_and(|c| {
                    c.meta_to_claim
                        .get(p)
                        .is_some_and(|&id| self.is_meta_claim_live(id))
                        || c.pull_to_claim.contains_key(p)
                })
        };
        if check_path(path) {
            return true;
        }
        path.ancestors().any(|anc| check_path(&anc))
    }

    /// True if `WalkAction::Pull` for a non-directory `path` is already covered
    /// by an in-flight `InboundPull`, or by an active `InboundTransfer` or
    /// `InboundMeta` whose target `FileNode` matches `master_child`.
    pub(super) fn has_active_inbound_pull_or_matching(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        master_child: Option<&DirChild>,
    ) -> bool {
        let ck = self.checkouts.get(checkout_id);
        if ck.is_some_and(|c| c.pull_to_claim.contains_key(path)) {
            return true;
        }
        let Some(DirChild::File { node, .. }) = master_child else {
            return false;
        };
        if self
            .pending_bulk
            .slot_keys(&(), checkout_id, path)
            .any(|tid| {
                self.pending_bulk
                    .get(tid)
                    .is_some_and(|entry| file_node(&entry.new) == *node)
            })
        {
            return true;
        }
        if let Some(claim_id) = ck.and_then(|c| c.meta_to_claim.get(path).copied()) {
            if let Some(rec) = self.claims.get(&claim_id) {
                if let ClaimOp::InboundMeta { new, live, .. } = &rec.op {
                    if live.load(Ordering::Acquire) && file_node(new) == *node {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub(super) fn prepare_inbound_bulk(&self, header: &BulkHeader) -> Option<EntryKind> {
        self.pending_bulk
            .matching_pending(&header.transfer_id, header)
            .map(|entry| entry.new.kind())
    }

    pub(super) fn begin_inbound_job(&mut self, transfer_id: TransferId) -> Option<ActiveJobGuard> {
        self.pending_bulk.begin_job(&transfer_id)
    }

    pub(super) fn cancel_inbound_job(
        &mut self,
        transfer_id: TransferId,
        job_id: apply::BulkJobId,
    ) -> bool {
        self.pending_bulk.cancel_job(&transfer_id, job_id)
    }

    #[cfg(test)]
    pub(super) fn inbound_active_job_count(&self, transfer_id: TransferId) -> usize {
        self.pending_bulk.active_job_count(&transfer_id)
    }

    pub(super) fn record_completed_inbound(
        &mut self,
        transfer_id: TransferId,
        entry_gen: PendingGen,
        checkout_id: String,
        path: CanonicalPath,
        want_hash: ContentHash,
        outcome: SlaveCompletedInbound,
    ) {
        if !transfer_id.is_none() {
            self.completed_inbound.record(
                transfer_id,
                entry_gen,
                checkout_id,
                path,
                want_hash,
                outcome,
            );
        }
    }

    pub(super) fn lookup_completed_inbound(
        &self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Option<&SlaveCompletedInbound> {
        if transfer_id.is_none() {
            return None;
        }
        self.completed_inbound
            .lookup(&transfer_id, checkout_id, path, want_hash)
    }

    pub(super) fn lookup_completed_inbound_for_gen(
        &self,
        transfer_id: TransferId,
        entry_gen: PendingGen,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> Option<&SlaveCompletedInbound> {
        if transfer_id.is_none() {
            return None;
        }
        self.completed_inbound
            .lookup_for_gen(&transfer_id, entry_gen, checkout_id, path, want_hash)
    }

    pub(super) fn finish_inbound_bulk(&mut self, outcome: ApplyBulkOutcome) -> InboundBulkFinish {
        match self.pending_bulk.finish(outcome) {
            FinishDecision::Commit { entry, verified } => {
                let released = self
                    .release_raw_ephemeral(entry.extra)
                    .expect("pending_bulk entry missing authoritative claim");
                let ClaimOp::InboundTransfer { sidecar_policy, .. } = released.op else {
                    unreachable!("pending_bulk claim must be InboundTransfer");
                };
                InboundBulkFinish::Commit {
                    entry_gen: entry.entry_gen,
                    transfer_id: entry.transfer_id,
                    checkout_id: entry.checkout_id,
                    path: entry.path,
                    new: entry.new,
                    sidecar_policy,
                    verified,
                }
            }
            FinishDecision::NotPending {
                entry_gen,
                transfer_id,
                checkout_id,
                path,
                want_hash,
                ..
            } => InboundBulkFinish::NotPending {
                entry_gen,
                transfer_id,
                checkout_id,
                path,
                want_hash,
            },
            FinishDecision::Retry(msg) => InboundBulkFinish::Retry(msg),
            FinishDecision::Failed { entry, failure } => {
                debug_assert!(self.pending_bulk.get(&entry.transfer_id).is_none());
                let released = self.release_raw_ephemeral(entry.extra).expect(
                    "FinishDecision::Failed entry missing authoritative InboundTransfer claim",
                );
                debug_assert!(matches!(
                    released.op,
                    ClaimOp::InboundTransfer {
                        transfer_id,
                        ref path,
                        ..
                    } if transfer_id == entry.transfer_id && path == &entry.path
                ));
                self.record_completed_inbound(
                    entry.transfer_id,
                    entry.entry_gen,
                    entry.checkout_id.clone(),
                    entry.path.clone(),
                    entry.new.content_hash(),
                    SlaveCompletedInbound::Failed(failure.clone()),
                );
                InboundBulkFinish::Failed {
                    id: entry.transfer_id,
                    checkout_id: entry.checkout_id,
                    path: entry.path,
                    failure,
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
        let Some(TransferState::InFlight(claim_id)) =
            self.transfer_to_claim.get(&transfer_id).copied()
        else {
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
        matches && self.release_raw_ephemeral(claim_id).is_some()
    }

    pub(super) fn drop_inbound_at_path(&mut self, checkout_id: &str, path: &CanonicalPath) {
        for transfer_id in self.pending_bulk.remove_by_slot(&(), checkout_id, path) {
            if let Some(state) = self.transfer_to_claim.get(&transfer_id).copied() {
                self.release_raw_ephemeral(state.claim_id());
            }
        }
        if let Some(claim_id) = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.meta_to_claim.get(path).copied())
        {
            self.release_raw_ephemeral(claim_id);
        }
    }

    pub(super) fn clear_inbound_under(&mut self, checkout_id: &str, prefix: &CanonicalPath) {
        for (_transfer_id, entry) in self
            .pending_bulk
            .remove_by_checkout_under(&(), checkout_id, prefix)
        {
            self.release_raw_ephemeral(entry.extra);
        }
        let covered_claims: Vec<ClaimId> = self
            .checkouts
            .get(checkout_id)
            .map(|ck| {
                ck.pull_to_claim
                    .iter()
                    .chain(ck.meta_to_claim.iter())
                    .filter_map(|(path, &claim_id)| prefix.covers(path).then_some(claim_id))
                    .collect()
            })
            .unwrap_or_default();
        for claim_id in covered_claims {
            self.release_raw_ephemeral(claim_id);
        }
    }

    pub(super) fn insert_inbound_pull(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
    ) -> Option<EphemeralClaimId> {
        if self
            .checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.pull_to_claim.contains_key(&path))
        {
            return None;
        }
        Some(EphemeralClaimId(
            self.insert_claim(checkout_id, ClaimOp::InboundPull { path }),
        ))
    }

    pub(super) fn remove_inbound_pull(&mut self, checkout_id: &str, path: &CanonicalPath) -> bool {
        let Some(claim_id) = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.pull_to_claim.get(path).copied())
        else {
            return false;
        };
        self.release_raw_ephemeral(claim_id).is_some()
    }

    /// Scoped transfer settlement: matches `(id, checkout_id, path, outcome)`
    /// against an `InFlight` transfer, immediately removes ephemeral claims or
    /// transitions durable claims from `InFlight -> Settling`, invokes `f`,
    /// and for durable transfers ALWAYS finalizes `Settling` (applying the
    /// returned `ReleaseDisposition` on `Ok`, or `ReleaseDisposition::Requeue`
    /// on `Err` or unwind).
    ///
    /// Because `Settling` transitions are strictly scoped to this call, no
    /// settlement token can escape, a `Settling` transfer cannot be settled
    /// twice, and an error can never strand a durable claim in release or
    /// debug builds.
    pub(super) fn settle_transfer_scoped<T, E>(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        outcome: &TransferOutcome,
        f: impl FnOnce(SettledOperation) -> Result<SettlementCommit<T>, E>,
    ) -> Result<Option<T>, E> {
        let Some((settled, pending_durable)) =
            self.begin_transfer_settlement(id, checkout_id, path, outcome)
        else {
            return Ok(None);
        };
        let guard = DurableSettlementGuard {
            registry: self,
            pending: pending_durable,
        };
        match f(settled) {
            Ok(SettlementCommit::Ephemeral(value)) => {
                debug_assert!(
                    guard.pending.is_none(),
                    "durable transfer {id:?} returned SettlementCommit::Ephemeral instead of Durable"
                );
                // If a durable transfer ever returned `Ephemeral` in release
                // builds, dropping `guard` fails safe by requeuing it.
                Ok(Some(value))
            }
            Ok(SettlementCommit::Durable { disposition, value }) => {
                debug_assert!(
                    guard.pending.is_some(),
                    "ephemeral transfer {id:?} returned SettlementCommit::Durable instead of Ephemeral"
                );
                guard.finish(disposition);
                Ok(Some(value))
            }
            Err(err) => {
                drop(guard);
                Err(err)
            }
        }
    }

    fn begin_transfer_settlement(
        &mut self,
        id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        outcome: &TransferOutcome,
    ) -> Option<(SettledOperation, Option<PendingDurableSettlement>)> {
        if id.is_none() {
            return None;
        }
        let TransferState::InFlight(claim_id) = self.transfer_to_claim.get(&id).copied()? else {
            return None;
        };
        let rec = self.claims.get(&claim_id)?;
        if rec.checkout_id != checkout_id || !rec.op.accepts_result(id, path, outcome) {
            return None;
        }

        match &rec.op {
            ClaimOp::InboundTransfer { .. } => {
                let entry = self
                    .pending_bulk
                    .settle_matching(&id, checkout_id, path, outcome)?;
                debug_assert_eq!(entry.extra, claim_id);
                let released = self.release_raw_ephemeral(claim_id);
                debug_assert!(matches!(
                    released,
                    Some(ReleasedWork {
                        op: ClaimOp::InboundTransfer { .. },
                        ..
                    })
                ));
                Some((
                    SettledOperation::Inbound {
                        checkout_id: entry.checkout_id,
                        path: entry.path,
                    },
                    None,
                ))
            }
            ClaimOp::Delete { remaining, .. } => {
                let (entry_path, op_id, dir_basis) = remaining.get(&id).expect("checked").clone();
                let rec_ck = rec.checkout_id.clone();
                self.transfer_to_claim
                    .insert(id, TransferState::Settling(claim_id));
                let pending = PendingDurableSettlement {
                    claim_id,
                    transfer_id: id,
                    checkout_id: rec_ck.clone(),
                    op_id,
                    kind: DurableTokenKind::Delete,
                };
                Some((
                    SettledOperation::Delete {
                        checkout_id: rec_ck,
                        path: entry_path,
                        op_id,
                        dir_basis,
                    },
                    Some(pending),
                ))
            }
            ClaimOp::Rename {
                op_id,
                from,
                to,
                from_dir,
                ..
            } => {
                let rec_ck = rec.checkout_id.clone();
                let op_id = *op_id;
                let from = from.clone();
                let to = to.clone();
                let from_dir = from_dir.clone();
                self.transfer_to_claim
                    .insert(id, TransferState::Settling(claim_id));
                let pending = PendingDurableSettlement {
                    claim_id,
                    transfer_id: id,
                    checkout_id: rec_ck.clone(),
                    op_id,
                    kind: DurableTokenKind::Rename,
                };
                Some((
                    SettledOperation::Rename {
                        checkout_id: rec_ck,
                        op_id,
                        from,
                        to,
                        from_dir,
                    },
                    Some(pending),
                ))
            }
            ClaimOp::Announce { .. }
            | ClaimOp::RecoveryPush { .. }
            | ClaimOp::RecoveryDelete { .. } => {
                let released = self.release_raw_ephemeral(claim_id)?;
                let settled = match released.op {
                    ClaimOp::Announce { path, .. } => SettledOperation::Announce {
                        checkout_id: released.checkout_id,
                        path,
                    },
                    ClaimOp::RecoveryPush { epoch_id, path, .. } => {
                        SettledOperation::RecoveryPush {
                            checkout_id: released.checkout_id,
                            epoch_id,
                            path,
                        }
                    }
                    ClaimOp::RecoveryDelete { epoch_id, path, .. } => {
                        SettledOperation::RecoveryDelete {
                            checkout_id: released.checkout_id,
                            epoch_id,
                            path,
                        }
                    }
                    _ => unreachable!("checked variant"),
                };
                Some((settled, None))
            }
            ClaimOp::Hashing { .. }
            | ClaimOp::Staged { .. }
            | ClaimOp::InboundMeta { .. }
            | ClaimOp::InboundPull { .. } => {
                unreachable!("non-transfer ClaimOp never accepts_result")
            }
        }
    }

    fn finish_durable_settlement(
        &mut self,
        pending: PendingDurableSettlement,
        disposition: ReleaseDisposition,
    ) {
        let PendingDurableSettlement {
            claim_id,
            transfer_id,
            checkout_id,
            op_id,
            kind,
        } = pending;

        let still_owned = self
            .transfer_to_claim
            .get(&transfer_id)
            .is_some_and(|state| state.claim_id() == claim_id)
            && self.claims.contains_key(&claim_id);
        if !still_owned {
            return;
        }

        match kind {
            DurableTokenKind::Delete => {
                let now_empty = if let Some(rec) = self.claims.get_mut(&claim_id) {
                    if let ClaimOp::Delete { remaining, .. } = &mut rec.op {
                        remaining.remove(&transfer_id);
                        remaining.is_empty()
                    } else {
                        false
                    }
                } else {
                    false
                };
                Self::remove_transfer_if_owned(
                    &mut self.transfer_to_claim,
                    &transfer_id,
                    claim_id,
                );
                if now_empty {
                    self.remove_claim_raw(claim_id);
                }
            }
            DurableTokenKind::Rename => {
                self.remove_claim_raw(claim_id);
            }
        }

        self.apply_op_disposition(&checkout_id, op_id, &disposition);
    }

    pub(super) fn abort_outbound_fulfill(
        &mut self,
        transfer_id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        want_hash: ContentHash,
    ) -> AbortedFulfill {
        let Some(TransferState::InFlight(claim_id)) =
            self.transfer_to_claim.get(&transfer_id).copied()
        else {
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
                ClaimOp::RecoveryPush {
                    transfer_id: tid,
                    path: p,
                    ..
                } if *tid == transfer_id && p == path => Some(AbortedFulfill::Recovery),
                _ => None,
            }
        });
        match kind {
            Some(aborted) => {
                self.release_raw_ephemeral(claim_id);
                aborted
            }
            None => AbortedFulfill::None,
        }
    }

    /// Clear session-scoped in-flight state while preserving queued local
    /// `rename_hints` (e.g. a local rename blocked behind a durable
    /// `PENDING_OUTBOUND` op before `SubscribeAck` completes).
    pub(super) fn clear_session(&mut self) {
        self.claims.clear();
        self.checkouts.clear();
        self.transfer_to_claim.clear();
        self.meta_job_to_claim.clear();
        self.recovery_by_checkout.clear();
        self.pending_bulk.clear();
        self.completed_inbound.clear_scope(&());
        self.rename_count = 0;
        self.meta_count = 0;
        self.pull_count = 0;
        self.dirty.clear();
        self.journal_scheduler.on_session_cleared();
        if let Ok(mut queue) = self.dropped_meta_jobs.lock() {
            queue.clear();
            self.has_dropped_meta_jobs.store(false, Ordering::Release);
        }
        self.needs_pump = false;
    }

    #[cfg(test)]
    pub(super) fn clear_all(&mut self) {
        self.clear_session();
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
                self.release_raw_with_disposition(id, ReleaseDisposition::Requeue);
            }
        }
        self.dirty.retain(|(ck, _, _), _| ck != checkout_id);
        self.rename_hints.drop_checkout(checkout_id);
        // Intentionally preserve `journal_scheduler` (`blocked`, `ready_queue`,
        // `reconcile_round`) so blocked journal ops remain gated until the
        // overlapping recovery prefix clears or the session resets, while
        // unrelated durable ops released above are requeued into `ready_queue`
        // for the next reconciliation round.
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
                self.release_raw_with_disposition(id, ReleaseDisposition::Requeue);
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
                self.release_raw_with_disposition(id, ReleaseDisposition::Superseded);
            }
        }
        self.completed_inbound.clear_checkout(&(), checkout_id);
        self.dirty.retain(|(ck, _, _), _| ck != checkout_id);
        self.rename_hints.drop_checkout(checkout_id);
        self.journal_scheduler.drop_checkout(checkout_id);
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.claims.is_empty()
            && self.checkouts.is_empty()
            && self.transfer_to_claim.is_empty()
            && self.meta_job_to_claim.is_empty()
            && self.recovery_by_checkout.is_empty()
            && self.pending_bulk.len() == 0
            && self.rename_count == 0
            && self.meta_count == 0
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
            ClaimOp::RecoveryPush {
                transfer_id,
                epoch_id,
                path,
                ..
            }
            | ClaimOp::RecoveryDelete {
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
        self.completed_inbound.assert_invariants();
        self.journal_scheduler.assert_invariants();

        let mut expected_tries: HashMap<String, CheckoutLockTrie> = HashMap::new();
        let mut expected_hashing: HashMap<(String, CanonicalPath), ClaimId> = HashMap::new();
        let mut expected_announce: HashMap<(String, CanonicalPath), ClaimId> = HashMap::new();
        let mut expected_meta: HashMap<(String, CanonicalPath), ClaimId> = HashMap::new();
        let mut expected_meta_jobs: HashMap<u64, ClaimId> = HashMap::new();
        let mut expected_pulls: HashMap<(String, CanonicalPath), ClaimId> = HashMap::new();
        let mut expected_delete_roots: HashMap<(String, CanonicalPath), HashSet<ClaimId>> =
            HashMap::new();
        let mut expected_transfers: HashMap<TransferId, ClaimId> = HashMap::new();
        let mut expected_recovery: HashMap<String, HashSet<ClaimId>> = HashMap::new();
        let mut expected_inbound_bulk: HashMap<TransferId, (String, CanonicalPath, ClaimId)> =
            HashMap::new();
        let mut expected_renames = 0usize;
        let mut expected_meta_count = 0usize;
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
                ClaimOp::RecoveryPush { transfer_id, .. }
                | ClaimOp::RecoveryDelete { transfer_id, .. } => {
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
                ClaimOp::InboundMeta { job_id, path, .. } => {
                    assert!(*job_id != 0);
                    assert!(expected_meta_jobs.insert(*job_id, claim_id).is_none());
                    assert!(
                        expected_meta
                            .insert((rec.checkout_id.clone(), path.clone()), claim_id)
                            .is_none()
                    );
                    expected_meta_count += 1;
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
        assert_eq!(self.meta_count, expected_meta_count);
        assert_eq!(self.pull_count, expected_pull_count);
        assert_eq!(self.transfer_to_claim.len(), expected_transfers.len());
        for (&tid, &state) in &self.transfer_to_claim {
            let claim_id = state.claim_id();
            assert_eq!(
                expected_transfers.get(&tid),
                Some(&claim_id),
                "transfer_to_claim entry {tid:?} -> {state:?} diverged from claims"
            );
            if matches!(state, TransferState::Settling(_)) {
                let rec = self
                    .claims
                    .get(&claim_id)
                    .expect("Settling transfer claim missing from claims");
                assert!(
                    rec.op.is_durable(),
                    "Settling transfer {tid:?} must belong to a durable claim"
                );
            }
        }
        assert_eq!(self.meta_job_to_claim, expected_meta_jobs);
        assert_eq!(self.recovery_by_checkout, expected_recovery);
        for (ck_id, set) in &self.recovery_by_checkout {
            assert!(!set.is_empty(), "empty recovery set left for {ck_id}");
        }

        assert_eq!(self.checkouts.len(), expected_tries.len());
        let mut actual_hashing = 0usize;
        let mut actual_announce = 0usize;
        let mut actual_meta = 0usize;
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
            for (path, &cid) in &ck.meta_to_claim {
                assert_eq!(
                    expected_meta.get(&(ck_id.clone(), path.clone())),
                    Some(&cid)
                );
                actual_meta += 1;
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
        assert_eq!(actual_meta, expected_meta.len());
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

fn merge_sidecar_policy(existing: SidecarPolicy, incoming: SidecarPolicy) -> SidecarPolicy {
    match (existing, incoming) {
        (SidecarPolicy::AlwaysIfDiffers, _) | (_, SidecarPolicy::AlwaysIfDiffers) => {
            SidecarPolicy::AlwaysIfDiffers
        }
        (SidecarPolicy::IfChangedFrom(a), SidecarPolicy::IfChangedFrom(b)) => {
            if a == b {
                SidecarPolicy::IfChangedFrom(a)
            } else {
                SidecarPolicy::AlwaysIfDiffers
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::file_node;
    use crate::meta::hash_bytes;

    fn p(raw: &str) -> CanonicalPath {
        CanonicalPath::parse(raw).expect("valid canonical path")
    }

    fn settle_ephemeral(
        reg: &mut OperationRegistry,
        id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        outcome: &TransferOutcome,
    ) -> Option<SettledOperation> {
        reg.settle_transfer_scoped::<_, ()>(id, checkout_id, path, outcome, |op| {
            Ok(SettlementCommit::Ephemeral(op))
        })
        .unwrap()
    }

    fn settle_durable(
        reg: &mut OperationRegistry,
        id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        outcome: &TransferOutcome,
        disposition: ReleaseDisposition,
    ) -> Option<SettledOperation> {
        reg.settle_transfer_scoped::<_, ()>(id, checkout_id, path, outcome, |op| {
            Ok(SettlementCommit::Durable {
                disposition,
                value: op,
            })
        })
        .unwrap()
    }

    #[test]
    fn settle_transfer_enforces_full_outcome_and_expected_node_matrix() {
        let mut reg = OperationRegistry::new();
        let meta = FileMetadata::file(4, 1_700_000_000_000, 0o100644, hash_bytes(b"body"));
        let expected = file_node(&meta);
        let wrong = FileNode::from_bytes([0xee; 32]);
        assert_ne!(expected, wrong);
        let ep = EpochId::from_bytes([0x44; 16]);

        // 1. Announce: only Accepted(Some(expected)) / Rejected(_) / Failed(_) on exact (ck, path).
        let ann_id = TransferId(1);
        reg.register_announce(
            None,
            ann_id,
            "src",
            p("/src/a.txt"),
            EntryKind::File,
            meta.content_hash(),
            expected,
        );
        reg.assert_invariants();
        for (tid, ck, path, outcome) in [
            (TransferId::NONE, "src", p("/src/a.txt"), TransferOutcome::Accepted(Some(expected))),
            (TransferId(999), "src", p("/src/a.txt"), TransferOutcome::Accepted(Some(expected))),
            (ann_id, "bak", p("/src/a.txt"), TransferOutcome::Accepted(Some(expected))),
            (ann_id, "bak", p("/src/a.txt"), TransferOutcome::Rejected(None)),
            (ann_id, "bak", p("/src/a.txt"), TransferOutcome::Failed(TransferFailure::KeepLive)),
            (ann_id, "src", p("/src/other.txt"), TransferOutcome::Accepted(Some(expected))),
            (ann_id, "src", p("/src/other.txt"), TransferOutcome::Rejected(None)),
            (ann_id, "src", p("/src/other.txt"), TransferOutcome::Failed(TransferFailure::KeepLive)),
            (ann_id, "src", p("/src/a.txt"), TransferOutcome::Accepted(None)),
            (ann_id, "src", p("/src/a.txt"), TransferOutcome::Accepted(Some(wrong))),
        ] {
            reg.assert_invariants();
            assert!(settle_ephemeral(&mut reg, tid, ck, &path, &outcome).is_none());
            reg.assert_invariants();
            assert!(reg.contains_transfer(ann_id));
            assert!(reg.is_blocked("src", &p("/src/a.txt"), LockKind::Point));
        }
        assert!(matches!(
            settle_ephemeral(
                &mut reg,
                ann_id,
                "src",
                &p("/src/a.txt"),
                &TransferOutcome::Accepted(Some(expected)),
            ),
            Some(SettledOperation::Announce {
                checkout_id,
                path,
            }) if checkout_id == "src" && path == p("/src/a.txt")
        ));
        assert!(reg.is_empty());
        reg.assert_invariants();

        for (tid, outcome) in [
            (TransferId(2), TransferOutcome::Rejected(None)),
            (TransferId(3), TransferOutcome::Rejected(Some(meta.clone()))),
            (TransferId(4), TransferOutcome::Failed(TransferFailure::KeepLive)),
        ] {
            reg.register_announce(
                None,
                tid,
                "src",
                p("/src/a.txt"),
                EntryKind::File,
                meta.content_hash(),
                expected,
            );
            assert!(matches!(
                settle_ephemeral(&mut reg, tid, "src", &p("/src/a.txt"), &outcome),
                Some(SettledOperation::Announce {
                    checkout_id,
                    path,
                }) if checkout_id == "src" && path == p("/src/a.txt")
            ));
            assert!(reg.is_empty());
            reg.assert_invariants();
        }

        // 2. Delete: only Accepted(None) / Rejected(_) / Failed(_) matching remaining[id].path.
        let (del_child, del_dir) = (TransferId(10), TransferId(11));
        let op_del_child =
            OperationId::from_position(crate::protocol::JournalPosition::new(1, 0x11).unwrap());
        let op_del_dir =
            OperationId::from_position(crate::protocol::JournalPosition::new(1, 0x12).unwrap());
        reg.record_delete(
            "src",
            p("/src/d"),
            HashMap::from([
                (del_child, (p("/src/d/child"), op_del_child, None)),
                (del_dir, (p("/src/d"), op_del_dir, None)),
            ]),
        );
        for (tid, ck, path, outcome) in [
            (del_child, "bak", p("/src/d/child"), TransferOutcome::Accepted(None)),
            (del_child, "src", p("/src/d"), TransferOutcome::Accepted(None)),
            (del_child, "src", p("/src/d"), TransferOutcome::Rejected(None)),
            (del_child, "src", p("/src/d"), TransferOutcome::Failed(TransferFailure::DirNotEmpty)),
            (del_child, "src", p("/src/d/child"), TransferOutcome::Accepted(Some(expected))),
            (del_child, "src", p("/src/d/child"), TransferOutcome::Accepted(Some(wrong))),
        ] {
            reg.assert_invariants();
            assert!(
                settle_durable(
                    &mut reg,
                    tid,
                    ck,
                    &path,
                    &outcome,
                    ReleaseDisposition::Settled,
                )
                .is_none()
            );
            reg.assert_invariants();
            assert!(reg.contains_transfer(del_child));
            assert!(reg.contains_transfer(del_dir));
            assert!(reg.is_blocked("src", &p("/src/d/new"), LockKind::Point));
        }
        let Some(SettledOperation::Delete {
            checkout_id,
            path,
            op_id,
            dir_basis,
        }) = settle_durable(
            &mut reg,
            del_child,
            "src",
            &p("/src/d/child"),
            &TransferOutcome::Accepted(None),
            ReleaseDisposition::Settled,
        )
        else {
            panic!("expected SettledOperation::Delete for del_child");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(path, p("/src/d/child"));
        assert_eq!(op_id, op_del_child);
        assert_eq!(dir_basis, None);
        reg.assert_invariants();
        assert!(!reg.contains_transfer(del_child));
        assert!(reg.contains_transfer(del_dir));
        assert!(
            settle_durable(
                &mut reg,
                del_dir,
                "src",
                &p("/src/d"),
                &TransferOutcome::Accepted(Some(wrong)),
                ReleaseDisposition::Settled,
            )
            .is_none()
        );
        reg.assert_invariants();
        let Some(SettledOperation::Delete {
            checkout_id,
            path,
            op_id,
            dir_basis,
        }) = settle_durable(
            &mut reg,
            del_dir,
            "src",
            &p("/src/d"),
            &TransferOutcome::Accepted(None),
            ReleaseDisposition::Settled,
        )
        else {
            panic!("expected SettledOperation::Delete for del_dir");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(path, p("/src/d"));
        assert_eq!(op_id, op_del_dir);
        assert_eq!(dir_basis, None);
        assert!(reg.is_empty());
        reg.assert_invariants();

        for (tid, outcome) in [
            (TransferId(12), TransferOutcome::Rejected(Some(meta.clone()))),
            (TransferId(13), TransferOutcome::Failed(TransferFailure::DirNotEmpty)),
        ] {
            reg.record_delete(
                "src",
                p("/src/d"),
                HashMap::from([(tid, (p("/src/d"), op_del_dir, None))]),
            );
            let Some(SettledOperation::Delete {
                checkout_id,
                path,
                op_id,
                dir_basis,
            }) = settle_durable(
                &mut reg,
                tid,
                "src",
                &p("/src/d"),
                &outcome,
                ReleaseDisposition::Settled,
            )
            else {
                panic!("expected SettledOperation::Delete");
            };
            assert_eq!(checkout_id, "src");
            assert_eq!(path, p("/src/d"));
            assert_eq!(op_id, op_del_dir);
            assert_eq!(dir_basis, None);
            assert!(reg.is_empty());
            reg.assert_invariants();
        }

        // 3. Rename: Accepted(Some(expected_to_node)) ONLY on `to`; Rejected/Failed on `from` or `to`.
        let ren_id = TransferId(20);
        let op_ren =
            OperationId::from_position(crate::protocol::JournalPosition::new(1, 0x21).unwrap());
        reg.record_rename(
            ren_id,
            op_ren,
            "src",
            p("/src/from"),
            p("/src/to"),
            expected,
            None,
        );
        for (ck, path, outcome) in [
            ("bak", p("/src/to"), TransferOutcome::Accepted(Some(expected))),
            ("src", p("/src/other"), TransferOutcome::Accepted(Some(expected))),
            ("src", p("/src/other"), TransferOutcome::Rejected(None)),
            ("src", p("/src/other"), TransferOutcome::Failed(TransferFailure::InvalidRename)),
            ("src", p("/src/from"), TransferOutcome::Accepted(Some(expected))),
            ("src", p("/src/from"), TransferOutcome::Accepted(None)),
            ("src", p("/src/to"), TransferOutcome::Accepted(None)),
            ("src", p("/src/to"), TransferOutcome::Accepted(Some(wrong))),
        ] {
            reg.assert_invariants();
            assert!(
                settle_durable(
                    &mut reg,
                    ren_id,
                    ck,
                    &path,
                    &outcome,
                    ReleaseDisposition::Settled,
                )
                .is_none()
            );
            reg.assert_invariants();
            assert!(reg.contains_transfer(ren_id));
            assert_eq!(reg.rename_count(), 1);
            assert!(reg.is_blocked("src", &p("/src/from"), LockKind::Point));
            assert!(reg.is_blocked("src", &p("/src/to"), LockKind::Point));
        }
        let Some(SettledOperation::Rename {
            checkout_id,
            op_id,
            from,
            to,
            from_dir,
        }) = settle_durable(
            &mut reg,
            ren_id,
            "src",
            &p("/src/to"),
            &TransferOutcome::Accepted(Some(expected)),
            ReleaseDisposition::Settled,
        )
        else {
            panic!("expected SettledOperation::Rename");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(op_id, op_ren);
        assert_eq!(from, p("/src/from"));
        assert_eq!(to, p("/src/to"));
        assert_eq!(from_dir, None);
        assert!(reg.is_empty());
        reg.assert_invariants();

        for (tid, path, outcome) in [
            (TransferId(21), p("/src/from"), TransferOutcome::Rejected(None)),
            (TransferId(22), p("/src/to"), TransferOutcome::Rejected(Some(meta.clone()))),
            (TransferId(23), p("/src/from"), TransferOutcome::Failed(TransferFailure::InvalidRename)),
            (TransferId(24), p("/src/to"), TransferOutcome::Failed(TransferFailure::InvalidRename)),
        ] {
            reg.record_rename(
                tid,
                op_ren,
                "src",
                p("/src/from"),
                p("/src/to"),
                expected,
                None,
            );
            let Some(SettledOperation::Rename {
                checkout_id,
                op_id,
                from,
                to,
                from_dir,
            }) = settle_durable(
                &mut reg,
                tid,
                "src",
                &path,
                &outcome,
                ReleaseDisposition::Settled,
            )
            else {
                panic!("expected SettledOperation::Rename");
            };
            assert_eq!(checkout_id, "src");
            assert_eq!(op_id, op_ren);
            assert_eq!(from, p("/src/from"));
            assert_eq!(to, p("/src/to"));
            assert_eq!(from_dir, None);
            assert!(reg.is_empty());
            reg.assert_invariants();
        }

        // 4. RecoveryPush: Accepted(Some(expected)) or Failed(_); NEVER Rejected(_) or Accepted(None/wrong).
        let rp_id = TransferId(30);
        reg.record_recovery_push(rp_id, "src", ep, p("/src/rp.txt"), expected);
        for (ck, path, outcome) in [
            ("bak", p("/src/rp.txt"), TransferOutcome::Accepted(Some(expected))),
            ("src", p("/src/other.txt"), TransferOutcome::Accepted(Some(expected))),
            ("src", p("/src/other.txt"), TransferOutcome::Failed(TransferFailure::MissingHash)),
            ("src", p("/src/rp.txt"), TransferOutcome::Accepted(None)),
            ("src", p("/src/rp.txt"), TransferOutcome::Accepted(Some(wrong))),
            ("src", p("/src/rp.txt"), TransferOutcome::Rejected(None)),
            ("src", p("/src/rp.txt"), TransferOutcome::Rejected(Some(meta.clone()))),
        ] {
            reg.assert_invariants();
            assert!(settle_ephemeral(&mut reg, rp_id, ck, &path, &outcome).is_none());
            reg.assert_invariants();
            assert!(reg.contains_transfer(rp_id));
            assert_eq!(reg.pending_recovery_count("src"), 1);
        }
        assert!(matches!(
            settle_ephemeral(
                &mut reg,
                rp_id,
                "src",
                &p("/src/rp.txt"),
                &TransferOutcome::Accepted(Some(expected)),
            ),
            Some(SettledOperation::RecoveryPush {
                checkout_id,
                epoch_id,
                path,
            }) if checkout_id == "src" && epoch_id == ep && path == p("/src/rp.txt")
        ));
        assert!(reg.is_empty());
        reg.assert_invariants();

        let rp_fail_id = TransferId(31);
        reg.record_recovery_push(rp_fail_id, "src", ep, p("/src/rp.txt"), expected);
        assert!(matches!(
            settle_ephemeral(
                &mut reg,
                rp_fail_id,
                "src",
                &p("/src/rp.txt"),
                &TransferOutcome::Failed(TransferFailure::MissingHash),
            ),
            Some(SettledOperation::RecoveryPush {
                checkout_id,
                epoch_id,
                path,
            }) if checkout_id == "src" && epoch_id == ep && path == p("/src/rp.txt")
        ));
        assert!(reg.is_empty());
        reg.assert_invariants();

        // 5. RecoveryDelete: Accepted(None) or Failed(_); NEVER Rejected(_) or Accepted(Some(_)).
        let rd_id = TransferId(40);
        reg.record_recovery_delete(rd_id, "src", ep, p("/src/rd.txt"));
        for (ck, path, outcome) in [
            ("bak", p("/src/rd.txt"), TransferOutcome::Accepted(None)),
            ("src", p("/src/other.txt"), TransferOutcome::Accepted(None)),
            ("src", p("/src/other.txt"), TransferOutcome::Failed(TransferFailure::DirNotEmpty)),
            ("src", p("/src/rd.txt"), TransferOutcome::Accepted(Some(expected))),
            ("src", p("/src/rd.txt"), TransferOutcome::Accepted(Some(wrong))),
            ("src", p("/src/rd.txt"), TransferOutcome::Rejected(None)),
            ("src", p("/src/rd.txt"), TransferOutcome::Rejected(Some(meta.clone()))),
        ] {
            reg.assert_invariants();
            assert!(settle_ephemeral(&mut reg, rd_id, ck, &path, &outcome).is_none());
            reg.assert_invariants();
            assert!(reg.contains_transfer(rd_id));
            assert_eq!(reg.pending_recovery_count("src"), 1);
        }
        // SignatureRequest abort must not consume RecoveryDelete either.
        assert_eq!(
            reg.abort_outbound_fulfill(rd_id, "src", &p("/src/rd.txt"), meta.content_hash()),
            AbortedFulfill::None
        );
        reg.assert_invariants();
        assert!(matches!(
            settle_ephemeral(
                &mut reg,
                rd_id,
                "src",
                &p("/src/rd.txt"),
                &TransferOutcome::Accepted(None),
            ),
            Some(SettledOperation::RecoveryDelete {
                checkout_id,
                epoch_id,
                path,
            }) if checkout_id == "src" && epoch_id == ep && path == p("/src/rd.txt")
        ));
        assert!(reg.is_empty());
        reg.assert_invariants();

        let rd_fail_id = TransferId(41);
        reg.record_recovery_delete(rd_fail_id, "src", ep, p("/src/rd.txt"));
        assert!(matches!(
            settle_ephemeral(
                &mut reg,
                rd_fail_id,
                "src",
                &p("/src/rd.txt"),
                &TransferOutcome::Failed(TransferFailure::DirNotEmpty),
            ),
            Some(SettledOperation::RecoveryDelete {
                checkout_id,
                epoch_id,
                path,
            }) if checkout_id == "src" && epoch_id == ep && path == p("/src/rd.txt")
        ));
        assert!(reg.is_empty());
        reg.assert_invariants();

        // 6. InboundTransfer: ONLY Failed(_) on exact (ck, path); NEVER Accepted(_) or Rejected(_).
        let in_id = TransferId(50);
        reg.track_inbound_transfer(
            in_id,
            "src",
            p("/src/in.txt"),
            meta.clone(),
            SidecarPolicy::AlwaysIfDiffers,
        );
        for (ck, path, outcome) in [
            ("bak", p("/src/in.txt"), TransferOutcome::Failed(TransferFailure::MissingHash)),
            ("src", p("/src/other.txt"), TransferOutcome::Failed(TransferFailure::MissingHash)),
            ("src", p("/src/in.txt"), TransferOutcome::Accepted(None)),
            ("src", p("/src/in.txt"), TransferOutcome::Accepted(Some(expected))),
            ("src", p("/src/in.txt"), TransferOutcome::Accepted(Some(wrong))),
            ("src", p("/src/in.txt"), TransferOutcome::Rejected(None)),
            ("src", p("/src/in.txt"), TransferOutcome::Rejected(Some(meta.clone()))),
        ] {
            reg.assert_invariants();
            assert!(settle_ephemeral(&mut reg, in_id, ck, &path, &outcome).is_none());
            reg.assert_invariants();
            assert!(reg.contains_transfer(in_id));
            assert_eq!(reg.pending_inbound_count(), 1);
            assert!(reg.is_blocked("src", &p("/src/in.txt"), LockKind::Point));
        }
        assert!(matches!(
            settle_ephemeral(
                &mut reg,
                in_id,
                "src",
                &p("/src/in.txt"),
                &TransferOutcome::Failed(TransferFailure::MissingHash),
            ),
            Some(SettledOperation::Inbound {
                checkout_id,
                path,
            }) if checkout_id == "src" && path == p("/src/in.txt")
        ));
        assert!(reg.is_empty());
        reg.assert_invariants();
    }

    #[test]
    fn meta_job_guard_retirement_queue_disarm_and_needs_pump() {
        let mut reg = OperationRegistry::new();
        let meta = FileMetadata::file(4, 1_700_000_000_000, 0o100644, hash_bytes(b"body"));

        // 1. Disarmed guard (normal settlement): zero queue enqueue, needs_pump stays false.
        let (job1, _cid1, mut guard1) = reg.track_inbound_meta(
            "src",
            p("/src/a.txt"),
            meta.clone(),
            SidecarPolicy::AlwaysIfDiffers,
            false,
        );
        assert_eq!(reg.pending_inbound_count(), 1);
        guard1.disarm();
        assert!(reg.finish_inbound_meta(job1).is_some());
        drop(guard1);
        assert!(!reg.has_dropped_meta_jobs.load(Ordering::Acquire));
        assert!(reg.dropped_meta_jobs.lock().unwrap().is_empty());
        assert!(!reg.reap_dead_inbound_meta());
        assert!(!reg.needs_pump());
        reg.assert_invariants();

        // 2. Armed guard dropped abnormally: enqueues job_id, pending_inbound_count
        // drops to 0 observationally without mutating claims, reap_dead_inbound_meta
        // releases claim in O(dropped) and sets needs_pump = true until clear_needs_pump().
        let (_job2, _cid2, guard2) = reg.track_inbound_meta(
            "src",
            p("/src/b.txt"),
            meta.clone(),
            SidecarPolicy::AlwaysIfDiffers,
            false,
        );
        assert_eq!(reg.pending_inbound_count(), 1);
        assert!(reg.is_blocked("src", &p("/src/b.txt"), LockKind::Point));
        drop(guard2);
        assert_eq!(reg.pending_inbound_count(), 0);
        assert!(reg.has_dropped_meta_jobs.load(Ordering::Acquire));
        assert!(reg.is_blocked("src", &p("/src/b.txt"), LockKind::Point));
        assert!(reg.reap_dead_inbound_meta());
        assert!(!reg.has_dropped_meta_jobs.load(Ordering::Acquire));
        assert!(!reg.is_blocked("src", &p("/src/b.txt"), LockKind::Point));
        assert!(reg.needs_pump());
        assert!(!reg.reap_dead_inbound_meta());
        assert!(reg.needs_pump());
        reg.clear_needs_pump();
        assert!(!reg.needs_pump());
        reg.assert_invariants();

        // 3. reuse_matching_inbound_meta on a dropped claim releases it and sets needs_pump.
        let (_job3, _cid3, guard3) = reg.track_inbound_meta(
            "src",
            p("/src/c.txt"),
            meta.clone(),
            SidecarPolicy::AlwaysIfDiffers,
            false,
        );
        drop(guard3);
        assert!(!reg.reuse_matching_inbound_meta(
            "src",
            &p("/src/c.txt"),
            &meta,
            SidecarPolicy::AlwaysIfDiffers,
            false,
        ));
        assert!(reg.needs_pump());
        assert!(!reg.is_blocked("src", &p("/src/c.txt"), LockKind::Point));
        // Subsequent reap drains the already-released job_id cleanly without losing needs_pump.
        assert!(!reg.reap_dead_inbound_meta());
        assert!(reg.needs_pump());
        reg.clear_needs_pump();

        // 4. clear_all drains queued dropped job IDs and clears needs_pump.
        let (_job4, _cid4, guard4) = reg.track_inbound_meta(
            "src",
            p("/src/d.txt"),
            meta,
            SidecarPolicy::AlwaysIfDiffers,
            false,
        );
        drop(guard4);
        assert!(reg.has_dropped_meta_jobs.load(Ordering::Acquire));
        reg.clear_all();
        assert!(!reg.has_dropped_meta_jobs.load(Ordering::Acquire));
        assert!(reg.dropped_meta_jobs.lock().unwrap().is_empty());
        assert!(!reg.needs_pump());
        assert!(reg.is_empty());
        reg.assert_invariants();
    }

    #[test]
    fn rollback_delete_retry_transfer_preserves_sibling_transfers() {
        let mut reg = OperationRegistry::new();
        let basis = DirCasBasis {
            basis: FileNode::from_bytes([1; 32]),
            mode: 0o040755,
            retried: false,
        };
        let sub_op = OperationId::from_position(
            crate::protocol::JournalPosition::new(1, 10).unwrap(),
        );
        let root_op = OperationId::from_position(
            crate::protocol::JournalPosition::new(1, 11).unwrap(),
        );
        let retry_op = OperationId::from_position(
            crate::protocol::JournalPosition::new(1, 12).unwrap(),
        );

        let mut remaining = HashMap::new();
        remaining.insert(TransferId(10), (p("/src/d/sub"), sub_op, Some(basis.clone())));
        remaining.insert(TransferId(11), (p("/src/d"), root_op, Some(basis.clone())));
        let claim_id = reg
            .record_delete("src", p("/src/d"), remaining)
            .expect("delete claim");
        reg.assert_invariants();

        // Settle child `TransferId(10)` (rejected on Master) while parent `TransferId(11)`
        // stays in-flight on the same covering `ClaimOp::Delete`.
        let Some(SettledOperation::Delete {
            checkout_id,
            path,
            op_id,
            dir_basis,
        }) = settle_durable(
            &mut reg,
            TransferId(10),
            "src",
            &p("/src/d/sub"),
            &TransferOutcome::Rejected(None),
            ReleaseDisposition::Settled,
        )
        else {
            panic!("expected SettledOperation::Delete");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(path, p("/src/d/sub"));
        assert_eq!(op_id, sub_op);
        assert_eq!(dir_basis, Some(basis.clone()));

        // Attach a directory-delete retry `TransferId(12)` onto the covering claim.
        let retry_basis = DirCasBasis {
            retried: true,
            ..basis.clone()
        };
        let handle = reg.record_delete_dir_retry(
            TransferId(12),
            "src",
            p("/src/d/sub"),
            retry_op,
            retry_basis.clone(),
        );
        assert_eq!(
            handle,
            ClaimHandle::DeleteRetryTransfer {
                claim_id,
                transfer_id: TransferId(12),
                path: p("/src/d/sub"),
                op_id: retry_op,
                dir_basis: Some(retry_basis.clone()),
            }
        );
        reg.assert_invariants();

        // Roll back ONLY the retry transfer: `TransferId(12)` is removed, while sibling
        // `TransferId(11)` and the covering `/src/d` lock remain intact and settleable!
        let released = reg
            .rollback_claim_handle(handle)
            .expect("retry transfer rolled back");
        assert_eq!(released.checkout_id, "src");
        assert!(matches!(
            released.op,
            ClaimOp::Delete { ref root, ref remaining }
                if root == &p("/src/d/sub") && remaining.len() == 1 && remaining.contains_key(&TransferId(12))
        ));
        reg.assert_invariants();
        assert!(reg.has_subtree_rename_or_delete("src", &p("/src/d/child")));
        assert!(
            settle_durable(
                &mut reg,
                TransferId(12),
                "src",
                &p("/src/d/sub"),
                &TransferOutcome::Accepted(None),
                ReleaseDisposition::Settled,
            )
            .is_none(),
            "rolled-back retry transfer must no longer settle"
        );
        let Some(SettledOperation::Delete {
            checkout_id,
            path,
            op_id,
            dir_basis,
        }) = settle_durable(
            &mut reg,
            TransferId(11),
            "src",
            &p("/src/d"),
            &TransferOutcome::Accepted(None),
            ReleaseDisposition::Settled,
        )
        else {
            panic!("sibling transfer on the covering Delete claim must remain settleable");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(path, p("/src/d"));
        assert_eq!(op_id, root_op);
        assert_eq!(dir_basis, Some(basis));
        assert!(reg.is_empty());
        reg.assert_invariants();

        // Rolling back a standalone `ClaimHandle::Durable` retry releases the whole claim.
        let standalone = reg.record_delete_dir_retry(
            TransferId(13),
            "src",
            p("/src/d"),
            retry_op,
            retry_basis,
        );
        assert!(matches!(standalone, ClaimHandle::Durable(_)));
        assert!(reg.rollback_claim_handle(standalone).is_some());
        assert!(reg.is_empty());
        reg.assert_invariants();
    }

    #[test]
    fn journal_dispatch_state_classifies_failures_and_resets_on_session_clear() {
        let mut reg = OperationRegistry::new();
        let op_sub =
            OperationId::from_position(crate::protocol::JournalPosition::new(1, 1).unwrap());
        let op_rec_a =
            OperationId::from_position(crate::protocol::JournalPosition::new(1, 2).unwrap());
        let op_rec_b =
            OperationId::from_position(crate::protocol::JournalPosition::new(1, 3).unwrap());
        let op_reconcile =
            OperationId::from_position(crate::protocol::JournalPosition::new(1, 4).unwrap());

        // 1. FailureDisposition classification covers every TransferFailure variant.
        assert_eq!(
            classify_failure_disposition(&TransferFailure::NoSession),
            FailureDisposition::AwaitSubscription
        );
        assert_eq!(
            classify_failure_disposition(&TransferFailure::UnknownCheckout),
            FailureDisposition::AwaitSubscription
        );
        assert_eq!(
            classify_failure_disposition(&TransferFailure::RecoveryInProgress),
            FailureDisposition::AwaitRecovery
        );
        assert_eq!(
            classify_failure_disposition(&TransferFailure::EpochUnapplied),
            FailureDisposition::AwaitRecovery
        );
        for f in [
            TransferFailure::InvalidRename,
            TransferFailure::InvalidRoot,
            TransferFailure::OutsideCentral,
            TransferFailure::ReservedName,
            TransferFailure::DirNotEmpty,
        ] {
            assert_eq!(
                classify_failure_disposition(&f),
                FailureDisposition::RetireAndReconcile
            );
        }
        for f in [
            TransferFailure::KeepLive,
            TransferFailure::SizeMismatch { want: 10, got: 5 },
            TransferFailure::MissingHash,
            TransferFailure::UnknownTransfer,
            TransferFailure::Wiping,
            TransferFailure::Other {
                code: "disk_error".into(),
                message: "disk error".into(),
            },
        ] {
            assert_eq!(
                classify_failure_disposition(&f),
                FailureDisposition::DeferForReconciliation
            );
        }

        for op in [op_sub, op_rec_a, op_rec_b, op_reconcile] {
            assert!(reg.is_journal_op_ready("src", op));
            assert_eq!(
                reg.journal_dispatch_state("src", op),
                JournalDispatchState::Ready
            );
        }

        // 2. JournalKey is checkout-scoped: same OperationId on "docs" stays Ready
        //    when blocked on "src".
        reg.defer_journal_until_subscription("src", op_sub);
        reg.defer_journal_until_recovery("src", op_rec_a, RecoveryDependency::Entry(p("/src/a")));
        reg.defer_journal_until_recovery("src", op_rec_b, RecoveryDependency::Entry(p("/src/b")));
        reg.defer_journal_until_recovery("docs", op_rec_a, RecoveryDependency::Entry(p("/docs/a")));
        reg.defer_journal_for_reconciliation("src", op_reconcile);
        reg.assert_invariants();

        assert!(!reg.is_journal_op_ready("src", op_sub));
        assert!(reg.is_journal_op_ready("docs", op_sub));
        assert_eq!(
            reg.journal_dispatch_state("src", op_rec_a),
            JournalDispatchState::AwaitingRecovery {
                dep: RecoveryDependency::Entry(p("/src/a")),
            }
        );
        assert_eq!(
            reg.journal_dispatch_state("docs", op_rec_a),
            JournalDispatchState::AwaitingRecovery {
                dep: RecoveryDependency::Entry(p("/docs/a")),
            }
        );
        assert_eq!(
            reg.journal_dispatch_state("src", op_reconcile),
            JournalDispatchState::Deferred { attempted_in: 0 }
        );

        // 3. `clear_outbound_checkout("src")` MUST preserve `AwaitingRecovery`,
        //    `Deferred`, and `ready_queue` entries.
        let op_queued =
            OperationId::from_position(crate::protocol::JournalPosition::new(1, 5).unwrap());
        reg.enqueue_journal_ready("src", op_queued);
        reg.clear_outbound_checkout("src");
        assert_eq!(
            reg.journal_dispatch_state("src", op_rec_a),
            JournalDispatchState::AwaitingRecovery {
                dep: RecoveryDependency::Entry(p("/src/a")),
            }
        );
        assert_eq!(
            reg.journal_dispatch_state("src", op_rec_b),
            JournalDispatchState::AwaitingRecovery {
                dep: RecoveryDependency::Entry(p("/src/b")),
            }
        );
        assert_eq!(
            reg.ready_journal_ops("src"),
            Some(&HashSet::from([op_queued]))
        );
        reg.assert_invariants();

        // 4. Scoped recovery clearing: clearing ("docs", "/docs") or ("src", "/src/b")
        //    MUST NOT clear ("src", op_rec_a) at "/src/a", AND MUST enqueue released ops
        //    into `ready_queue`.
        assert_eq!(
            reg.on_journal_recovery_cleared("docs", &p("/docs"), |_| true),
            vec![op_rec_a]
        );
        assert!(reg.is_journal_op_ready("docs", op_rec_a));
        assert_eq!(
            reg.ready_journal_ops("docs"),
            Some(&HashSet::from([op_rec_a]))
        );
        assert!(!reg.is_journal_op_ready("src", op_rec_a));
        assert!(!reg.is_journal_op_ready("src", op_rec_b));

        assert_eq!(
            reg.on_journal_recovery_cleared("src", &p("/src/b"), |_| true),
            vec![op_rec_b]
        );
        assert!(reg.is_journal_op_ready("src", op_rec_b));
        assert_eq!(
            reg.ready_journal_ops("src"),
            Some(&HashSet::from([op_queued, op_rec_b]))
        );
        assert!(!reg.is_journal_op_ready("src", op_rec_a));
        assert!(!reg.is_journal_op_ready("src", op_sub));
        assert!(!reg.is_journal_op_ready("src", op_reconcile));

        // Clearing ("src", "/src/a") or ancestor ("src", "/src") clears ("src", op_rec_a).
        assert_eq!(
            reg.on_journal_recovery_cleared("src", &p("/src/a"), |_| true),
            vec![op_rec_a]
        );
        assert!(reg.is_journal_op_ready("src", op_rec_a));
        assert!(reg.ready_journal_ops("src").unwrap().contains(&op_rec_a));

        reg.defer_journal_until_recovery("src", op_rec_a, RecoveryDependency::Entry(p("/src/a")));
        assert!(!reg.ready_journal_ops("src").unwrap().contains(&op_rec_a));
        assert_eq!(
            reg.on_journal_recovery_cleared("src", &p("/src"), |_| true),
            vec![op_rec_a]
        );
        assert!(reg.is_journal_op_ready("src", op_rec_a));
        assert!(reg.ready_journal_ops("src").unwrap().contains(&op_rec_a));
        reg.assert_invariants();

        // 5. `advance_reconcile_round` ONLY unblocks `Deferred`, never
        //    `AwaitingSubscription` or `AwaitingRecovery`, and enqueues released ops.
        reg.defer_journal_until_recovery("src", op_rec_a, RecoveryDependency::Entry(p("/src/a")));
        assert_eq!(reg.advance_reconcile_round("src"), vec![op_reconcile]);
        assert!(!reg.is_journal_op_ready("src", op_sub));
        assert!(!reg.is_journal_op_ready("src", op_rec_a));
        assert!(reg.is_journal_op_ready("src", op_reconcile));
        assert!(reg.ready_journal_ops("src").unwrap().contains(&op_reconcile));
        reg.assert_invariants();

        // 6. `clear_session` resets every blocked op back to `Ready` and empties `ready_queue`.
        reg.clear_session();
        for op in [op_sub, op_rec_a, op_rec_b, op_reconcile] {
            assert!(reg.is_journal_op_ready("src", op));
            assert_eq!(
                reg.journal_dispatch_state("src", op),
                JournalDispatchState::Ready
            );
        }
        assert!(reg.ready_journal_ops("src").is_none());
        assert!(reg.ready_journal_ops("docs").is_none());
        reg.assert_invariants();
    }

    #[test]
    fn is_blocked_except_matching_announce_checks_exact_match_and_other_claims() {
        use super::super::outbound::RenameHint;

        let mut reg = OperationRegistry::new();
        let h1 = ContentHash::from_bytes([0x11; 32]);
        let n1 = FileNode::from_bytes([0x21; 32]);
        let n2 = FileNode::from_bytes([0x22; 32]);

        // Unblocked when registry is empty.
        assert!(!reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));

        // Exact matching file announce -> unblocked.
        let ann_a = reg.register_announce(
            None,
            TransferId(1),
            "src",
            p("/src/a"),
            EntryKind::File,
            h1,
            n1,
        );
        assert!(!reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));
        // Different node -> blocked.
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n2));
        // Different kind -> blocked.
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::Dir, n1));
        assert!(reg.is_blocked_except_matching_announce(
            "src",
            &p("/src/a"),
            EntryKind::Symlink,
            n1
        ));
        // Unrelated checkout -> unblocked.
        assert!(!reg.is_blocked_except_matching_announce(
            "docs",
            &p("/src/a"),
            EntryKind::File,
            n1
        ));

        // Additional overlapping claim on same path (e.g. Hashing or InboundPull) -> blocked!
        let hash_a = reg.record_hashing("src", p("/src/a")).unwrap();
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));
        reg.release_ephemeral(hash_a);
        assert!(!reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));

        let pull_a = reg.insert_inbound_pull("src", p("/src/a")).unwrap();
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));
        reg.release_ephemeral(pull_a);
        assert!(!reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));

        // Ancestor subtree claim (Delete or Rename) -> blocked!
        let del_root = reg
            .record_delete(
                "src",
                p("/src"),
                HashMap::from([(TransferId(2), (p("/src"), OperationId::legacy([1; 16]).unwrap(), None))]),
            )
            .unwrap();
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));
        reg.release_durable(del_root, ReleaseDisposition::Settled);
        assert!(!reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));

        let ren = reg.record_rename(
            TransferId(3),
            OperationId::legacy([2; 16]).unwrap(),
            "src",
            p("/src"),
            p("/other"),
            n2,
            None,
        );
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));
        reg.release_durable(ren, ReleaseDisposition::Settled);
        assert!(!reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));

        // Descendant claim under file path -> blocked!
        let desc_hash = reg.record_hashing("src", p("/src/a/child")).unwrap();
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));
        reg.release_ephemeral(desc_hash);
        assert!(!reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));

        // Queued rename hint overlapping path -> blocked!
        reg.push_rename_hint(RenameHint::new("src", p("/src/a"), p("/src/b")));
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));
        reg.rename_hints.clear();
        assert!(!reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));

        // Ancestor rename hint covering path -> blocked!
        reg.push_rename_hint(RenameHint::new("src", p("/src"), p("/moved")));
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/a"), EntryKind::File, n1));
        reg.rename_hints.clear();
        reg.release_ephemeral(ann_a);

        // Exact matching Dir announce (Point lock): allowed even when a child has a lock,
        // blocked when an ancestor has a Subtree lock or same path has another lock.
        let ann_dir = reg.register_announce(
            None,
            TransferId(4),
            "src",
            p("/src/d"),
            EntryKind::Dir,
            ContentHash::ZERO,
            n1,
        );
        assert!(!reg.is_blocked_except_matching_announce("src", &p("/src/d"), EntryKind::Dir, n1));
        let child_hash = reg.record_hashing("src", p("/src/d/child")).unwrap();
        assert!(!reg.is_blocked_except_matching_announce("src", &p("/src/d"), EntryKind::Dir, n1));
        // Different node or kind on /src/d still blocked.
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/d"), EntryKind::Dir, n2));
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/d"), EntryKind::File, n1));
        // Staged Point lock on /src/d itself -> blocked.
        let staged_dir = reg.record_staged_subtree("src", p("/src/d"));
        assert!(reg.is_blocked_except_matching_announce("src", &p("/src/d"), EntryKind::Dir, n1));
        reg.release_ephemeral(staged_dir);
        reg.release_ephemeral(child_hash);
        reg.release_ephemeral(ann_dir);
        reg.assert_invariants();
    }

    #[test]
    fn recovery_dependency_footprint_reevaluates_both_rename_endpoints() {
        let mut reg = OperationRegistry::new();
        let op_del = OperationId::legacy([0xA1; 16]).unwrap();
        let op_ren = OperationId::legacy([0xA2; 16]).unwrap();
        let op_other_ck = OperationId::legacy([0xA3; 16]).unwrap();

        reg.defer_journal_until_recovery(
            "src",
            op_del,
            RecoveryDependency::Entry(p("/src/a/file")),
        );
        reg.defer_journal_until_recovery(
            "src",
            op_ren,
            RecoveryDependency::Rename {
                from: p("/src/a/old"),
                to: p("/src/b/new"),
            },
        );
        reg.defer_journal_until_recovery(
            "docs",
            op_other_ck,
            RecoveryDependency::Rename {
                from: p("/src/a/old"),
                to: p("/src/b/new"),
            },
        );

        // Unrelated prefix does not unblock anything.
        assert!(
            reg.on_journal_recovery_cleared("src", &p("/src/c"), |_| true)
                .is_empty()
        );
        assert!(!reg.is_journal_op_ready("src", op_del));
        assert!(!reg.is_journal_op_ready("src", op_ren));
        assert!(reg.ready_journal_ops("src").is_none());

        // Partial clear: `/src/a` clears, but `/src/b` is STILL fenced.
        // `op_del` (`/src/a/file`) unblocks and enters `ready_queue`;
        // `op_ren` (`/src/a/old` -> `/src/b/new`) stays blocked!
        let released = reg.on_journal_recovery_cleared("src", &p("/src/a"), |path| {
            !prefixes_overlap(&p("/src/b"), path)
        });
        assert_eq!(released, vec![op_del]);
        assert!(reg.is_journal_op_ready("src", op_del));
        assert_eq!(reg.ready_journal_ops("src"), Some(&HashSet::from([op_del])));
        assert!(!reg.is_journal_op_ready("src", op_ren));
        assert!(!reg.is_journal_op_ready("docs", op_other_ck));

        // Now `/src/b` clears too -> `op_ren` unblocks even though `changed_prefix` is `/src/b` (the `to` side),
        // and joins `op_del` in `ready_queue`!
        let released = reg.on_journal_recovery_cleared("src", &p("/src/b"), |_| true);
        assert_eq!(released, vec![op_ren]);
        assert!(reg.is_journal_op_ready("src", op_ren));
        assert_eq!(
            reg.ready_journal_ops("src"),
            Some(&HashSet::from([op_del, op_ren]))
        );
        // Unrelated checkout remains blocked.
        assert!(!reg.is_journal_op_ready("docs", op_other_ck));
        assert!(reg.ready_journal_ops("docs").is_none());
        reg.assert_invariants();
    }

    #[test]
    fn reconcile_round_releases_deferred_ops_once_per_round_without_spinning() {
        let mut reg = OperationRegistry::new();
        let op1 = OperationId::legacy([0xB1; 16]).unwrap();
        let op2 = OperationId::legacy([0xB2; 16]).unwrap();
        let op_sub = OperationId::legacy([0xB3; 16]).unwrap();

        assert_eq!(reg.reconcile_round("src"), 0);
        reg.defer_journal_for_reconciliation("src", op1);
        reg.defer_journal_until_subscription("src", op_sub);
        reg.defer_journal_for_reconciliation("docs", op2);

        assert!(!reg.is_journal_op_ready("src", op1));
        assert_eq!(
            reg.journal_dispatch_state("src", op1),
            JournalDispatchState::Deferred { attempted_in: 0 }
        );
        // Advancing `src` to round 1 releases `op1` only (not `op_sub`, not `docs::op2`)
        // AND enqueues `op1` into `ready_queue`.
        let released = reg.advance_reconcile_round("src");
        assert_eq!(reg.reconcile_round("src"), 1);
        assert_eq!(released, vec![op1]);
        assert!(reg.is_journal_op_ready("src", op1));
        assert_eq!(reg.ready_journal_ops("src"), Some(&HashSet::from([op1])));
        assert!(!reg.is_journal_op_ready("src", op_sub));
        assert!(!reg.is_journal_op_ready("docs", op2));

        // Dispatch removes `op1` from `ready_queue`; re-deferring in round 1 keeps it
        // blocked at `Deferred { attempted_in: 1 }` and absent from `ready_queue`.
        reg.on_journal_dispatched("src", op1);
        assert!(reg.ready_journal_ops("src").is_none());
        reg.defer_journal_for_reconciliation("src", op1);
        assert!(!reg.is_journal_op_ready("src", op1));
        assert_eq!(
            reg.journal_dispatch_state("src", op1),
            JournalDispatchState::Deferred { attempted_in: 1 }
        );
        // `enqueue_journal_ready` while blocked MUST be a no-op (disjointness invariant).
        reg.enqueue_journal_ready("src", op1);
        assert!(reg.ready_journal_ops("src").is_none());

        // Advancing `src` to round 2 releases `op1` again and enqueues it.
        let released2 = reg.advance_reconcile_round("src");
        assert_eq!(reg.reconcile_round("src"), 2);
        assert_eq!(released2, vec![op1]);
        assert!(reg.is_journal_op_ready("src", op1));
        assert_eq!(reg.ready_journal_ops("src"), Some(&HashSet::from([op1])));

        // `clear_session` keeps `reconcile_round` monotonic while clearing blocked & ready_queue.
        reg.clear_session();
        assert_eq!(reg.reconcile_round("src"), 2);
        assert!(reg.ready_journal_ops("src").is_none());
        assert!(reg.advance_reconcile_round("src").is_empty());
        assert_eq!(reg.reconcile_round("src"), 3);
        reg.assert_invariants();
    }

    #[test]
    fn journal_scheduler_ready_queue_lifecycle_and_pruning() {
        let mut reg = OperationRegistry::new();
        let op1 = OperationId::legacy([0xC1; 16]).unwrap();
        let op2 = OperationId::legacy([0xC2; 16]).unwrap();
        let op3 = OperationId::legacy([0xC3; 16]).unwrap();

        // Direct enqueue_ready populates ready_queue; on_dispatched / on_settled / defer_* remove it.
        reg.enqueue_journal_ready("src", op1);
        reg.enqueue_journal_ready("src", op2);
        reg.enqueue_journal_ready("src", op3);
        assert_eq!(
            reg.ready_journal_ops("src"),
            Some(&HashSet::from([op1, op2, op3]))
        );
        reg.assert_invariants();

        // on_dispatched removes only op1.
        reg.on_journal_dispatched("src", op1);
        assert_eq!(
            reg.ready_journal_ops("src"),
            Some(&HashSet::from([op2, op3]))
        );

        // defer_until_subscription removes op2 from ready_queue and blocks it.
        reg.defer_journal_until_subscription("src", op2);
        assert_eq!(reg.ready_journal_ops("src"), Some(&HashSet::from([op3])));
        assert_eq!(
            reg.journal_dispatch_state("src", op2),
            JournalDispatchState::AwaitingSubscription
        );
        // Enqueuing a blocked op must not violate disjointness.
        reg.enqueue_journal_ready("src", op2);
        assert_eq!(reg.ready_journal_ops("src"), Some(&HashSet::from([op3])));
        reg.assert_invariants();

        // on_settled removes from BOTH blocked and ready_queue.
        reg.on_journal_settled("src", op2);
        reg.on_journal_settled("src", op3);
        assert!(reg.is_journal_op_ready("src", op2));
        assert!(reg.ready_journal_ops("src").is_none());
        reg.assert_invariants();

        // retain_ready_ops prunes stale ops while keeping still-present ops,
        // and drops empty checkout entries cleanly.
        reg.enqueue_journal_ready("src", op1);
        reg.enqueue_journal_ready("src", op2);
        reg.retain_ready_journal_ops("src", |id| id == op2);
        assert_eq!(reg.ready_journal_ops("src"), Some(&HashSet::from([op2])));
        reg.retain_ready_journal_ops("src", |_| false);
        assert!(reg.ready_journal_ops("src").is_none());
        reg.assert_invariants();

        // clear_ready_journal_ops clears only the target checkout.
        reg.enqueue_journal_ready("src", op1);
        reg.enqueue_journal_ready("docs", op2);
        reg.clear_ready_journal_ops("src");
        assert!(reg.ready_journal_ops("src").is_none());
        assert_eq!(reg.ready_journal_ops("docs"), Some(&HashSet::from([op2])));
        reg.assert_invariants();

        // drop_checkout clears blocked, ready_queue, and reconcile_round for that checkout only.
        let _ = reg.advance_reconcile_round("docs");
        reg.defer_journal_for_reconciliation("docs", op1);
        reg.drop_checkout("docs");
        assert!(reg.ready_journal_ops("docs").is_none());
        assert!(reg.is_journal_op_ready("docs", op1));
        assert_eq!(reg.reconcile_round("docs"), 0);
        reg.assert_invariants();
    }

    #[test]
    fn release_disposition_requeues_durable_claims_on_clear_outbound_and_supersedes_on_drop() {
        let mut reg = OperationRegistry::new();
        let node = FileNode::from_bytes([0x55; 32]);
        let op_x = OperationId::legacy([0xD1; 16]).unwrap();
        let op_y = OperationId::legacy([0xD2; 16]).unwrap();
        let op_z = OperationId::legacy([0xD3; 16]).unwrap();
        let op_other = OperationId::legacy([0xD4; 16]).unwrap();

        // 1. `clear_outbound_checkout`: `op_x` is already `AwaitingRecovery`;
        //    unrelated in-flight `Delete(y)` and `Rename(z)` MUST be requeued
        //    into `ready_queue` while `op_x` stays `AwaitingRecovery`.
        reg.record_delete(
            "src",
            p("/src/x"),
            HashMap::from([(TransferId(101), (p("/src/x"), op_x, None))]),
        );
        reg.record_delete(
            "src",
            p("/src/y"),
            HashMap::from([(TransferId(102), (p("/src/y"), op_y, None))]),
        );
        reg.record_rename(
            TransferId(103),
            op_z,
            "src",
            p("/src/old"),
            p("/src/new"),
            node,
            None,
        );
        reg.defer_journal_until_recovery("src", op_x, RecoveryDependency::Entry(p("/src/x")));

        reg.clear_outbound_checkout("src");
        assert!(reg.is_empty());
        assert_eq!(
            reg.journal_dispatch_state("src", op_x),
            JournalDispatchState::AwaitingRecovery {
                dep: RecoveryDependency::Entry(p("/src/x")),
            }
        );
        assert_eq!(
            reg.ready_journal_ops("src"),
            Some(&HashSet::from([op_y, op_z])),
            "unrelated durable claims cleared by clear_outbound_checkout must be requeued"
        );
        reg.assert_invariants();

        // 2. `clear_outbound_under`: requeues overlapping durable ops while
        //    leaving non-overlapping durable claims untouched.
        reg.clear_ready_journal_ops("src");
        reg.record_delete(
            "src",
            p("/src/a/child"),
            HashMap::from([(TransferId(104), (p("/src/a/child"), op_y, None))]),
        );
        reg.record_delete(
            "src",
            p("/src/b/keep"),
            HashMap::from([(TransferId(105), (p("/src/b/keep"), op_other, None))]),
        );
        reg.clear_outbound_under("src", &p("/src/a"));
        assert_eq!(
            reg.ready_journal_ops("src"),
            Some(&HashSet::from([op_y])),
            "overlapping durable delete must be requeued by clear_outbound_under"
        );
        assert!(
            reg.contains_transfer(TransferId(105)),
            "non-overlapping durable delete must remain in-flight"
        );
        reg.assert_invariants();

        // 3. `drop_checkout`: uses `Superseded` and clears `journal_scheduler` for that checkout only.
        reg.record_delete(
            "docs",
            p("/docs/keep"),
            HashMap::from([(TransferId(106), (p("/docs/keep"), op_other, None))]),
        );
        reg.drop_checkout("src");
        assert!(!reg.contains_transfer(TransferId(105)));
        assert!(reg.ready_journal_ops("src").is_none());
        assert!(reg.is_journal_op_ready("src", op_x));
        assert!(reg.contains_transfer(TransferId(106)));
        reg.assert_invariants();

        // 4. Explicit `release_durable` covers all 6 ReleaseDisposition variants.
        let op_sub = OperationId::legacy([0xE1; 16]).unwrap();
        let op_rec = OperationId::legacy([0xE2; 16]).unwrap();
        let op_def = OperationId::legacy([0xE3; 16]).unwrap();
        let op_set = OperationId::legacy([0xE4; 16]).unwrap();

        let cid_sub = reg
            .record_delete(
                "docs",
                p("/docs/s"),
                HashMap::from([(TransferId(201), (p("/docs/s"), op_sub, None))]),
            )
            .unwrap();
        reg.release_durable(cid_sub, ReleaseDisposition::AwaitSubscription);
        assert_eq!(
            reg.journal_dispatch_state("docs", op_sub),
            JournalDispatchState::AwaitingSubscription
        );

        let cid_rec = reg
            .record_delete(
                "docs",
                p("/docs/r"),
                HashMap::from([(TransferId(202), (p("/docs/r"), op_rec, None))]),
            )
            .unwrap();
        reg.release_durable(
            cid_rec,
            ReleaseDisposition::AwaitRecovery(RecoveryDependency::Entry(p("/docs/r"))),
        );
        assert_eq!(
            reg.journal_dispatch_state("docs", op_rec),
            JournalDispatchState::AwaitingRecovery {
                dep: RecoveryDependency::Entry(p("/docs/r")),
            }
        );

        let cid_def = reg
            .record_delete(
                "docs",
                p("/docs/d"),
                HashMap::from([(TransferId(203), (p("/docs/d"), op_def, None))]),
            )
            .unwrap();
        reg.release_durable(cid_def, ReleaseDisposition::DeferForReconciliation);
        assert_eq!(
            reg.journal_dispatch_state("docs", op_def),
            JournalDispatchState::Deferred { attempted_in: 0 }
        );

        reg.enqueue_journal_ready("docs", op_set);
        let cid_set = reg
            .record_delete(
                "docs",
                p("/docs/done"),
                HashMap::from([(TransferId(204), (p("/docs/done"), op_set, None))]),
            )
            .unwrap();
        reg.release_durable(cid_set, ReleaseDisposition::Settled);
        assert!(reg.ready_journal_ops("docs").is_none());
        assert!(reg.is_journal_op_ready("docs", op_set));
        reg.assert_invariants();
    }

    #[test]
    fn two_phase_durable_settlement_retains_claim_until_finished_and_requeues_on_error() {
        let mut reg = OperationRegistry::new();
        let node = FileNode::from_bytes([0x66; 32]);
        let op_del = OperationId::legacy([0xF1; 16]).unwrap();
        let op_ren = OperationId::legacy([0xF2; 16]).unwrap();

        // 1. Delete: settle_transfer retains claim + transfer_to_claim until finish_durable_settlement;
        //    finishing with Requeue removes the claim AND places op_id into JournalScheduler.ready_queue.
        reg.record_delete(
            "src",
            p("/src/f.txt"),
            HashMap::from([(TransferId(301), (p("/src/f.txt"), op_del, None))]),
        );
        let err = reg.settle_transfer_scoped::<(), &str>(
            TransferId(301),
            "src",
            &p("/src/f.txt"),
            &TransferOutcome::Accepted(None),
            |settled| {
                assert!(matches!(
                    settled,
                    SettledOperation::Delete { op_id, .. } if op_id == op_del
                ));
                Err("simulated-db-error")
            },
        );
        assert_eq!(err, Err("simulated-db-error"));
        assert!(!reg.contains_transfer(TransferId(301)));
        assert!(!reg.is_blocked("src", &p("/src/f.txt"), LockKind::Point));
        assert!(reg.is_empty());
        assert_eq!(
            reg.ready_journal_ops("src"),
            Some(&HashSet::from([op_del])),
            "error inside settle_transfer_scoped must release claim and requeue op_id"
        );
        reg.assert_invariants();

        // 2. Rename: error inside settle_transfer_scoped automatically releases and requeues.
        reg.clear_ready_journal_ops("src");
        reg.record_rename(
            TransferId(302),
            op_ren,
            "src",
            p("/src/a"),
            p("/src/b"),
            node,
            None,
        );
        let err = reg.settle_transfer_scoped::<(), &str>(
            TransferId(302),
            "src",
            &p("/src/b"),
            &TransferOutcome::Accepted(Some(node)),
            |settled| {
                assert!(matches!(
                    settled,
                    SettledOperation::Rename { op_id, .. } if op_id == op_ren
                ));
                Err("simulated-fs-error")
            },
        );
        assert_eq!(err, Err("simulated-fs-error"));
        assert!(!reg.contains_transfer(TransferId(302)));
        assert_eq!(reg.rename_count(), 0);
        assert!(reg.is_empty());
        assert_eq!(reg.ready_journal_ops("src"), Some(&HashSet::from([op_ren])));
        reg.assert_invariants();
    }

    #[test]
    fn batched_delete_two_phase_settlement_keeps_sibling_transfer_active_until_last_finishes() {
        let mut reg = OperationRegistry::new();
        let op1 = OperationId::legacy([0xF3; 16]).unwrap();
        let op2 = OperationId::legacy([0xF4; 16]).unwrap();

        reg.record_delete(
            "src",
            p("/src/dir"),
            HashMap::from([
                (TransferId(401), (p("/src/dir/child"), op1, None)),
                (TransferId(402), (p("/src/dir"), op2, None)),
            ]),
        );
        reg.assert_invariants();

        // Transfer 1 (Settled): removes ONLY transfer 1, keeps claim & transfer 2 active.
        let settled1 = settle_durable(
            &mut reg,
            TransferId(401),
            "src",
            &p("/src/dir/child"),
            &TransferOutcome::Accepted(None),
            ReleaseDisposition::Settled,
        );
        assert!(matches!(settled1, Some(SettledOperation::Delete { .. })));
        assert!(!reg.contains_transfer(TransferId(401)));
        assert!(
            reg.contains_transfer(TransferId(402)),
            "sibling transfer 2 must remain active"
        );
        assert!(
            reg.is_blocked("src", &p("/src/dir/other"), LockKind::Point),
            "covering Delete claim must remain locked while transfer 2 is active"
        );
        assert!(reg.ready_journal_ops("src").is_none());
        reg.assert_invariants();

        // Transfer 2 (Requeue): removes claim AND requeues ONLY op2.
        let settled2 = settle_durable(
            &mut reg,
            TransferId(402),
            "src",
            &p("/src/dir"),
            &TransferOutcome::Accepted(None),
            ReleaseDisposition::Requeue,
        );
        assert!(matches!(settled2, Some(SettledOperation::Delete { .. })));
        assert!(reg.is_empty());
        assert!(!reg.is_blocked("src", &p("/src/dir"), LockKind::Point));
        assert_eq!(reg.ready_journal_ops("src"), Some(&HashSet::from([op2])));
        reg.assert_invariants();
    }

    #[test]
    fn settling_state_prevents_double_settlement_for_delete_and_rename() {
        let mut reg = OperationRegistry::new();
        let meta = FileMetadata::file(4, 1_700_000_000_000, 0o100644, hash_bytes(b"body"));
        let expected = file_node(&meta);

        // 1. Delete transfer enters TransferState::Settling on begin_transfer_settlement;
        //    a re-entrant settle_transfer_scoped while Settling MUST return Ok(None).
        let del_tid = TransferId(501);
        let del_op = OperationId::legacy([0xF5; 16]).unwrap();
        reg.record_delete(
            "src",
            p("/src/del.txt"),
            HashMap::from([(del_tid, (p("/src/del.txt"), del_op, None))]),
        );
        reg.assert_invariants();

        let Some((SettledOperation::Delete { .. }, Some(del_pending))) =
            reg.begin_transfer_settlement(
                del_tid,
                "src",
                &p("/src/del.txt"),
                &TransferOutcome::Accepted(None),
            )
        else {
            panic!("expected first Delete begin_transfer_settlement to succeed");
        };
        assert!(matches!(
            reg.transfer_to_claim.get(&del_tid),
            Some(TransferState::Settling(_))
        ));
        assert!(
            reg.is_blocked("src", &p("/src/del.txt"), LockKind::Point),
            "Settling transfer must retain its Delete claim lock until finalized"
        );
        reg.assert_invariants();

        let reentrant = reg
            .settle_transfer_scoped::<(), ()>(
                del_tid,
                "src",
                &p("/src/del.txt"),
                &TransferOutcome::Accepted(None),
                |_| panic!("closure must not run for a Settling Delete transfer"),
            )
            .unwrap();
        assert!(
            reentrant.is_none(),
            "second settle_transfer_scoped for Delete while Settling must return Ok(None)"
        );
        reg.assert_invariants();

        reg.finish_durable_settlement(del_pending, ReleaseDisposition::Settled);
        assert!(reg.is_empty());
        reg.assert_invariants();

        // 2. Rename transfer enters TransferState::Settling on begin_transfer_settlement;
        //    a re-entrant settle_transfer_scoped while Settling MUST return Ok(None).
        let ren_tid = TransferId(502);
        let ren_op = OperationId::legacy([0xF6; 16]).unwrap();
        reg.record_rename(
            ren_tid,
            ren_op,
            "src",
            p("/src/old.txt"),
            p("/src/new.txt"),
            expected,
            None,
        );
        reg.assert_invariants();

        let Some((SettledOperation::Rename { .. }, Some(ren_pending))) =
            reg.begin_transfer_settlement(
                ren_tid,
                "src",
                &p("/src/new.txt"),
                &TransferOutcome::Accepted(Some(expected)),
            )
        else {
            panic!("expected first Rename begin_transfer_settlement to succeed");
        };
        assert!(matches!(
            reg.transfer_to_claim.get(&ren_tid),
            Some(TransferState::Settling(_))
        ));
        assert!(reg.is_blocked("src", &p("/src/old.txt"), LockKind::Point));
        assert!(reg.is_blocked("src", &p("/src/new.txt"), LockKind::Point));
        reg.assert_invariants();

        let reentrant = reg
            .settle_transfer_scoped::<(), ()>(
                ren_tid,
                "src",
                &p("/src/new.txt"),
                &TransferOutcome::Accepted(Some(expected)),
                |_| panic!("closure must not run for a Settling Rename transfer"),
            )
            .unwrap();
        assert!(
            reentrant.is_none(),
            "second settle_transfer_scoped for Rename while Settling must return Ok(None)"
        );
        reg.assert_invariants();

        reg.finish_durable_settlement(ren_pending, ReleaseDisposition::Settled);
        assert!(reg.is_empty());
        reg.assert_invariants();
    }
}
