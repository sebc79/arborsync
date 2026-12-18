use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::hash::{ContentHash, FileNode};
use crate::hashing::{HashKey, HashNeed, HashPlan};
use crate::merkle::file_node;
use crate::meta::{EntryKind, FileMetadata, Inspected, RootedTarget};
use crate::path::CanonicalPath;
use crate::protocol::{ProtocolMessage, TransferId};
use crate::storage::{
    CheckoutId, DurableOutboundOp, VerificationBatch, VerificationPolicy, VerificationReceipt,
    VerificationScopes,
};
use crate::watch::LocalEvent;

use super::local::PlannedBatch;
use super::operations::{AbortedFulfill, CheckoutLockTrie, LockKind, OperationRegistry};
use super::recovery::OutboundMode;
use super::{Slave, SlaveError, StagedAnnounce, is_reserved};

#[derive(Clone, Debug, PartialEq, Eq)]
enum Coverage {
    None,
    Entry { ck: CheckoutId, path: CanonicalPath },
    Subtree { ck: CheckoutId, prefix: CanonicalPath },
}

/// Unforgeable, checkout-and-path-bound proof of durable `UNVERIFIED_HASHES`
/// coverage attached to a [`DirtyMode`].
///
/// The inner [`Coverage`] is private to `slave::outbound`; the ONLY
/// non-[`Self::NONE`] constructor is [`Self::from_receipt`], which derives
/// bound coverage directly from a committed [`VerificationReceipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PersistedCoverage(Coverage);

impl PersistedCoverage {
    pub(super) const NONE: Self = Self(Coverage::None);

    pub(super) fn from_receipt(
        receipt: &VerificationReceipt,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Self {
        if receipt.covers_subtree(ck, path) {
            Self(Coverage::Subtree {
                ck: ck.clone(),
                prefix: path.clone(),
            })
        } else if receipt.covers_entry(ck, path) {
            Self(Coverage::Entry {
                ck: ck.clone(),
                path: path.clone(),
            })
        } else {
            Self::NONE
        }
    }

    fn covers_entry(&self, ck: &CheckoutId, path: &CanonicalPath) -> bool {
        match &self.0 {
            Coverage::None => false,
            Coverage::Entry { ck: c, path: p } => c == ck && p == path,
            Coverage::Subtree { ck: c, prefix } => c == ck && prefix.covers(path),
        }
    }

    fn covers_subtree(&self, ck: &CheckoutId, prefix: &CanonicalPath) -> bool {
        match &self.0 {
            Coverage::Subtree { ck: c, prefix: p } => c == ck && p.covers(prefix),
            Coverage::None | Coverage::Entry { .. } => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DirtyMode {
    pub(super) recurse_dirs: bool,
    pub(super) skip_unchanged: bool,
    pub(super) force_rehash: bool,
    /// When true, recursive directory observation propagates forced uncached
    /// rehashing AND vanished indexed descendant discovery down the entire subtree.
    pub(super) force_subtree: bool,
    /// Tracks whether forced verification obligations for this entry (or its
    /// entire indexed subtree) have already been durably persisted to
    /// `UNVERIFIED_HASHES`, eliminating O(K × N) repeated subtree scans across
    /// intervening outbound pumps while blocked.
    persisted: PersistedCoverage,
}

impl DirtyMode {
    const fn new(
        recurse_dirs: bool,
        skip_unchanged: bool,
        force_rehash: bool,
        force_subtree: bool,
    ) -> Self {
        Self {
            recurse_dirs,
            skip_unchanged,
            force_rehash,
            force_subtree,
            persisted: PersistedCoverage::NONE,
        }
    }

    pub(super) const CHANGED: Self = Self::new(true, false, true, false);
    pub(super) const FORCED_SUBTREE: Self = Self::new(true, false, true, true);
    pub(super) const RECONCILE: Self = Self::new(true, false, false, false);
    pub(super) const METADATA: Self = Self::new(false, true, false, false);
    pub(super) const CHILD_SCAN: Self = Self::new(true, true, false, false);
    pub(super) const SINGLE_ENTRY: Self = Self::new(false, false, false, false);

    pub(super) fn with_persisted(mut self, coverage: PersistedCoverage) -> Self {
        if self.force_rehash {
            self.persisted = coverage;
        } else {
            self.persisted = PersistedCoverage::NONE;
        }
        self
    }

    pub(super) fn apply_receipt(
        mut self,
        receipt: &VerificationReceipt,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Self {
        if !self.force_rehash {
            return self;
        }
        let next = PersistedCoverage::from_receipt(receipt, ck, path);
        self.persisted = match (&self.persisted.0, &next.0) {
            (_, Coverage::None) => self.persisted,
            (Coverage::Subtree { ck: c, prefix }, Coverage::Subtree { ck: nc, prefix: np })
                if c == ck && nc == ck && prefix.covers(np) =>
            {
                self.persisted
            }
            (_, Coverage::Subtree { .. }) => next,
            (Coverage::Subtree { ck: c, prefix }, Coverage::Entry { .. })
                if c == ck && prefix.covers(path) =>
            {
                self.persisted
            }
            (_, Coverage::Entry { .. }) => next,
        };
        self
    }

    pub(super) fn needs_persist(&self, ck: &CheckoutId, path: &CanonicalPath) -> bool {
        if !self.force_rehash {
            false
        } else if self.force_subtree {
            !self.persisted.covers_subtree(ck, path)
        } else {
            !self.persisted.covers_entry(ck, path)
        }
    }

    pub(super) fn merge(self, other: Self, ck: &CheckoutId, path: &CanonicalPath) -> Self {
        let force_rehash = self.force_rehash || other.force_rehash;
        let force_subtree = self.force_subtree || other.force_subtree;
        let persisted = if !force_rehash {
            PersistedCoverage::NONE
        } else if self.needs_persist(ck, path) || other.needs_persist(ck, path) {
            // At least one side carries an unpersisted forced mutation (or a
            // proof that does not match `(ck, path)`); drop durable coverage so
            // the next blocked check persists it.
            PersistedCoverage::NONE
        } else if !self.force_rehash {
            other.persisted
        } else if !other.force_rehash {
            self.persisted
        } else {
            match (&self.persisted.0, &other.persisted.0) {
                (
                    Coverage::Subtree { prefix: p1, .. },
                    Coverage::Subtree { prefix: p2, .. },
                ) => {
                    if p1.covers(p2) {
                        self.persisted
                    } else {
                        other.persisted
                    }
                }
                (Coverage::Subtree { .. }, _) => self.persisted,
                (_, Coverage::Subtree { .. }) => other.persisted,
                (Coverage::Entry { .. }, _) => self.persisted,
                (_, Coverage::Entry { .. }) => other.persisted,
                (Coverage::None, Coverage::None) => PersistedCoverage::NONE,
            }
        };
        Self {
            recurse_dirs: self.recurse_dirs || other.recurse_dirs,
            skip_unchanged: self.skip_unchanged && other.skip_unchanged,
            force_rehash,
            force_subtree,
            persisted,
        }
    }

    pub(super) fn child_mode(&self) -> Self {
        if self.force_subtree {
            let coverage = match &self.persisted.0 {
                Coverage::Subtree { .. } => self.persisted.clone(),
                Coverage::None | Coverage::Entry { .. } => PersistedCoverage::NONE,
            };
            Self::FORCED_SUBTREE.with_persisted(coverage)
        } else {
            Self::CHILD_SCAN
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RenameHint {
    pub(super) checkout_id: String,
    pub(super) from: CanonicalPath,
    pub(super) to: CanonicalPath,
    persisted: bool,
}

impl RenameHint {
    pub(super) fn new(
        checkout_id: impl Into<String>,
        from: CanonicalPath,
        to: CanonicalPath,
    ) -> Self {
        Self {
            checkout_id: checkout_id.into(),
            from,
            to,
            persisted: false,
        }
    }

    pub(super) fn is_persisted(&self) -> bool {
        self.persisted
    }

    pub(super) fn apply_receipt(&mut self, receipt: &VerificationReceipt, ck: &CheckoutId) {
        if receipt.covers_subtree(ck, &self.from) && receipt.covers_subtree(ck, &self.to) {
            self.persisted = true;
        }
    }
}

#[derive(Default)]
pub(super) struct RenameHintQueue {
    hints: VecDeque<RenameHint>,
    tries: HashMap<String, CheckoutLockTrie>,
}

impl RenameHintQueue {
    pub(super) fn push_back(&mut self, hint: RenameHint) {
        if let Some(back) = self.hints.back_mut() {
            if back.checkout_id == hint.checkout_id && back.from == hint.from && back.to == hint.to
            {
                if !hint.persisted {
                    back.persisted = false;
                }
                return;
            }
        }
        let trie = self.tries.entry(hint.checkout_id.clone()).or_default();
        trie.insert(&hint.from, LockKind::Subtree, true);
        trie.insert(&hint.to, LockKind::Subtree, true);
        self.hints.push_back(hint);
    }

    pub(super) fn apply_receipts(
        &mut self,
        receipts: &HashMap<String, (CheckoutId, VerificationReceipt)>,
    ) {
        for hint in &mut self.hints {
            if let Some((ck, receipt)) = receipts.get(&hint.checkout_id) {
                hint.apply_receipt(receipt, ck);
            }
        }
    }

    pub(super) fn take_all(&mut self) -> VecDeque<RenameHint> {
        self.tries.clear();
        std::mem::take(&mut self.hints)
    }

    pub(super) fn conflicts_with(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        kind: LockKind,
    ) -> bool {
        self.tries
            .get(checkout_id)
            .is_some_and(|trie| trie.conflicts_with(path, kind))
    }

    pub(super) fn has_structural_cover(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.tries
            .get(checkout_id)
            .is_some_and(|trie| trie.has_structural_cover(path))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.hints.is_empty()
    }

    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        self.hints.clear();
        self.tries.clear();
    }

    pub(super) fn drop_checkout(&mut self, checkout_id: &str) {
        if self.tries.remove(checkout_id).is_some() {
            self.hints.retain(|h| h.checkout_id != checkout_id);
        }
    }

    pub(super) fn retain_for_checkout(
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

impl OperationRegistry {
    pub(super) fn mark_dirty(&mut self, checkout_id: &str, path: CanonicalPath, mode: DirtyMode) {
        let ck = CheckoutId::new(checkout_id);
        let key = (checkout_id.to_string(), path.depth(), path);
        match self.dirty.entry(key) {
            std::collections::btree_map::Entry::Occupied(mut occ) => {
                let p = occ.key().2.clone();
                let existing = occ.get().clone();
                *occ.get_mut() = existing.merge(mode, &ck, &p);
            }
            std::collections::btree_map::Entry::Vacant(vac) => {
                vac.insert(mode);
            }
        }
    }

    pub(super) fn pop_dirty(&mut self) -> Option<(String, CanonicalPath, DirtyMode)> {
        let ((checkout_id, _, path), mode) = self.dirty.pop_first()?;
        Some((checkout_id, path, mode))
    }

    pub(super) fn forced_dirty_paths(
        &self,
        filter_checkout: Option<&str>,
    ) -> Vec<(String, CanonicalPath, bool)> {
        self.dirty
            .iter()
            .filter(|((ck, _, _), mode)| {
                mode.force_rehash && filter_checkout.is_none_or(|f| f == ck.as_str())
            })
            .map(|((ck, _, path), mode)| (ck.clone(), path.clone(), mode.force_subtree))
            .collect()
    }

    pub(super) fn push_rename_hint(&mut self, hint: RenameHint) {
        self.rename_hints.push_back(hint);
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

/// Typed steady-state outbound mutation intent whose footprint is derived
/// directly from the intent itself. Every local mutation path—including
/// deletion—must obtain [`Admission::Allowed`] before staging or mutating
/// the index.
#[derive(Clone, Copy, Debug)]
pub(super) enum OutboundIntent<'a> {
    AnnounceDir(&'a CanonicalPath),
    AnnounceEntry(&'a CanonicalPath),
    /// Reconcile-only re-announcement of an already-observed local entry.
    /// Allowed to supersede ONLY an existing exact-path `ClaimOp::Announce`
    /// of matching `(kind, expected_node)` — never a different node/kind,
    /// never a Delete/Rename/Hashing/Inbound/Staged/RenameHint claim, and
    /// never an ancestor or descendant claim.
    ReconcileAnnounce {
        path: &'a CanonicalPath,
        kind: EntryKind,
        node: FileNode,
    },
    Delete(&'a CanonicalPath),
    Rename {
        from: &'a CanonicalPath,
        to: &'a CanonicalPath,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Admission {
    Allowed,
    Blocked,
}

/// Unforgeable, checkout-and-path-bound admission proof for steady-state
/// outbound deletion.
///
/// The private fields prevent construction outside `slave::outbound`; the ONLY
/// constructor is [`Slave::admit_delete_into`], which checks both Step 1
/// in-memory claim admission and Step 2/3 durable journal admission for the
/// exact `(checkout_id, path)` stored inside the permit.
pub(super) struct DeletePermit<'a> {
    checkout_id: &'a str,
    path: &'a CanonicalPath,
}

impl<'a> DeletePermit<'a> {
    pub(super) fn checkout_id(&self) -> &'a str {
        self.checkout_id
    }

    pub(super) fn path(&self) -> &'a CanonicalPath {
        self.path
    }
}

/// Controls how [`Slave::admit_inspected_into`] admits `Inspected::Ready`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AdmissionPolicy {
    /// Normal dirty-path pumping (`drain_dirty_paths`): every intent requires
    /// full exclusion against all in-memory claims and durable journal ops.
    Exclusive,
    /// Reconcile single-path dispatch (`dispatch_path`): allows `Ready(found)`
    /// to supersede ONLY an exact-path matching `ClaimOp::Announce(kind, node)`;
    /// `NeedHash`, `Absent`, and `Obstructed` still require full exclusion.
    Reconcile,
}

enum AdmittedInspectedKind<'a> {
    Ready(FileMetadata),
    NeedHash(RootedTarget),
    Absent(DeletePermit<'a>),
    Obstructed(DeletePermit<'a>),
    Skipped,
}

/// Unforgeable admitted filesystem observation produced exclusively by
/// [`Slave::admit_inspected_into`], ensuring neither dirty pumping nor
/// reconcile dispatch can bypass the single admission gate.
pub(super) struct AdmittedInspected<'a>(AdmittedInspectedKind<'a>);

pub(super) enum AdmitInspected<'a> {
    Admitted(AdmittedInspected<'a>),
    Blocked {
        is_present: bool,
        needs_unverified: bool,
        obstructed_dirtied: bool,
    },
}

pub(super) enum StageTarget<'a> {
    /// Batch staging during `drain_dirty_paths`: acquires a `Staged` lock in
    /// `OperationRegistry` so subsequent entries in the same batch see conflicts in O(depth).
    BatchLocked(&'a mut Vec<StagedAnnounce>),
    /// Single-entry staging during `dispatch_path`: committed immediately on return.
    SingleReconcile(&'a mut Vec<StagedAnnounce>),
}

impl Slave {
    pub(super) fn plan_local_batch_owned(
        &mut self,
        checkout_id: &str,
        events: impl IntoIterator<Item = LocalEvent>,
    ) -> Result<(PlannedBatch, usize), SlaveError> {
        self.outbound.reap_dead_inbound_meta();
        let (ck, central) = self.checkout_id_central(checkout_id)?;

        // Stage 1: Normalize all incoming events (infallible, no disk I/O).
        let mut dirty: BTreeMap<(usize, CanonicalPath), DirtyMode> = BTreeMap::new();
        let mut renames: Vec<(CanonicalPath, CanonicalPath)> = Vec::new();
        let mut count = 0usize;
        for event in events {
            match event {
                LocalEvent::Changed(path) | LocalEvent::Removed(path) => {
                    let key = (path.depth(), path);
                    match dirty.entry(key) {
                        std::collections::btree_map::Entry::Occupied(mut occ) => {
                            let p = occ.key().1.clone();
                            let existing = occ.get().clone();
                            *occ.get_mut() = existing.merge(DirtyMode::CHANGED, &ck, &p);
                        }
                        std::collections::btree_map::Entry::Vacant(vac) => {
                            vac.insert(DirtyMode::CHANGED);
                        }
                    }
                }
                LocalEvent::Metadata(path) => {
                    let key = (path.depth(), path);
                    match dirty.entry(key) {
                        std::collections::btree_map::Entry::Occupied(mut occ) => {
                            let p = occ.key().1.clone();
                            let existing = occ.get().clone();
                            *occ.get_mut() = existing.merge(DirtyMode::METADATA, &ck, &p);
                        }
                        std::collections::btree_map::Entry::Vacant(vac) => {
                            vac.insert(DirtyMode::METADATA);
                        }
                    }
                }
                LocalEvent::Renamed { from, to } => {
                    renames.push((from, to));
                }
            }
            count += 1;
        }

        // Stage 2: Durably record forced verification obligations for every
        // newly ingested `Changed`/`Removed` indexed cached regular file and
        // every indexed non-unverified regular file / descendant under
        // `Renamed` endpoints in ONE read txn + ONE write txn BEFORE any disk
        // inspection, deduplicating duplicate/overlapping prefixes via
        // `VerificationScopes`.
        let mut scopes = VerificationScopes::default();
        for ((_, path), mode) in &dirty {
            if mode.force_rehash && central.covers(path) && !is_reserved(&central, path) {
                scopes.add_entry(path.clone());
            }
        }
        for (from, to) in &renames {
            if central.covers(from) && !is_reserved(&central, from) {
                scopes.add_subtree(from.clone());
            }
            if central.covers(to) && !is_reserved(&central, to) {
                scopes.add_subtree(to.clone());
            }
        }
        let policy = VerificationPolicy::for_root(central);
        let receipt = scopes
            .persist_for_checkout(&self.store, &ck, policy)
            .map_err(SlaveError::index)?;

        for ((_, path), mode) in dirty {
            let mode = if mode.force_rehash {
                mode.with_persisted(PersistedCoverage::from_receipt(&receipt, &ck, &path))
            } else {
                mode
            };
            self.outbound.mark_dirty(checkout_id, path, mode);
        }
        for (from, to) in renames {
            let mut hint = RenameHint::new(checkout_id, from, to);
            hint.apply_receipt(&receipt, &ck);
            self.outbound.push_rename_hint(hint);
        }

        // Stage 3: Execute fallible filesystem inspection and outbound planning
        // under `PlannedBatch` rollback ownership (unpublished so outer
        // boundaries such as `note_local_batch` retain ownership across hash
        // draining).
        let batch = self.pump_outbound_batch(Some((checkout_id, receipt.newly_marked())))?;
        Ok((batch, count))
    }

    pub fn plan_local_batch(
        &mut self,
        checkout_id: &str,
        events: impl IntoIterator<Item = LocalEvent>,
    ) -> Result<HashPlan, SlaveError> {
        let (batch, count) = self.plan_local_batch_owned(checkout_id, events)?;
        let plan = self.publish_planned_batch(batch)?;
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
        let (batch, count) = self.plan_local_batch_owned(checkout_id, events)?;
        let send = self.drain_planned_batch(batch)?;
        for _ in 0..count {
            self.status.local(None);
        }
        Ok(send)
    }

    /// Notify the slave that fulfilling a master `SignatureRequest` for
    /// `(transfer_id, checkout_id, path, want_hash)` aborted with `missing_hash`
    /// (e.g. the live file changed or vanished before the bulk read). Releases
    /// the matching in-flight announce or recovery claim, marks `path` for forced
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
        let was_recovery = matches!(
            self.outbound
                .abort_outbound_fulfill(transfer_id, checkout_id, path, want_hash),
            AbortedFulfill::Recovery
        );
        if was_recovery {
            self.clear_convergence_cache(checkout_id);
        }
        self.outbound
            .mark_dirty(checkout_id, path.clone(), DirtyMode::CHANGED);
        let mut batch = self.pump_outbound_batch(None)?;
        if was_recovery {
            batch.check_convergence = true;
        }
        let plan = self.publish_planned_batch(batch)?;
        self.pending_hash.extend(plan.hash);
        Ok(plan.send)
    }

    fn is_dirty_blocked(&self, checkout_id: &str, path: &CanonicalPath, lock: LockKind) -> bool {
        self.outbound.is_blocked(checkout_id, path, lock)
    }

    pub(super) fn admit_delete_into<'a>(
        &mut self,
        checkout_id: &'a str,
        ck: &CheckoutId,
        path: &'a CanonicalPath,
        batch: &mut PlannedBatch,
    ) -> Result<Option<DeletePermit<'a>>, SlaveError> {
        match self.admit_outbound_intent_into(
            checkout_id,
            ck,
            OutboundIntent::Delete(path),
            batch,
        )? {
            Admission::Allowed => Ok(Some(DeletePermit { checkout_id, path })),
            Admission::Blocked => Ok(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn admit_inspected_into<'a>(
        &mut self,
        checkout_id: &'a str,
        ck: &CheckoutId,
        central: &CanonicalPath,
        path: &'a CanonicalPath,
        inspected: Inspected,
        policy: AdmissionPolicy,
        batch: &mut PlannedBatch,
    ) -> Result<AdmitInspected<'a>, SlaveError> {
        match inspected {
            Inspected::Ready(found) => {
                let intent = match policy {
                    AdmissionPolicy::Exclusive => {
                        if found.is_dir() {
                            OutboundIntent::AnnounceDir(path)
                        } else {
                            OutboundIntent::AnnounceEntry(path)
                        }
                    }
                    AdmissionPolicy::Reconcile => OutboundIntent::ReconcileAnnounce {
                        path,
                        kind: found.kind(),
                        node: file_node(&found),
                    },
                };
                if self.admit_outbound_intent_into(checkout_id, ck, intent, batch)?
                    == Admission::Blocked
                {
                    Ok(AdmitInspected::Blocked {
                        is_present: true,
                        needs_unverified: found.is_file(),
                        obstructed_dirtied: false,
                    })
                } else {
                    Ok(AdmitInspected::Admitted(AdmittedInspected(
                        AdmittedInspectedKind::Ready(found),
                    )))
                }
            }
            Inspected::NeedHash(target) => {
                if self.admit_outbound_intent_into(
                    checkout_id,
                    ck,
                    OutboundIntent::AnnounceEntry(path),
                    batch,
                )? == Admission::Blocked
                {
                    Ok(AdmitInspected::Blocked {
                        is_present: true,
                        needs_unverified: true,
                        obstructed_dirtied: false,
                    })
                } else {
                    Ok(AdmitInspected::Admitted(AdmittedInspected(
                        AdmittedInspectedKind::NeedHash(target),
                    )))
                }
            }
            Inspected::Absent => match self.admit_delete_into(checkout_id, ck, path, batch)? {
                Some(permit) => Ok(AdmitInspected::Admitted(AdmittedInspected(
                    AdmittedInspectedKind::Absent(permit),
                ))),
                None => Ok(AdmitInspected::Blocked {
                    is_present: false,
                    needs_unverified: false,
                    obstructed_dirtied: false,
                }),
            },
            Inspected::Obstructed(obstructing_ancestor) => {
                if !is_reserved(central, &obstructing_ancestor) {
                    self.outbound.mark_dirty(
                        checkout_id,
                        obstructing_ancestor,
                        DirtyMode::FORCED_SUBTREE,
                    );
                }
                match self.admit_delete_into(checkout_id, ck, path, batch)? {
                    Some(permit) => Ok(AdmitInspected::Admitted(AdmittedInspected(
                        AdmittedInspectedKind::Obstructed(permit),
                    ))),
                    None => Ok(AdmitInspected::Blocked {
                        is_present: false,
                        needs_unverified: false,
                        obstructed_dirtied: true,
                    }),
                }
            }
            Inspected::Skipped => Ok(AdmitInspected::Admitted(AdmittedInspected(
                AdmittedInspectedKind::Skipped,
            ))),
        }
    }

    pub(super) fn admit_outbound_intent_into(
        &mut self,
        checkout_id: &str,
        ck: &CheckoutId,
        intent: OutboundIntent<'_>,
        batch: &mut PlannedBatch,
    ) -> Result<Admission, SlaveError> {
        // Step 1: Check active in-memory claims (and queued rename hints).
        let in_memory_blocked = match intent {
            OutboundIntent::AnnounceDir(p) => {
                self.outbound.is_blocked(checkout_id, p, LockKind::Point)
            }
            OutboundIntent::AnnounceEntry(p) | OutboundIntent::Delete(p) => {
                self.outbound.is_blocked(checkout_id, p, LockKind::Subtree)
            }
            OutboundIntent::ReconcileAnnounce { path, kind, node } => self
                .outbound
                .is_blocked_except_matching_announce(checkout_id, path, kind, node),
            OutboundIntent::Rename { from, to } => {
                self.outbound.is_blocked(checkout_id, from, LockKind::Subtree)
                    || self.outbound.is_blocked(checkout_id, to, LockKind::Subtree)
            }
        };
        if in_memory_blocked {
            return Ok(Admission::Blocked);
        }

        // Step 2 & 3: Check durable `PENDING_OUTBOUND` (steady-state only) and
        // dispatch overlapping blocking ops when subscribed.
        self.admit_durable_journal_intent_into(checkout_id, ck, intent, batch)
    }

    /// Private durable-journal half of [`Self::admit_outbound_intent_into`]:
    /// checks steady-state `PENDING_OUTBOUND` overlap and, when subscribed,
    /// dispatches overlapping blocking ops into `batch`. Strictly private so no
    /// caller may bypass Step 1 in-memory claim admission.
    fn admit_durable_journal_intent_into(
        &mut self,
        checkout_id: &str,
        ck: &CheckoutId,
        intent: OutboundIntent<'_>,
        batch: &mut PlannedBatch,
    ) -> Result<Admission, SlaveError> {
        if let OutboundIntent::Delete(p) = intent {
            if self.outbound_mode(checkout_id, p) != OutboundMode::Steady {
                return Ok(Admission::Allowed);
            }
            if !self
                .store
                .has_unsettled_journal_overlap(ck, p)
                .map_err(SlaveError::index)?
            {
                return Ok(Admission::Allowed);
            }
            let blocking_ops = self
                .store
                .collect_overlapping_pending_outbound(ck, &[p])
                .map_err(SlaveError::index)?;
            let is_pure_delete_replay = self.meta(checkout_id, p)?.is_none()
                && !blocking_ops.is_empty()
                && blocking_ops.iter().all(|(_, op)| {
                    matches!(op, DurableOutboundOp::Delete(d) if p.covers(d.path()))
                });
            if is_pure_delete_replay {
                let any_ready = blocking_ops
                    .iter()
                    .any(|(_, op)| self.outbound.is_journal_op_ready(checkout_id, op.op_id()));
                return Ok(if any_ready {
                    Admission::Allowed
                } else {
                    Admission::Blocked
                });
            }
            if self.subscribed {
                self.dispatch_blocking_pending_ops_into(
                    checkout_id,
                    ck,
                    &[p],
                    blocking_ops,
                    batch,
                )?;
            }
            return Ok(Admission::Blocked);
        }

        // Step 2: Check durable `PENDING_OUTBOUND` (steady-state only).
        let (is_steady, durable_overlap) = match intent {
            OutboundIntent::AnnounceDir(p)
            | OutboundIntent::ReconcileAnnounce {
                path: p,
                kind: EntryKind::Dir,
                ..
            } => {
                let steady = self.outbound_mode(checkout_id, p) == OutboundMode::Steady;
                let overlap = steady
                    && self
                        .store
                        .has_unsettled_journal_cover(ck, p)
                        .map_err(SlaveError::index)?;
                (steady, overlap)
            }
            OutboundIntent::AnnounceEntry(p)
            | OutboundIntent::ReconcileAnnounce { path: p, .. } => {
                let steady = self.outbound_mode(checkout_id, p) == OutboundMode::Steady;
                let overlap = steady
                    && self
                        .store
                        .has_unsettled_journal_overlap(ck, p)
                        .map_err(SlaveError::index)?;
                (steady, overlap)
            }
            OutboundIntent::Rename { from, to } => {
                let steady = self.outbound_mode(checkout_id, from) == OutboundMode::Steady
                    && self.outbound_mode(checkout_id, to) == OutboundMode::Steady;
                let overlap = steady
                    && (self
                        .store
                        .has_unsettled_journal_overlap(ck, from)
                        .map_err(SlaveError::index)?
                        || self
                            .store
                            .has_unsettled_journal_overlap(ck, to)
                            .map_err(SlaveError::index)?);
                (steady, overlap)
            }
            OutboundIntent::Delete(_) => unreachable!("handled above"),
        };
        if !is_steady || !durable_overlap {
            return Ok(Admission::Allowed);
        }

        // Step 3: Durable overlap exists with no active in-memory owner yet.
        // If subscribed, immediately dispatch the overlapping durable ops into
        // `batch` so the blocked operation is guaranteed forward progress.
        if self.subscribed {
            let paths: [&CanonicalPath; 2];
            let slice: &[&CanonicalPath] = match intent {
                OutboundIntent::AnnounceDir(p)
                | OutboundIntent::AnnounceEntry(p)
                | OutboundIntent::ReconcileAnnounce { path: p, .. } => {
                    paths = [p, p];
                    &paths[..1]
                }
                OutboundIntent::Rename { from, to } => {
                    paths = [from, to];
                    &paths[..]
                }
                OutboundIntent::Delete(_) => unreachable!("handled above"),
            };
            let blocking_ops = self
                .store
                .collect_overlapping_pending_outbound(ck, slice)
                .map_err(SlaveError::index)?;
            self.dispatch_blocking_pending_ops_into(checkout_id, ck, slice, blocking_ops, batch)?;
        }
        Ok(Admission::Blocked)
    }

    pub(super) fn dispatch_blocking_pending_ops_into(
        &mut self,
        checkout_id: &str,
        ck: &CheckoutId,
        footprint_paths: &[&CanonicalPath],
        mut blocking_ops: Vec<(CanonicalPath, DurableOutboundOp)>,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        if blocking_ops.is_empty() {
            return Ok(());
        }
        // If an overlapping strict-ancestor directory Delete was matched, pull
        // in its subtree pending ops so children are always dispatched
        // deepest-first before their parent directory Delete.
        let ancestor_dir_deletes: Vec<CanonicalPath> = blocking_ops
            .iter()
            .filter_map(|(key_path, op)| match op {
                DurableOutboundOp::Delete(del)
                    if del.basis().is_dir()
                        && !footprint_paths.iter().any(|p| p.covers(key_path)) =>
                {
                    Some(key_path.clone())
                }
                _ => None,
            })
            .collect();
        if !ancestor_dir_deletes.is_empty() {
            let mut seen: HashSet<CanonicalPath> =
                blocking_ops.iter().map(|(k, _)| k.clone()).collect();
            for dir_path in ancestor_dir_deletes {
                for (k, op) in self
                    .store
                    .range_pending_outbound(ck, &dir_path)
                    .map_err(SlaveError::index)?
                {
                    if seen.insert(k.clone()) {
                        blocking_ops.push((k, op));
                    }
                }
            }
        }
        let _ = self.restore_pending_entries_into(checkout_id, blocking_ops, batch)?;
        Ok(())
    }

    pub(super) fn pump_outbound_to_pending(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let plan = self.pump_outbound()?;
        self.pending_hash.extend(plan.hash);
        Ok(plan.send)
    }

    pub(super) fn pump_and_report(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut batch = self.pump_outbound_batch(None)?;
        batch.check_convergence = true;
        let plan = self.publish_planned_batch(batch)?;
        self.pending_hash.extend(plan.hash);
        Ok(plan.send)
    }

    /// Always drain rename hints BEFORE shallower-first dirty paths so a
    /// same-window `mv old old.bak; mkdir old` records its Rename claim first
    /// and holds recreated paths until the Rename CAS settles.
    pub(super) fn pump_outbound(&mut self) -> Result<HashPlan, SlaveError> {
        let batch = self.pump_outbound_batch(None)?;
        self.publish_planned_batch(batch)
    }

    pub(super) fn pump_outbound_batch(
        &mut self,
        pre_marked: Option<(&str, &HashSet<CanonicalPath>)>,
    ) -> Result<PlannedBatch, SlaveError> {
        let mut batch = PlannedBatch::default();
        if let Err(err) = self.pump_outbound_batch_into(pre_marked, &mut batch) {
            self.rollback_planned_batch(batch);
            return Err(err);
        }
        Ok(batch)
    }

    pub(super) fn pump_outbound_batch_into(
        &mut self,
        pre_marked: Option<(&str, &HashSet<CanonicalPath>)>,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        self.outbound.reap_dead_inbound_meta();
        self.drain_rename_hints(pre_marked, batch)?;
        self.drain_dirty_paths(batch)?;
        self.outbound.clear_needs_pump();
        Ok(())
    }

    pub(super) fn add_blocked_scope(
        &self,
        scopes_by_checkout: &mut HashMap<String, VerificationScopes>,
        checkout_id: &str,
        path: &CanonicalPath,
        subtree: bool,
    ) {
        let Some(checkout) = self.checkouts.get(checkout_id) else {
            return;
        };
        if !checkout.central.covers(path) || is_reserved(&checkout.central, path) {
            return;
        }
        let scopes = scopes_by_checkout
            .entry(checkout_id.to_string())
            .or_default();
        if subtree {
            scopes.add_subtree(path.clone());
        } else {
            scopes.add_entry(path.clone());
        }
    }

    pub(super) fn persist_blocked_scopes(
        &self,
        scopes_by_checkout: HashMap<String, VerificationScopes>,
    ) -> Result<HashMap<String, (CheckoutId, VerificationReceipt)>, SlaveError> {
        let mut receipts = HashMap::with_capacity(scopes_by_checkout.len());
        for (checkout_id, scopes) in scopes_by_checkout {
            if scopes.is_empty() {
                continue;
            }
            let Some(checkout) = self.checkouts.get(&checkout_id) else {
                continue;
            };
            let ck = checkout.id.clone();
            let central = checkout.central.clone();
            let policy = VerificationPolicy::for_root(central);
            let receipt = scopes
                .persist_for_checkout(&self.store, &ck, policy)
                .map_err(SlaveError::index)?;
            receipts.insert(checkout_id, (ck, receipt));
        }
        Ok(receipts)
    }

    fn drain_rename_hints(
        &mut self,
        pre_marked: Option<(&str, &HashSet<CanonicalPath>)>,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        let mut hints = self.outbound.rename_hints.take_all();
        let mut blocked_scopes: HashMap<String, VerificationScopes> = HashMap::new();
        let res = (|| -> Result<(), SlaveError> {
            while let Some(hint) = hints.pop_front() {
                if !self.checkouts.contains_key(&hint.checkout_id) {
                    continue;
                }
                let blocked = [&hint.from, &hint.to]
                    .iter()
                    .any(|p| self.outbound.is_blocked(&hint.checkout_id, p, LockKind::Subtree));
                if blocked {
                    if !hint.is_persisted() {
                        self.add_blocked_scope(
                            &mut blocked_scopes,
                            &hint.checkout_id,
                            &hint.from,
                            true,
                        );
                        self.add_blocked_scope(
                            &mut blocked_scopes,
                            &hint.checkout_id,
                            &hint.to,
                            true,
                        );
                    }
                    // Push back immediately so later hints in this pass see the
                    // structural lock conflict and preserve ordering.
                    self.outbound.rename_hints.push_back(hint);
                    continue;
                }
                if self.dispatch_rename_into(
                    &hint.checkout_id,
                    hint.from.clone(),
                    hint.to.clone(),
                    pre_marked,
                    batch,
                )? == Admission::Blocked
                {
                    if !hint.is_persisted() {
                        self.add_blocked_scope(
                            &mut blocked_scopes,
                            &hint.checkout_id,
                            &hint.from,
                            true,
                        );
                        self.add_blocked_scope(
                            &mut blocked_scopes,
                            &hint.checkout_id,
                            &hint.to,
                            true,
                        );
                    }
                    // Push back immediately so later hints in this pass see the
                    // structural lock conflict and preserve ordering.
                    self.outbound.rename_hints.push_back(hint);
                    continue;
                }
            }
            let receipts = self.persist_blocked_scopes(std::mem::take(&mut blocked_scopes))?;
            self.outbound.rename_hints.apply_receipts(&receipts);
            Ok(())
        })();
        if let Err(err) = res {
            for hint in hints {
                if !hint.is_persisted() {
                    self.add_blocked_scope(
                        &mut blocked_scopes,
                        &hint.checkout_id,
                        &hint.from,
                        true,
                    );
                    self.add_blocked_scope(
                        &mut blocked_scopes,
                        &hint.checkout_id,
                        &hint.to,
                        true,
                    );
                }
                self.outbound.rename_hints.push_back(hint);
            }
            if !blocked_scopes.is_empty() {
                match self.persist_blocked_scopes(blocked_scopes) {
                    Ok(receipts) => self.outbound.rename_hints.apply_receipts(&receipts),
                    Err(mark_err) => {
                        log::warn!(
                            "persist unresolved hashes on drain_rename_hints error: {mark_err}"
                        );
                    }
                }
            }
            return Err(err);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_admitted_dirty(
        &mut self,
        checkout_id: &str,
        ck: &CheckoutId,
        path: &CanonicalPath,
        mode: DirtyMode,
        previous: Option<FileMetadata>,
        admitted: AdmittedInspected<'_>,
        target: StageTarget<'_>,
        unverified: &mut VerificationBatch,
        batch: &mut PlannedBatch,
    ) -> Result<bool, SlaveError> {
        let (staged, lock_staged) = match target {
            StageTarget::BatchLocked(staged) => (staged, true),
            StageTarget::SingleReconcile(staged) => (staged, false),
        };
        match admitted.0 {
            AdmittedInspectedKind::Ready(found) => {
                let recurse = found.is_dir() && mode.recurse_dirs;
                let is_dir = found.is_dir();
                let is_symlink = found.is_symlink();
                let mut was_staged = false;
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
                        was_staged = true;
                    }
                }
                if !was_staged {
                    if is_dir {
                        unverified.clear_exact(ck.clone(), path.clone());
                    } else if is_symlink {
                        unverified.clear_prefix(ck.clone(), path.clone());
                    }
                }
                if recurse {
                    self.mark_existing_children_dirty(checkout_id, path, mode.child_mode())?;
                }
                Ok(recurse)
            }
            AdmittedInspectedKind::NeedHash(target) => {
                batch.extend_from(self.enqueue_hash(HashNeed {
                    key: HashKey::Checkout {
                        id: checkout_id.into(),
                        path: path.clone(),
                    },
                    target,
                    previous,
                    generation: 0,
                }));
                Ok(false)
            }
            AdmittedInspectedKind::Absent(permit) => {
                let should_clear = self.note_removed_into(permit, batch)?;
                if should_clear {
                    unverified.clear_prefix(ck.clone(), path.clone());
                }
                Ok(false)
            }
            AdmittedInspectedKind::Obstructed(permit) => {
                let should_clear = self.note_removed_into(permit, batch)?;
                if should_clear {
                    unverified.clear_prefix(ck.clone(), path.clone());
                }
                Ok(true)
            }
            AdmittedInspectedKind::Skipped => {
                unverified.mark(ck.clone(), path.clone());
                Ok(false)
            }
        }
    }

    fn drain_dirty_paths(&mut self, batch: &mut PlannedBatch) -> Result<(), SlaveError> {
        loop {
            let mut blocked_dirty = Vec::new();
            let mut blocked_scopes: HashMap<String, VerificationScopes> = HashMap::new();
            let mut staged = Vec::new();
            let mut released_transient = false;
            let mut unverified = VerificationBatch::default();
            let mut receipts: HashMap<String, (CheckoutId, VerificationReceipt)> = HashMap::new();
            let res = (|| -> Result<(), SlaveError> {
                while let Some((checkout_id, path, mode)) = self.outbound.pop_dirty() {
                    let Some(ck) = self.checkouts.get(&checkout_id).map(|c| c.id.clone()) else {
                        continue;
                    };
                    if self.is_dirty_blocked(&checkout_id, &path, LockKind::Point) {
                        if mode.needs_persist(&ck, &path) {
                            self.add_blocked_scope(
                                &mut blocked_scopes,
                                &checkout_id,
                                &path,
                                mode.force_subtree,
                            );
                        }
                        blocked_dirty.push((checkout_id, path, mode));
                        continue;
                    }
                    let (ck, central) = self.checkout_id_central(&checkout_id)?;
                    if is_reserved(&central, &path) {
                        continue;
                    }
                    let indexed = self.indexed_meta(&checkout_id, &path)?;
                    let force_rehash = mode.force_rehash || indexed.needs_verification();
                    let (inspected, same_stat_forced) = self
                        .checkout_fs(&checkout_id)?
                        .inspect_for_hash(&path, indexed.meta(), force_rehash)?;
                    if same_stat_forced && !indexed.needs_verification() {
                        unverified.mark(ck.clone(), path.clone());
                    }
                    // Directory announces only need a Point lock so children can pipeline;
                    // files, symlinks, hashes, and deletes require a Subtree lock.
                    match self.admit_inspected_into(
                        &checkout_id,
                        &ck,
                        &central,
                        &path,
                        inspected,
                        AdmissionPolicy::Exclusive,
                        batch,
                    )? {
                        AdmitInspected::Admitted(admitted) => {
                            self.apply_admitted_dirty(
                                &checkout_id,
                                &ck,
                                &path,
                                mode,
                                indexed.into_meta(),
                                admitted,
                                StageTarget::BatchLocked(&mut staged),
                                &mut unverified,
                                batch,
                            )?;
                        }
                        AdmitInspected::Blocked {
                            is_present,
                            needs_unverified,
                            ..
                        } => {
                            let blocked_mode = if is_present {
                                mode.merge(DirtyMode::FORCED_SUBTREE, &ck, &path)
                            } else {
                                mode
                            };
                            if blocked_mode.needs_persist(&ck, &path) {
                                self.add_blocked_scope(
                                    &mut blocked_scopes,
                                    &checkout_id,
                                    &path,
                                    blocked_mode.force_subtree,
                                );
                            }
                            if needs_unverified {
                                unverified.mark(ck.clone(), path.clone());
                            }
                            blocked_dirty.push((checkout_id, path, blocked_mode));
                        }
                    }
                }
                unverified
                    .commit_marks(&self.store)
                    .map_err(SlaveError::index)?;
                receipts = self.persist_blocked_scopes(std::mem::take(&mut blocked_scopes))?;
                if !staged.is_empty() {
                    let released =
                        self.commit_staged_tracking(std::mem::take(&mut staged), batch)?;
                    released_transient |= released;
                }
                unverified
                    .commit_clears(&self.store)
                    .map_err(SlaveError::index)?;
                Ok(())
            })();
            if !staged.is_empty() {
                self.release_staged(staged);
            }
            if res.is_err() {
                if unverified.has_marks() {
                    if let Err(err) = unverified.commit_marks(&self.store) {
                        log::warn!("persist unresolved hashes on drain_dirty_paths error: {err}");
                    }
                }
                if !blocked_scopes.is_empty() {
                    match self.persist_blocked_scopes(blocked_scopes) {
                        Ok(err_receipts) => receipts.extend(err_receipts),
                        Err(err) => {
                            log::warn!("persist blocked scopes on drain_dirty_paths error: {err}");
                        }
                    }
                }
            }
            let had_blocked = !blocked_dirty.is_empty();
            for (checkout_id, path, mode) in blocked_dirty {
                let mode = match receipts.get(&checkout_id) {
                    Some((ck, receipt)) => mode.apply_receipt(receipt, ck, &path),
                    None => mode,
                };
                self.outbound.mark_dirty(&checkout_id, path, mode);
            }
            res?;
            if !(released_transient && had_blocked) {
                return Ok(());
            }
        }
    }

    pub(super) fn mark_existing_children_dirty(
        &mut self,
        checkout_id: &str,
        dir: &CanonicalPath,
        child_mode: DirtyMode,
    ) -> Result<(), SlaveError> {
        let (ck, root_handle, central) = {
            let checkout = self.checkout(checkout_id)?;
            (
                checkout.id.clone(),
                checkout.root_handle.clone(),
                checkout.central.clone(),
            )
        };
        let fs = crate::meta::RootedFs::from_handle(&root_handle, &central);
        crate::crawl::walk_children(
            fs,
            dir,
            true,
            true,
            true,
            |p, err| SlaveError::io(p)(err),
            SlaveError::from,
            |child| {
                self.outbound
                    .mark_dirty(checkout_id, child, child_mode.clone());
                Ok(false)
            },
        )?;
        if child_mode.force_subtree {
            for entry in
                crate::index::list_children(&self.store, &ck, dir).map_err(SlaveError::index)?
            {
                let child = crate::path::join_central(dir, entry.name().as_str())?;
                if !is_reserved(&central, &child) {
                    self.outbound
                        .mark_dirty(checkout_id, child, child_mode.clone());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::FileNode;
    use crate::meta::{self, EntryKind};
    use crate::protocol::{BulkEncoding, BulkHeader, TransferFailure, TransferOutcome};
    use crate::recovery::{EpochId, prefixes_overlap};
    use crate::slave::SidecarPolicy;
    use crate::slave::operations::{
        Blocked, ClaimOp, DirCasBasis, ReleaseDisposition, SettledDurable, SettledEphemeral,
        locks_conflict,
    };

    fn p(raw: &str) -> CanonicalPath {
        CanonicalPath::parse(raw).unwrap()
    }

    fn settle_ephemeral(
        reg: &mut OperationRegistry,
        id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        outcome: &TransferOutcome,
    ) -> Option<SettledEphemeral> {
        reg.settle_transfer_scoped::<_, ()>(
            id,
            checkout_id,
            path,
            outcome,
            Ok,
            |op| panic!("expected ephemeral transfer, got durable {op:?}"),
        )
        .unwrap()
    }

    fn settle_durable(
        reg: &mut OperationRegistry,
        id: TransferId,
        checkout_id: &str,
        path: &CanonicalPath,
        outcome: &TransferOutcome,
    ) -> Option<SettledDurable> {
        reg.settle_transfer_scoped::<_, ()>(
            id,
            checkout_id,
            path,
            outcome,
            |op| panic!("expected durable transfer, got ephemeral {op:?}"),
            |op| Ok((ReleaseDisposition::Settled, op)),
        )
        .unwrap()
    }

    #[test]
    fn dirty_pop_yields_parents_before_children() {
        let mut state = OperationRegistry::new();
        state.mark_dirty("src", p("/src/d/child"), DirtyMode::CHANGED);
        state.mark_dirty("src", p("/src"), DirtyMode::METADATA);
        state.mark_dirty("src", p("/src/d"), DirtyMode::CHANGED);
        let order: Vec<_> =
            std::iter::from_fn(|| state.pop_dirty().map(|(_, path, _)| path)).collect();
        assert_eq!(order, vec![p("/src"), p("/src/d"), p("/src/d/child")]);
    }

    #[test]
    fn dirty_mode_merge_is_commutative_associative_and_idempotent() {
        let ck = CheckoutId::new("src");
        let path = p("/src/d");
        let modes = [
            DirtyMode::CHANGED,
            DirtyMode::FORCED_SUBTREE,
            DirtyMode::RECONCILE,
            DirtyMode::METADATA,
            DirtyMode::CHILD_SCAN,
            DirtyMode::SINGLE_ENTRY,
        ];
        for a in &modes {
            assert_eq!(a.clone().merge(a.clone(), &ck, &path), *a);
            assert_eq!(
                a.clone().merge(DirtyMode::FORCED_SUBTREE, &ck, &path),
                DirtyMode::FORCED_SUBTREE
            );
            for b in &modes {
                assert_eq!(
                    a.clone().merge(b.clone(), &ck, &path),
                    b.clone().merge(a.clone(), &ck, &path)
                );
                for c in &modes {
                    assert_eq!(
                        a.clone()
                            .merge(b.clone(), &ck, &path)
                            .merge(c.clone(), &ck, &path),
                        a.clone()
                            .merge(b.clone().merge(c.clone(), &ck, &path), &ck, &path)
                    );
                }
            }
        }
        let flags = |m: &DirtyMode| (m.force_rehash, m.force_subtree);
        assert_eq!(flags(&modes[0]), (true, false));
        assert_eq!(flags(&modes[1]), (true, true));
        assert_eq!(flags(&modes[2]), (false, false));
        assert_eq!(flags(&modes[3]), (false, false));
        assert_eq!(flags(&modes[4]), (false, false));
        assert_eq!(flags(&modes[5]), (false, false));
        assert_eq!(
            DirtyMode::FORCED_SUBTREE.child_mode(),
            DirtyMode::FORCED_SUBTREE
        );
        assert_eq!(DirtyMode::CHANGED.child_mode(), DirtyMode::CHILD_SCAN);
        assert_eq!(DirtyMode::RECONCILE.child_mode(), DirtyMode::CHILD_SCAN);
        assert_eq!(DirtyMode::METADATA.child_mode(), DirtyMode::CHILD_SCAN);
        assert_eq!(DirtyMode::CHILD_SCAN.child_mode(), DirtyMode::CHILD_SCAN);
        assert_eq!(DirtyMode::SINGLE_ENTRY.child_mode(), DirtyMode::CHILD_SCAN);
        assert_eq!(
            DirtyMode::METADATA.merge(DirtyMode::CHANGED, &ck, &path),
            DirtyMode::CHANGED
        );
        assert_eq!(
            DirtyMode::CHILD_SCAN.merge(DirtyMode::CHANGED, &ck, &path),
            DirtyMode::CHANGED
        );
        assert_eq!(
            DirtyMode::RECONCILE.merge(DirtyMode::CHANGED, &ck, &path),
            DirtyMode::CHANGED
        );
        assert_eq!(
            DirtyMode::CHILD_SCAN.merge(DirtyMode::METADATA, &ck, &path),
            DirtyMode::CHILD_SCAN
        );
        assert_eq!(
            DirtyMode::METADATA.merge(DirtyMode::RECONCILE, &ck, &path),
            DirtyMode::RECONCILE
        );
    }

    #[test]
    fn dirty_mode_durable_coverage_semantics() {
        let store = crate::storage::RedbStorage::in_memory().unwrap();
        let ck = CheckoutId::new("src");
        let other_ck = CheckoutId::new("other");
        let path = p("/src/d");
        let child = p("/src/d/child");
        let other_path = p("/src/other");
        let policy = VerificationPolicy::for_root(p("/src"));

        let mut entry_scopes = VerificationScopes::default();
        entry_scopes.add_entry(path.clone());
        let entry_receipt = entry_scopes
            .persist_for_checkout(&store, &ck, policy.clone())
            .unwrap();

        let mut subtree_scopes = VerificationScopes::default();
        subtree_scopes.add_subtree(path.clone());
        let subtree_receipt = subtree_scopes
            .persist_for_checkout(&store, &ck, policy)
            .unwrap();

        let entry_cov = PersistedCoverage::from_receipt(&entry_receipt, &ck, &path);
        let subtree_cov = PersistedCoverage::from_receipt(&subtree_receipt, &ck, &path);

        // Wrong checkout or uncovered path yields PersistedCoverage::NONE.
        assert_eq!(
            PersistedCoverage::from_receipt(&subtree_receipt, &other_ck, &path),
            PersistedCoverage::NONE
        );
        assert_eq!(
            PersistedCoverage::from_receipt(&subtree_receipt, &ck, &other_path),
            PersistedCoverage::NONE
        );

        let changed_entry = DirtyMode::CHANGED.with_persisted(entry_cov.clone());
        let subtree_persisted = DirtyMode::FORCED_SUBTREE.with_persisted(subtree_cov);
        let subtree_entry = DirtyMode::FORCED_SUBTREE.with_persisted(entry_cov);

        assert!(!DirtyMode::METADATA.needs_persist(&ck, &path));
        assert!(!DirtyMode::RECONCILE.needs_persist(&ck, &path));
        assert!(DirtyMode::CHANGED.needs_persist(&ck, &path));
        assert!(!changed_entry.needs_persist(&ck, &path));
        assert!(DirtyMode::FORCED_SUBTREE.needs_persist(&ck, &path));
        assert!(subtree_entry.needs_persist(&ck, &path));
        assert!(!subtree_persisted.needs_persist(&ck, &path));

        // Bound coverage is checked against `(ck, path)`: mismatched checkout or path
        // can NEVER silently reuse another entry's proof, while subtree proof covers descendants.
        assert!(changed_entry.needs_persist(&other_ck, &path));
        assert!(changed_entry.needs_persist(&ck, &other_path));
        assert!(changed_entry.needs_persist(&ck, &child));
        assert!(subtree_persisted.needs_persist(&other_ck, &path));
        assert!(subtree_persisted.needs_persist(&ck, &other_path));
        assert!(!subtree_persisted.needs_persist(&ck, &child));

        // `apply_receipt` upgrades monotonically and never downgrades existing coverage.
        assert_eq!(
            DirtyMode::CHANGED.apply_receipt(&entry_receipt, &ck, &path),
            changed_entry
        );
        assert_eq!(
            DirtyMode::FORCED_SUBTREE.apply_receipt(&subtree_receipt, &ck, &path),
            subtree_persisted
        );
        assert_eq!(
            subtree_entry.clone().apply_receipt(&subtree_receipt, &ck, &path),
            subtree_persisted
        );
        assert_eq!(
            subtree_persisted
                .clone()
                .apply_receipt(&entry_receipt, &other_ck, &path),
            subtree_persisted
        );
        assert_eq!(
            DirtyMode::RECONCILE.apply_receipt(&subtree_receipt, &ck, &path),
            DirtyMode::RECONCILE
        );

        // Fresh unpersisted forced mutation resets persisted coverage in either merge order.
        assert_eq!(
            subtree_persisted.clone().merge(DirtyMode::CHANGED, &ck, &path),
            DirtyMode::FORCED_SUBTREE
        );
        assert_eq!(
            DirtyMode::CHANGED.merge(subtree_persisted.clone(), &ck, &path),
            DirtyMode::FORCED_SUBTREE
        );
        assert_eq!(
            changed_entry.clone().merge(DirtyMode::CHANGED, &ck, &path),
            DirtyMode::CHANGED
        );
        assert_eq!(
            DirtyMode::CHANGED.merge(changed_entry.clone(), &ck, &path),
            DirtyMode::CHANGED
        );

        // Non-forced merges preserve existing coverage; both-persisted keeps strongest coverage.
        assert_eq!(
            subtree_persisted.clone().merge(DirtyMode::METADATA, &ck, &path),
            subtree_persisted
        );
        assert_eq!(
            DirtyMode::METADATA.merge(subtree_persisted.clone(), &ck, &path),
            subtree_persisted
        );
        assert_eq!(
            subtree_persisted.clone().merge(changed_entry.clone(), &ck, &path),
            subtree_persisted
        );
        assert_eq!(
            changed_entry.clone().merge(subtree_persisted.clone(), &ck, &path),
            subtree_persisted
        );

        // child_mode propagates Subtree coverage, never Entry-only coverage.
        assert_eq!(subtree_persisted.child_mode(), subtree_persisted);
        assert!(!subtree_persisted.child_mode().needs_persist(&ck, &child));
        assert!(subtree_persisted.child_mode().needs_persist(&other_ck, &child));
        assert_eq!(subtree_entry.child_mode(), DirtyMode::FORCED_SUBTREE);
        assert_eq!(changed_entry.child_mode(), DirtyMode::CHILD_SCAN);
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
        let mut state = OperationRegistry::new();
        let id = TransferId(1);
        let expected = FileNode::from_bytes([0x11; 32]);
        let wrong = FileNode::from_bytes([0x99; 32]);
        state.register_announce(
            None,
            id,
            "src",
            p("/src/d"),
            EntryKind::Dir,
            ContentHash::ZERO,
            expected,
        );

        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Point));
        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Subtree));
        assert!(state.is_blocked("src", &p("/src"), LockKind::Subtree));
        assert!(!state.is_blocked("src", &p("/src/d/a.txt"), LockKind::Point));
        assert!(!state.is_blocked("src", &p("/src/d/a.txt"), LockKind::Subtree));

        // Mismatched checkout/path or mismatched/None accepted node must not settle or unlock.
        assert!(
            settle_ephemeral(
                &mut state,
                id,
                "other",
                &p("/src/d"),
                &TransferOutcome::Accepted(Some(expected)),
            )
            .is_none()
        );
        assert!(
            settle_ephemeral(
                &mut state,
                id,
                "src",
                &p("/src/other"),
                &TransferOutcome::Accepted(Some(expected)),
            )
            .is_none()
        );
        assert!(
            settle_ephemeral(&mut state, id, "src", &p("/src/d"), &TransferOutcome::Accepted(None))
                .is_none()
        );
        assert!(
            settle_ephemeral(
                &mut state,
                id,
                "src",
                &p("/src/d"),
                &TransferOutcome::Accepted(Some(wrong)),
            )
            .is_none()
        );
        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Point));

        assert!(matches!(
            settle_ephemeral(
                &mut state,
                id,
                "src",
                &p("/src/d"),
                &TransferOutcome::Accepted(Some(expected)),
            ),
            Some(SettledEphemeral::Announce {
                checkout_id,
                path,
            }) if checkout_id == "src" && path == p("/src/d")
        ));
        assert!(!state.is_blocked("src", &p("/src/d"), LockKind::Point));
        state.assert_invariants();
    }

    #[test]
    fn rename_claim_resolves_on_single_transfer_result() {
        let mut state = OperationRegistry::new();
        let id = TransferId(7);
        let expected = FileNode::from_bytes([0x22; 32]);
        let wrong = FileNode::from_bytes([0x88; 32]);
        let op_id = crate::protocol::OperationId::from_position(
            crate::protocol::JournalPosition::new(1, 0x31).unwrap(),
        );
        state.record_rename(
            id,
            op_id,
            "src",
            p("/src/a"),
            p("/src/b"),
            expected,
            None,
        );
        assert_eq!(state.rename_count(), 1);
        assert!(state.is_blocked("src", &p("/src/a/child"), LockKind::Point));
        assert!(state.is_blocked("src", &p("/src/b/child"), LockKind::Point));

        assert!(
            settle_durable(
                &mut state,
                TransferId(99),
                "src",
                &p("/src/b"),
                &TransferOutcome::Accepted(Some(expected)),
            )
            .is_none()
        );
        assert!(
            settle_durable(
                &mut state,
                id,
                "src",
                &p("/src/c"),
                &TransferOutcome::Accepted(Some(expected)),
            )
            .is_none()
        );
        assert!(
            settle_durable(
                &mut state,
                id,
                "src",
                &p("/src/a"),
                &TransferOutcome::Accepted(Some(expected)),
            )
            .is_none()
        );
        assert!(
            settle_durable(&mut state, id, "src", &p("/src/b"), &TransferOutcome::Accepted(None))
                .is_none()
        );
        assert!(
            settle_durable(
                &mut state,
                id,
                "src",
                &p("/src/b"),
                &TransferOutcome::Accepted(Some(wrong)),
            )
            .is_none()
        );
        assert_eq!(state.rename_count(), 1);

        let Some(SettledDurable::Rename {
            checkout_id,
            op_id: got_op,
            from,
            to,
            from_dir,
        }) = settle_durable(
            &mut state,
            id,
            "src",
            &p("/src/b"),
            &TransferOutcome::Accepted(Some(expected)),
        )
        else {
            panic!("expected SettledDurable::Rename");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(got_op, op_id);
        assert_eq!(from, p("/src/a"));
        assert_eq!(to, p("/src/b"));
        assert_eq!(from_dir, None);
        assert_eq!(state.rename_count(), 0);
        assert!(!state.is_blocked("src", &p("/src/a"), LockKind::Point));
        assert!(!state.is_blocked("src", &p("/src/b"), LockKind::Point));
        state.assert_invariants();
    }

    #[test]
    fn delete_claim_stays_locked_until_all_remaining_paths_resolve() {
        let mut state = OperationRegistry::new();
        let (id_a, id_b, id_d) = (TransferId(10), TransferId(11), TransferId(12));
        let (op_a, op_b, op_d) = (
            crate::protocol::OperationId::from_position(
                crate::protocol::JournalPosition::new(1, 0x41).unwrap(),
            ),
            crate::protocol::OperationId::from_position(
                crate::protocol::JournalPosition::new(1, 0x42).unwrap(),
            ),
            crate::protocol::OperationId::from_position(
                crate::protocol::JournalPosition::new(1, 0x43).unwrap(),
            ),
        );
        state.record_delete(
            "src",
            p("/src/d"),
            HashMap::from([
                (id_a, (p("/src/d/a"), op_a, None)),
                (id_b, (p("/src/d/b"), op_b, None)),
                (id_d, (p("/src/d"), op_d, None)),
            ]),
        );
        assert!(state.is_blocked("src", &p("/src/d/new"), LockKind::Point));

        // Wrong path for id_a must not consume it.
        assert!(
            settle_durable(
                &mut state,
                id_a,
                "src",
                &p("/src/d/b"),
                &TransferOutcome::Accepted(None),
            )
            .is_none()
        );

        let Some(SettledDurable::Delete {
            checkout_id,
            path,
            op_id,
            dir_basis,
        }) = settle_durable(
            &mut state,
            id_a,
            "src",
            &p("/src/d/a"),
            &TransferOutcome::Accepted(None),
        )
        else {
            panic!("expected SettledDurable::Delete for a");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(path, p("/src/d/a"));
        assert_eq!(op_id, op_a);
        assert_eq!(dir_basis, None);
        assert!(
            state.is_blocked("src", &p("/src/d/b"), LockKind::Point),
            "remaining deletes under /src/d must keep the subtree locked"
        );

        let Some(SettledDurable::Delete {
            checkout_id,
            path,
            op_id,
            dir_basis,
        }) = settle_durable(
            &mut state,
            id_b,
            "src",
            &p("/src/d/b"),
            &TransferOutcome::Accepted(None),
        )
        else {
            panic!("expected SettledDurable::Delete for b");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(path, p("/src/d/b"));
        assert_eq!(op_id, op_b);
        assert_eq!(dir_basis, None);
        assert!(state.is_blocked("src", &p("/src/d"), LockKind::Point));

        let Some(SettledDurable::Delete {
            checkout_id,
            path,
            op_id,
            dir_basis,
        }) = settle_durable(
            &mut state,
            id_d,
            "src",
            &p("/src/d"),
            &TransferOutcome::Accepted(None),
        )
        else {
            panic!("expected SettledDurable::Delete for d");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(path, p("/src/d"));
        assert_eq!(op_id, op_d);
        assert_eq!(dir_basis, None);
        assert!(!state.is_blocked("src", &p("/src/d"), LockKind::Point));
        assert!(state.is_empty());
        state.assert_invariants();
    }

    #[test]
    fn release_announce_by_id_matches_exact_id_and_hash_only() {
        let mut state = OperationRegistry::new();
        let h1 = crate::meta::hash_bytes(b"v1");
        let h2 = crate::meta::hash_bytes(b"v2");
        let id = TransferId(5);
        state.register_announce(
            None,
            id,
            "src",
            p("/src/f.txt"),
            EntryKind::File,
            h1,
            FileNode::from_bytes([0x33; 32]),
        );

        assert_eq!(
            state.abort_outbound_fulfill(TransferId(6), "src", &p("/src/f.txt"), h1),
            AbortedFulfill::None
        );
        assert_eq!(
            state.abort_outbound_fulfill(id, "src", &p("/src/f.txt"), h2),
            AbortedFulfill::None
        );
        assert!(state.is_blocked("src", &p("/src/f.txt"), LockKind::Point));

        assert_eq!(
            state.abort_outbound_fulfill(id, "src", &p("/src/f.txt"), h1),
            AbortedFulfill::Announce
        );
        assert!(!state.is_blocked("src", &p("/src/f.txt"), LockKind::Point));
        assert!(state.is_empty());
        state.assert_invariants();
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
        let mut reg = OperationRegistry::new();

        // 1. Root Point lock pipelines children, blocks duplicate root and root Subtree.
        let root_pt = reg
            .acquire_staged("src", p("/"), EntryKind::Dir)
            .expect("root point lock");
        assert_eq!(
            reg.acquire_staged("src", p("/"), EntryKind::Dir),
            Err(Blocked)
        );
        assert_eq!(
            reg.acquire_staged("src", p("/"), EntryKind::File),
            Err(Blocked)
        );
        // Child /src/a acquires cleanly under root Point lock.
        let child_file = reg
            .acquire_staged("src", p("/src/a"), EntryKind::File)
            .expect("child file under root point lock");
        // Sibling prefix /src2 and other checkout "bak" never conflict.
        let sibling_prefix = reg
            .acquire_staged("src", p("/src2/a"), EntryKind::File)
            .expect("sibling prefix /src2");
        let other_ck = reg
            .acquire_staged("bak", p("/src/a"), EntryKind::File)
            .expect("other checkout isolated");
        // Ancestor Subtree lock on /src is blocked by descendant /src/a.
        assert_eq!(
            reg.acquire_ephemeral("src", ClaimOp::Hashing { path: p("/src") }),
            Err(Blocked)
        );
        // Point lock on /src is NOT blocked by descendant /src/a!
        let dir_pt = reg
            .acquire_staged("src", p("/src"), EntryKind::Dir)
            .expect("ancestor point lock allowed with locked child");
        reg.assert_invariants();

        // Promote Staged dir_pt -> Announce and verify transfer resolution.
        let dir_node = FileNode::from_bytes([0x10; 32]);
        reg.register_announce(
            Some(dir_pt),
            TransferId(10),
            "src",
            p("/src"),
            EntryKind::Dir,
            ContentHash::ZERO,
            dir_node,
        );
        reg.assert_invariants();
        assert!(matches!(
            settle_ephemeral(
                &mut reg,
                TransferId(10),
                "src",
                &p("/src"),
                &TransferOutcome::Accepted(Some(dir_node)),
            ),
            Some(SettledEphemeral::Announce {
                checkout_id,
                path,
            }) if checkout_id == "src" && path == p("/src")
        ));
        // Release remaining locks from phase 1.
        for claim in [root_pt, child_file, sibling_prefix, other_ck] {
            assert!(reg.release_ephemeral(claim).is_some());
        }
        assert!(reg.is_empty());
        reg.assert_invariants();

        // 2. Multi-lock Rename: atomic conflict check (if `to` conflicts, `from` is NOT leaked).
        let blocker = reg
            .acquire_ephemeral(
                "src",
                ClaimOp::Hashing {
                    path: p("/src/dst/busy"),
                },
            )
            .expect("blocker");
        let ren_node = FileNode::from_bytes([0x20; 32]);
        let ren_op = crate::protocol::OperationId::from_position(
            crate::protocol::JournalPosition::new(1, 0x50).unwrap(),
        );
        assert_eq!(
            reg.acquire_durable(
                "src",
                ClaimOp::Rename {
                    transfer_id: TransferId(20),
                    op_id: ren_op,
                    from: p("/src/old"),
                    to: p("/src/dst"),
                    expected_to_node: ren_node,
                    from_dir: None,
                },
            ),
            Err(Blocked)
        );
        assert!(!reg.is_blocked("src", &p("/src/old"), LockKind::Subtree));
        assert_eq!(reg.rename_count(), 0);
        reg.assert_invariants();

        assert!(reg.release_ephemeral(blocker).is_some());
        let ren = reg
            .acquire_durable(
                "src",
                ClaimOp::Rename {
                    transfer_id: TransferId(20),
                    op_id: ren_op,
                    from: p("/src/old"),
                    to: p("/src/dst"),
                    expected_to_node: ren_node,
                    from_dir: None,
                },
            )
            .expect("rename acquires atomically");
        assert_eq!(reg.rename_count(), 1);
        assert!(reg.has_subtree_rename_or_delete("src", &p("/src/old/child")));
        assert!(reg.has_subtree_rename_or_delete("src", &p("/src/dst/child")));
        assert!(!reg.has_subtree_rename_or_delete("src", &p("/src")));
        reg.assert_invariants();
        let released = reg
            .release_durable(ren, ReleaseDisposition::Settled)
            .expect("release rename");
        assert!(released.matches_durable(ren));
        assert_eq!(reg.rename_count(), 0);
        assert!(reg.is_empty());

        // 3. Multi-TransferId Delete + record_delete_dir_retry attachment and fallback.
        let basis = DirCasBasis {
            basis: crate::hash::FileNode::from_bytes([1; 32]),
            mode: 0o040755,
            retried: false,
        };
        let del_sub_op = crate::protocol::OperationId::from_position(
            crate::protocol::JournalPosition::new(1, 0x51).unwrap(),
        );
        let del_root_op = crate::protocol::OperationId::from_position(
            crate::protocol::JournalPosition::new(1, 0x52).unwrap(),
        );
        let mut rem = HashMap::new();
        rem.insert(TransferId(30), (p("/src/d/sub"), del_sub_op, Some(basis.clone())));
        rem.insert(TransferId(31), (p("/src/d"), del_root_op, Some(basis.clone())));
        let _del = reg
            .acquire_durable(
                "src",
                ClaimOp::Delete {
                    root: p("/src/d"),
                    remaining: rem,
                },
            )
            .expect("delete claim");
        assert!(reg.has_subtree_rename_or_delete("src", &p("/src/d/sub/x")));
        assert!(!reg.has_subtree_rename_or_delete("src", &p("/src")));
        reg.assert_invariants();

        let Some(SettledDurable::Delete {
            checkout_id,
            path,
            op_id,
            dir_basis,
        }) = settle_durable(
            &mut reg,
            TransferId(30),
            "src",
            &p("/src/d/sub"),
            &TransferOutcome::Accepted(None),
        )
        else {
            panic!("expected SettledDurable::Delete for 30");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(path, p("/src/d/sub"));
        assert_eq!(op_id, del_sub_op);
        assert_eq!(dir_basis, Some(basis.clone()));
        // Attach retry onto the existing covering /src/d delete claim.
        let retry_basis = DirCasBasis {
            retried: true,
            ..basis.clone()
        };
        reg.record_delete_dir_retry(
            TransferId(32),
            "src",
            p("/src/d/sub"),
            del_sub_op,
            retry_basis.clone(),
        );
        reg.assert_invariants();
        let Some(SettledDurable::Delete {
            checkout_id,
            path,
            op_id,
            dir_basis,
        }) = settle_durable(
            &mut reg,
            TransferId(31),
            "src",
            &p("/src/d"),
            &TransferOutcome::Accepted(None),
        )
        else {
            panic!("expected SettledDurable::Delete for 31");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(path, p("/src/d"));
        assert_eq!(op_id, del_root_op);
        assert_eq!(dir_basis, Some(basis.clone()));
        // Still locked while TransferId(32) remains!
        assert!(reg.is_blocked("src", &p("/src/d/other"), LockKind::Point));
        let Some(SettledDurable::Delete {
            checkout_id,
            path,
            op_id,
            dir_basis,
        }) = settle_durable(
            &mut reg,
            TransferId(32),
            "src",
            &p("/src/d/sub"),
            &TransferOutcome::Accepted(None),
        )
        else {
            panic!("expected SettledDurable::Delete for 32");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(path, p("/src/d/sub"));
        assert_eq!(op_id, del_sub_op);
        assert_eq!(dir_basis, Some(retry_basis.clone()));
        assert!(reg.is_empty());

        // Retry with no covering delete claim creates a fresh Delete claim on that path.
        reg.record_delete_dir_retry(
            TransferId(33),
            "src",
            p("/src/d"),
            del_root_op,
            retry_basis.clone(),
        );
        assert!(reg.has_subtree_rename_or_delete("src", &p("/src/d/child")));
        let Some(SettledDurable::Delete {
            checkout_id,
            path,
            op_id,
            dir_basis,
        }) = settle_durable(
            &mut reg,
            TransferId(33),
            "src",
            &p("/src/d"),
            &TransferOutcome::Accepted(None),
        )
        else {
            panic!("expected SettledDurable::Delete for 33");
        };
        assert_eq!(checkout_id, "src");
        assert_eq!(path, p("/src/d"));
        assert_eq!(op_id, del_root_op);
        assert_eq!(dir_basis, Some(retry_basis));
        assert!(reg.is_empty());

        // 4. Authoritative Inbound (Transfer + Pull) and Recovery coexist with outbound,
        //    survive clear_outbound_under, and maintain exact secondary-index bijections.
        let out_ann = reg.register_announce(
            None,
            TransferId(40),
            "src",
            p("/src/f.txt"),
            EntryKind::File,
            ContentHash::ZERO,
            FileNode::from_bytes([0x40; 32]),
        );
        let meta_f = FileMetadata::file(4, 1_700_000_000_000, 0o100644, meta::hash_bytes(b"body"));
        let in_xfer = reg.track_inbound_transfer(
            TransferId(41),
            "src",
            p("/src/f.txt"),
            meta_f.clone(),
            SidecarPolicy::AlwaysIfDiffers,
        );
        assert!(reg.insert_inbound_pull("src", p("/src/f.txt")).is_some());
        // Duplicate pull on the exact same path is a no-op.
        assert!(reg.insert_inbound_pull("src", p("/src/f.txt")).is_none());
        assert_eq!(reg.pending_pull_count(), 1);
        assert_eq!(reg.pending_inbound_count(), 1);
        assert!(reg.has_inbound_for_checkout("src"));

        let ep = EpochId::from_bytes([0x55; 16]);
        let rec1_node = FileNode::from_bytes([0x42; 32]);
        let _rec1 = reg.record_recovery_push(TransferId(42), "src", ep, p("/src/r1.txt"), rec1_node);
        let _rec2 = reg.record_recovery_delete(TransferId(43), "src", ep, p("/src/r2.txt"));
        assert!(reg.has_pending_recovery("src"));
        assert_eq!(reg.pending_recovery_count("src"), 2);
        // Recovery ops carry no path locks and do not block unrelated paths.
        assert!(!reg.is_blocked("src", &p("/src/r1.txt"), LockKind::Subtree));

        assert!(!reg.has_subtree_rename_or_delete("src", &p("/src/f.txt")));
        assert_eq!(
            reg.acquire_ephemeral(
                "src",
                ClaimOp::Hashing {
                    path: p("/src/f.txt"),
                },
            ),
            Err(Blocked)
        );
        assert_eq!(
            reg.prepare_inbound_bulk(&BulkHeader {
                transfer_id: TransferId(41),
                checkout_id: "src".into(),
                path: p("/src/f.txt"),
                want_hash: meta_f.content_hash(),
                encoding: BulkEncoding::Whole,
                size: 4,
            }),
            Some(EntryKind::File)
        );
        reg.assert_invariants();

        // clear_outbound_under drops outbound Announce but keeps Inbound and Recovery ops.
        reg.clear_outbound_under("src", &p("/src"));
        assert!(reg.release_ephemeral(out_ann).is_none());
        assert!(reg.is_blocked("src", &p("/src/f.txt"), LockKind::Point));
        assert_eq!(reg.pending_recovery_count("src"), 2);
        reg.assert_invariants();

        // InboundTransfer ignores Accepted/Rejected and settles on Failed.
        assert!(
            settle_ephemeral(
                &mut reg,
                TransferId(41),
                "src",
                &p("/src/f.txt"),
                &TransferOutcome::Accepted(None),
            )
            .is_none()
        );
        assert!(matches!(
            settle_ephemeral(
                &mut reg,
                TransferId(41),
                "src",
                &p("/src/f.txt"),
                &TransferOutcome::Failed(TransferFailure::MissingHash),
            ),
            Some(SettledEphemeral::Inbound {
                checkout_id,
                path,
            }) if checkout_id == "src" && path == p("/src/f.txt")
        ));
        assert!(reg.release_ephemeral(in_xfer).is_none());
        assert_eq!(reg.pending_inbound_count(), 0);
        assert!(reg.is_blocked("src", &p("/src/f.txt"), LockKind::Point));

        // Removing pull unlocks /src/f.txt completely.
        assert!(reg.remove_inbound_pull("src", &p("/src/f.txt")));
        assert!(!reg.remove_inbound_pull("src", &p("/src/f.txt")));
        assert_eq!(reg.pending_pull_count(), 0);
        assert!(!reg.has_inbound_for_checkout("src"));
        assert!(!reg.is_blocked("src", &p("/src/f.txt"), LockKind::Point));
        reg.assert_invariants();

        // Settle one recovery op and clear the rest.
        assert!(matches!(
            settle_ephemeral(
                &mut reg,
                TransferId(42),
                "src",
                &p("/src/r1.txt"),
                &TransferOutcome::Accepted(Some(rec1_node)),
            ),
            Some(SettledEphemeral::RecoveryPush {
                checkout_id,
                epoch_id,
                path,
            }) if checkout_id == "src" && epoch_id == ep && path == p("/src/r1.txt")
        ));
        assert_eq!(reg.pending_recovery_count("src"), 1);
        reg.clear_recovery("src");
        assert!(!reg.has_pending_recovery("src"));
        assert!(reg.is_empty());
        reg.assert_invariants();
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

        let store = crate::storage::RedbStorage::in_memory().unwrap();
        let src_ck = CheckoutId::new("src");
        let bak_ck = CheckoutId::new("bak");
        let src_policy = VerificationPolicy::for_root(p("/src"));
        let mut partial_scopes = VerificationScopes::default();
        partial_scopes.add_subtree(p("/src/a"));
        let partial_receipt = partial_scopes
            .persist_for_checkout(&store, &src_ck, src_policy.clone())
            .unwrap();
        let mut full_scopes = VerificationScopes::default();
        full_scopes.add_subtree(p("/src/a"));
        full_scopes.add_subtree(p("/src/b"));
        full_scopes.add_subtree(p("/src/c"));
        full_scopes.add_subtree(p("/src/d"));
        let full_receipt = full_scopes
            .persist_for_checkout(&store, &src_ck, src_policy)
            .unwrap();

        let mut h1 = RenameHint::new("src", p("/src/a"), p("/src/b"));
        assert!(!h1.is_persisted());
        // Partial receipt (only `from`) or wrong checkout must NOT mark hint persisted.
        h1.apply_receipt(&partial_receipt, &src_ck);
        assert!(!h1.is_persisted());
        h1.apply_receipt(&full_receipt, &bak_ck);
        assert!(!h1.is_persisted());
        h1.apply_receipt(&full_receipt, &src_ck);
        assert!(h1.is_persisted());

        let mut h2 = RenameHint::new("src", p("/src/c"), p("/src/d"));
        h2.apply_receipt(&full_receipt, &src_ck);
        assert!(h2.is_persisted());

        let h3 = RenameHint::new("bak", p("/src/a"), p("/src/b"));
        assert!(!h3.is_persisted());

        queue.push_back(h1.clone());
        // Duplicate back push is ignored and must not double-count in trie,
        // while an unpersisted duplicate clears persisted on the existing back entry.
        queue.push_back(RenameHint::new("src", p("/src/a"), p("/src/b")));
        assert_eq!(queue.hints.len(), 1);
        assert!(!queue.hints.back().unwrap().is_persisted());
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

            let mut state = OperationRegistry::new();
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
            let node = FileNode::from_bytes([0x77; 32]);
            for (idx, (claim_id, ck, path)) in staged.into_iter().enumerate() {
                let tid = TransferId((idx + 1) as u64);
                state.register_announce(
                    Some(claim_id),
                    tid,
                    &ck,
                    path.clone(),
                    EntryKind::File,
                    ContentHash::ZERO,
                    node,
                );
                transfer_ids.push((tid, path));
            }

            for (locked, free) in paths.iter().zip(probes.iter()) {
                assert!(state.is_blocked("src", locked, LockKind::Point));
                assert!(!state.is_blocked("src", free, LockKind::Subtree));
                assert!(!state.has_subtree_rename_or_delete("src", locked));
            }

            for (tid, path) in transfer_ids {
                assert!(matches!(
                    settle_ephemeral(&mut state, tid, "src", &path, &TransferOutcome::Accepted(Some(node))),
                    Some(SettledEphemeral::Announce { .. })
                ));
            }

            let elapsed = start.elapsed();
            assert!(state.is_empty());
            state.assert_invariants();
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
