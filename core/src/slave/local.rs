use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::crawl::{RescanEntry, RescanWalk};
use crate::hash::{FileNode, SubtreeRoot};
use crate::hashing::{HashDone, HashKey, HashNeed, HashPlan, VerifiedHash};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata};
use crate::path::{CanonicalPath, PathScopes, strip_central};
use crate::protocol::ProtocolMessage;
use crate::recovery::EpochId;
use crate::storage::{
    CheckoutId, DurableDeleteBasis, DurableOutboundOp, PendingDelete, PendingDeleteSpec,
    PendingRename, PendingRenameSpec, VerificationBatch, VerificationPolicy, VerificationScopes,
};
use crate::watch::LocalEvent;

use super::operations::{
    ClaimHandle, ClaimOp, DirCasBasis, DurableClaimId, EphemeralClaimId, LockKind,
};
use super::outbound::{
    Admission, AdmissionPolicy, AdmitInspected, DeletePermit, DirtyMode, OutboundIntent,
    PersistedCoverage, RenameHint, StageTarget,
};
use super::recovery::OutboundMode;
use super::{Slave, SlaveError, StagedAnnounce, is_reserved};

/// Deferred local `redb` index mutation queued inside a [`PlannedBatch`].
///
/// Local `Rename` and `Delete` planning acquires provisional `Subtree` claims
/// in `OperationRegistry` immediately (preventing any subsequent entry in the
/// same batch from conflicting), while deferring `redb` mutations until
/// [`Slave::publish_planned_batch`] commits all deferred ops and finished
/// rescans inside ONE atomic `redb` write transaction after all fallible
/// filesystem inspection completes. Dropping an unpublished [`PlannedBatch`]
/// on error leaves `redb` completely unmutated.
pub(super) enum DeferredIndexOp {
    Rename {
        checkout_id: String,
        ck: CheckoutId,
        from: CanonicalPath,
        to: CanonicalPath,
        found: FileMetadata,
        from_present: bool,
        rename_spec: Option<Box<PendingRenameSpec>>,
        provisional_claims: Vec<EphemeralClaimId>,
    },
    Delete {
        checkout_id: String,
        ck: CheckoutId,
        path: CanonicalPath,
        clear_unverified_only: bool,
        durable_specs: Vec<PendingDeleteSpec>,
        existing_deletes: Vec<PendingDelete>,
        provisional_claim: Option<EphemeralClaimId>,
    },
    CertifySubtree {
        checkout_id: String,
        ck: CheckoutId,
        path: CanonicalPath,
        central: CanonicalPath,
        is_dir: bool,
        is_file: bool,
    },
}

/// Queue of deferred local `redb` index mutations paired with a per-checkout
/// [`PathScopes`] index for O(depth) deferred-delete coverage checks.
#[derive(Default)]
pub(super) struct DeferredIndexQueue {
    ops: VecDeque<DeferredIndexOp>,
    delete_scopes: HashMap<String, PathScopes>,
}

impl DeferredIndexQueue {
    #[allow(dead_code)]
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn push(&mut self, op: DeferredIndexOp) {
        if let DeferredIndexOp::Delete {
            checkout_id,
            path,
            clear_unverified_only: false,
            ..
        } = &op
        {
            self.delete_scopes
                .entry(checkout_id.clone())
                .or_default()
                .add_subtree(path.clone());
        }
        self.ops.push_back(op);
    }

    pub(super) fn has_delete_cover(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.delete_scopes
            .get(checkout_id)
            .is_some_and(|scopes| scopes.covers_entry(path))
    }

    pub(super) fn has_structural_cover(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        if self.has_delete_cover(checkout_id, path) {
            return true;
        }
        self.ops.iter().any(|op| match op {
            DeferredIndexOp::Rename {
                checkout_id: cid,
                from,
                to,
                ..
            } => cid == checkout_id && (from.covers(path) || to.covers(path)),
            _ => false,
        })
    }

    pub(super) fn extend(&mut self, other: Self) {
        self.ops.extend(other.ops);
        for (checkout_id, scopes) in other.delete_scopes {
            self.delete_scopes
                .entry(checkout_id)
                .or_default()
                .merge(&scopes);
        }
    }

    pub(super) fn take_all(&mut self) -> VecDeque<DeferredIndexOp> {
        self.delete_scopes.clear();
        std::mem::take(&mut self.ops)
    }

    pub(super) fn iter(&self) -> std::collections::vec_deque::Iter<'_, DeferredIndexOp> {
        self.ops.iter()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    #[allow(dead_code)]
    pub(super) fn len(&self) -> usize {
        self.ops.len()
    }
}

/// Owned transaction for a `Slave` planning step.
///
/// Every provisional `ClaimId` registered in `OperationRegistry` (`Hashing`,
/// `Announce`, `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`,
/// `InboundPull`) is recorded in `claims`, every deferred local `Delete` /
/// `Rename` index mutation is queued in `deferred_index`, and every completed
/// [`RescanWalk`] is buffered in `finished_rescans`. Calling
/// [`Slave::publish_planned_batch`] commits all deferred index ops and finished
/// rescans inside a single atomic `redb` write transaction, emits any root and
/// convergence reports, and hands the completed `HashPlan` to the caller; any
/// error path MUST call [`Slave::rollback_planned_batch`] to release every
/// provisional claim, drop uncommitted deferred index ops, re-queue rolled-back
/// rescans, and preserve durable verification obligations.
#[derive(Default)]
pub(super) struct PlannedBatch {
    pub(super) plan: HashPlan,
    pub(super) claims: Vec<ClaimHandle>,
    pub(super) deferred_index: DeferredIndexQueue,
    pub(super) finished_rescans: Vec<RescanWalk>,
    pub(super) check_convergence: bool,
}

impl PlannedBatch {
    pub(super) fn push_ephemeral_claim(&mut self, claim_id: EphemeralClaimId) {
        self.claims.push(ClaimHandle::Ephemeral(claim_id));
    }

    pub(super) fn push_durable_claim(&mut self, claim_id: DurableClaimId) {
        self.claims.push(ClaimHandle::Durable(claim_id));
    }

    pub(super) fn push_claim_handle(&mut self, handle: ClaimHandle) {
        self.claims.push(handle);
    }

    pub(super) fn push_deferred_index(&mut self, op: DeferredIndexOp) {
        self.deferred_index.push(op);
    }

    pub(super) fn has_deferred_delete_cover(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        self.deferred_index.has_delete_cover(checkout_id, path)
    }

    pub(super) fn extend_from(&mut self, other: Self) {
        self.plan.append(other.plan);
        self.claims.extend(other.claims);
        self.deferred_index.extend(other.deferred_index);
        self.finished_rescans.extend(other.finished_rescans);
        self.check_convergence |= other.check_convergence;
    }

    fn publish(self) -> HashPlan {
        debug_assert!(
            self.deferred_index.is_empty(),
            "deferred index ops must be committed before PlannedBatch::publish"
        );
        debug_assert!(
            self.finished_rescans.is_empty(),
            "finished rescans must be committed before PlannedBatch::publish"
        );
        self.plan
    }
}

pub(super) fn build_pending_delete_spec(
    path: CanonicalPath,
    meta: &FileMetadata,
    last_synced: Option<FileNode>,
) -> PendingDeleteSpec {
    let basis_node = last_synced.unwrap_or_else(|| file_node(meta));
    let basis = if meta.is_dir() {
        DurableDeleteBasis::Directory {
            basis: basis_node,
            mode: meta.mode(),
            retried: false,
        }
    } else {
        DurableDeleteBasis::Leaf(basis_node)
    };
    PendingDeleteSpec::new(path, basis)
}

pub(super) fn sort_pending_delete_specs_deepest_first(entries: &mut Vec<PendingDeleteSpec>) {
    entries.sort_by(|a, b| {
        b.path()
            .depth()
            .cmp(&a.path().depth())
            .then_with(|| a.path().cmp(b.path()))
    });
    entries.dedup_by(|a, b| a.path() == b.path());
}

pub(super) fn sort_pending_deletes_deepest_first(entries: &mut Vec<PendingDelete>) {
    entries.sort_by(|a, b| {
        b.path()
            .depth()
            .cmp(&a.path().depth())
            .then_with(|| a.path().cmp(b.path()))
    });
    entries.dedup_by(|a, b| a.path() == b.path());
}

pub(super) fn delete_basis_parts(basis: DurableDeleteBasis) -> (FileNode, Option<DirCasBasis>) {
    match basis {
        DurableDeleteBasis::Leaf(node) => (node, None),
        DurableDeleteBasis::Directory {
            basis,
            mode,
            retried,
        } => (
            basis,
            Some(DirCasBasis {
                basis,
                mode,
                retried,
            }),
        ),
    }
}

fn pending_rename_dest_scopes(entries: &[(CanonicalPath, DurableOutboundOp)]) -> PathScopes {
    let mut scopes = PathScopes::default();
    for (_, op) in entries {
        if let DurableOutboundOp::Rename(pending) = op {
            match pending {
                PendingRename::Subtree(_) => scopes.add_subtree(pending.to().clone()),
                PendingRename::Leaf(_) => scopes.add_entry(pending.to().clone()),
            }
        }
    }
    scopes
}

fn pending_outbound_source_scopes(entries: &[(CanonicalPath, DurableOutboundOp)]) -> PathScopes {
    let mut scopes = PathScopes::default();
    for (_, op) in entries {
        match op {
            DurableOutboundOp::Delete(pending) => scopes.add_subtree(pending.path().clone()),
            DurableOutboundOp::Rename(pending) => scopes.add_subtree(pending.from().clone()),
        }
    }
    scopes
}

impl Slave {
    pub fn take_hash_jobs(&mut self) -> Vec<HashNeed> {
        std::mem::take(&mut self.pending_hash)
    }

    pub fn drain_hashes(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let jobs = self.take_hash_jobs();
        let mut outer = PlannedBatch::default();
        if let Err(err) = self.drain_hash_jobs_into(jobs, &mut outer) {
            self.rollback_planned_batch(outer);
            return Err(err);
        }
        let plan = self.publish_planned_batch(outer)?;
        self.pending_hash.extend(plan.hash);
        Ok(plan.send)
    }

    pub fn start_hashed(&mut self, key: &HashKey) {
        self.hashing.remove(key);
    }

    pub fn plan_local(
        &mut self,
        checkout_id: &str,
        event: LocalEvent,
    ) -> Result<HashPlan, SlaveError> {
        self.plan_local_batch(checkout_id, std::iter::once(event))
    }

    pub fn note_local(
        &mut self,
        checkout_id: &str,
        event: LocalEvent,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        self.note_local_batch(checkout_id, std::iter::once(event))
    }

    pub fn commit_hashed(&mut self, done: HashDone) -> Result<Vec<ProtocolMessage>, SlaveError> {
        self.commit_hashed_batch([done])
    }

    pub fn commit_hashed_batch(
        &mut self,
        dones: impl IntoIterator<Item = HashDone>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut batch = PlannedBatch::default();
        if let Err(err) = self.commit_hashed_batch_into(dones, &mut batch) {
            self.rollback_planned_batch(batch);
            return Err(err);
        }
        let plan = self.publish_planned_batch(batch)?;
        self.pending_hash.extend(plan.hash);
        Ok(plan.send)
    }

    pub(super) fn commit_hashed_batch_into(
        &mut self,
        dones: impl IntoIterator<Item = HashDone>,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        let mut staged = Vec::new();
        let mut staged_paths: HashMap<(String, CanonicalPath), FileMetadata> = HashMap::new();
        let mut dirs_to_scan: Vec<(String, CanonicalPath)> = Vec::new();
        let mut dirs_to_scan_seen: HashSet<(String, CanonicalPath)> = HashSet::new();
        let mut unverified = VerificationBatch::default();
        let mut dones = dones.into_iter();
        let mut current_in_progress: Option<(String, CanonicalPath)> = None;
        let mut staged_committed = false;
        let res = (|| -> Result<(), SlaveError> {
            for done in &mut dones {
                if done.generation != 0 {
                    if self.active_hash_gen.get(&done.key) != Some(&done.generation) {
                        continue;
                    }
                    self.active_hash_gen.remove(&done.key);
                }
                self.hashing.remove(&done.key);
                let HashKey::Checkout { id, path } = &done.key else {
                    continue;
                };
                let id = id.clone();
                let path = path.clone();
                self.outbound.release_hashing(&id, &path);
                self.crawl.clear_awaiting_hash(&id, &path);
                let Some(ck_id) = self.checkouts.get(&id).map(|ck| ck.id.clone()) else {
                    self.finish_rescan_hash(&id, &path, None);
                    continue;
                };
                current_in_progress = Some((id.clone(), path.clone()));
                let key = (id.clone(), path.clone());
                let fs = self.checkout_fs(&id)?;
                fs.check_path(&path)?;
                let verified = done.verify_at(fs, &path);
                match verified {
                    VerifiedHash::Rediscover => {
                        self.finish_rescan_hash(&id, &path, None);
                        self.outbound
                            .mark_dirty(&id, path, DirtyMode::FORCED_SUBTREE);
                    }
                    VerifiedHash::Unresolved { io_error } => {
                        self.finish_rescan_hash(&id, &path, None);
                        unverified.mark(ck_id, path.clone());
                        if let Some(kind) = io_error {
                            log::warn!("hash {}: {kind}", path.as_str());
                        }
                    }
                    VerifiedHash::Present(found) => {
                        if let Some(already) = staged_paths.get(&key) {
                            self.finish_rescan_hash(&id, &path, None);
                            if already != &found {
                                self.outbound
                                    .mark_dirty(&id, path, DirtyMode::FORCED_SUBTREE);
                            } else if found.is_dir() && dirs_to_scan_seen.insert(key) {
                                dirs_to_scan.push((id, path));
                            }
                            current_in_progress = None;
                            continue;
                        }
                        let intent = if found.is_dir() {
                            OutboundIntent::AnnounceDir(&path)
                        } else {
                            OutboundIntent::AnnounceEntry(&path)
                        };
                        if self.admit_outbound_intent_into(&id, &ck_id, intent, batch)?
                            == Admission::Blocked
                        {
                            if found.is_file() {
                                unverified.mark(ck_id, path.clone());
                            }
                            self.outbound
                                .mark_dirty(&id, path.clone(), DirtyMode::FORCED_SUBTREE);
                            self.finish_rescan_hash(&id, &path, None);
                            current_in_progress = None;
                            continue;
                        }
                        let is_dir = found.is_dir();
                        let current = self.meta(&id, &path)?;
                        if current.as_ref() != done.previous.as_ref() {
                            if current.as_ref() == Some(&found) {
                                unverified.clear_for_meta(ck_id, path.clone(), is_dir);
                                self.finish_rescan_hash(&id, &path, Some((found, current)));
                                if is_dir && dirs_to_scan_seen.insert(key) {
                                    dirs_to_scan.push((id, path));
                                }
                                current_in_progress = None;
                                continue;
                            }
                            self.finish_rescan_hash(&id, &path, None);
                            self.outbound
                                .mark_dirty(&id, path, DirtyMode::FORCED_SUBTREE);
                            current_in_progress = None;
                            continue;
                        }
                        let staged_row = self.stage_announce(&id, path.clone(), found.clone())?;
                        let expected = match &staged_row {
                            Some(row) if row.update_index => Some(found.clone()),
                            _ => current,
                        };
                        if staged_row.is_none() {
                            unverified.clear_for_meta(ck_id, path.clone(), is_dir);
                        }
                        self.finish_rescan_hash(&id, &path, Some((found.clone(), expected)));
                        if let Some(mut row) = staged_row {
                            let claim_id = self
                                .outbound
                                .acquire_staged(&id, row.path.clone(), row.found.kind())
                                .expect("hashed path already checked unblocked");
                            row.claim_id = Some(claim_id);
                            staged_paths.insert(key.clone(), found);
                            staged.push(row);
                        }
                        if is_dir && dirs_to_scan_seen.insert(key) {
                            dirs_to_scan.push((id, path));
                        }
                    }
                    VerifiedHash::Absent | VerifiedHash::Obstructed(_) => {
                        if let VerifiedHash::Obstructed(obstructing_ancestor) = verified {
                            if let Some(central) =
                                self.checkouts.get(&id).map(|ck| ck.central.clone())
                            {
                                if obstructing_ancestor != path
                                    && central.covers(&obstructing_ancestor)
                                    && !is_reserved(&central, &obstructing_ancestor)
                                {
                                    self.outbound.mark_dirty(
                                        &id,
                                        obstructing_ancestor,
                                        DirtyMode::FORCED_SUBTREE,
                                    );
                                }
                            }
                        }
                        if staged_paths.contains_key(&key) {
                            self.finish_rescan_hash(&id, &path, None);
                            self.outbound
                                .mark_dirty(&id, path, DirtyMode::FORCED_SUBTREE);
                            current_in_progress = None;
                            continue;
                        }
                        let Some(delete_permit) =
                            self.admit_delete_into(&id, &ck_id, &path, batch)?
                        else {
                            self.outbound
                                .mark_dirty(&id, path.clone(), DirtyMode::FORCED_SUBTREE);
                            self.finish_rescan_hash(&id, &path, None);
                            current_in_progress = None;
                            continue;
                        };
                        self.finish_rescan_hash(&id, &path, None);
                        let current = self.meta(&id, &path)?;
                        if current.as_ref() == done.previous.as_ref() {
                            let should_clear = self.note_removed_into(delete_permit, batch)?;
                            if should_clear {
                                unverified.clear_prefix(ck_id, path);
                            }
                        } else {
                            self.outbound
                                .mark_dirty(&id, path, DirtyMode::FORCED_SUBTREE);
                        }
                    }
                }
                current_in_progress = None;
            }
            unverified
                .commit_marks(&self.store)
                .map_err(SlaveError::index)?;
            self.commit_staged(std::mem::take(&mut staged), batch)?;
            staged_committed = true;
            unverified
                .commit_clears(&self.store)
                .map_err(SlaveError::index)?;
            for (id, dir) in dirs_to_scan {
                self.mark_existing_children_dirty(&id, &dir, DirtyMode::FORCED_SUBTREE)?;
            }
            self.pump_outbound_batch_into(None, batch)?;
            batch.check_convergence = true;
            Ok(())
        })();
        if !staged.is_empty() {
            self.release_staged(staged);
        }
        if let Err(err) = res {
            if !staged_committed {
                for (id, path) in staged_paths.into_keys() {
                    self.finish_rescan_hash(&id, &path, None);
                    if let Some(ck) = self
                        .checkouts
                        .get(&id)
                        .filter(|ck| ck.central.covers(&path))
                    {
                        unverified.mark(ck.id.clone(), path);
                    }
                }
            }
            if let Some((id, path)) = current_in_progress {
                self.finish_rescan_hash(&id, &path, None);
                if let Some(ck) = self
                    .checkouts
                    .get(&id)
                    .filter(|ck| ck.central.covers(&path))
                {
                    unverified.mark(ck.id.clone(), path);
                }
            }
            for done in dones {
                if done.generation != 0 {
                    if self.active_hash_gen.get(&done.key) != Some(&done.generation) {
                        continue;
                    }
                    self.active_hash_gen.remove(&done.key);
                }
                self.hashing.remove(&done.key);
                if let HashKey::Checkout { id, path } = done.key {
                    self.outbound.release_hashing(&id, &path);
                    self.crawl.clear_awaiting_hash(&id, &path);
                    self.finish_rescan_hash(&id, &path, None);
                    if let Some(ck) = self
                        .checkouts
                        .get(&id)
                        .filter(|ck| ck.central.covers(&path))
                    {
                        unverified.mark(ck.id.clone(), path);
                    }
                }
            }
            if let Err(mark_err) = unverified.commit_marks(&self.store) {
                log::warn!("persist unresolved hashes on batch error cleanup: {mark_err}");
            }
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn drain_planned_batch(
        &mut self,
        mut outer: PlannedBatch,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut jobs = self.take_hash_jobs();
        jobs.extend(std::mem::take(&mut outer.plan.hash));
        if let Err(err) = self.drain_hash_jobs_into(jobs, &mut outer) {
            self.rollback_planned_batch(outer);
            return Err(err);
        }
        let plan = self.publish_planned_batch(outer)?;
        self.pending_hash.extend(plan.hash);
        for msg in &plan.send {
            self.status.outbound(None, msg);
        }
        Ok(plan.send)
    }

    pub(super) fn drain_hash_jobs_into(
        &mut self,
        mut jobs: Vec<HashNeed>,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        while !jobs.is_empty() {
            let dones: Vec<_> = jobs
                .into_iter()
                .map(|need| {
                    self.start_hashed(&need.key);
                    need.run()
                })
                .collect();
            self.commit_hashed_batch_into(dones, batch)?;
            jobs = self.take_hash_jobs();
            jobs.extend(std::mem::take(&mut batch.plan.hash));
        }
        Ok(())
    }

    fn collect_missing_ancestors_for_batch(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        deferred: &DeferredIndexQueue,
    ) -> Result<Vec<(CanonicalPath, FileMetadata)>, SlaveError> {
        let mut ancestors: Vec<CanonicalPath> = path.ancestors().collect();
        ancestors.reverse();
        let (ck, local, central) = self.checkout_info(checkout_id)?;
        let mut missing: Vec<(CanonicalPath, FileMetadata)> = Vec::new();
        for dir in ancestors {
            if !central.covers(&dir) {
                continue;
            }
            if !deferred.has_delete_cover(checkout_id, &dir)
                && self
                    .store
                    .get_meta(&ck, &dir)
                    .map_err(SlaveError::index)?
                    .is_some()
            {
                continue;
            }
            let relative = strip_central(&central, &dir)?;
            let host = crate::path::confine_host(&local, &relative)?;
            let Some(found) = meta::collect_dir_metadata(&host).map_err(SlaveError::io(&host))?
            else {
                continue;
            };
            missing.push((dir, found.into_file_metadata()));
        }
        Ok(missing)
    }

    pub(super) fn publish_planned_batch(
        &mut self,
        mut batch: PlannedBatch,
    ) -> Result<HashPlan, SlaveError> {
        if batch.deferred_index.is_empty() && batch.finished_rescans.is_empty() {
            if batch.check_convergence {
                match self.maybe_emit_convergence_reports() {
                    Ok(reports) => batch.plan.send.extend(reports),
                    Err(err) => {
                        self.rollback_planned_batch(batch);
                        return Err(err);
                    }
                }
            }
            return Ok(batch.publish());
        }

        struct PreparedRename {
            central: CanonicalPath,
            missing_ancestors: Vec<(CanonicalPath, FileMetadata)>,
        }
        struct PreparedRescan {
            absent_paths: HashSet<CanonicalPath>,
            absent_unverified: Vec<CanonicalPath>,
            emit_root_report: bool,
        }
        struct PreparedPublish {
            renames: Vec<PreparedRename>,
            rescans: Vec<PreparedRescan>,
            convergence_targets: Vec<(String, CheckoutId, CanonicalPath, EpochId)>,
        }
        struct RescanMutations {
            checkout_id: String,
            entries: Vec<(CanonicalPath, Option<bool>)>,
        }
        enum PersistedOutbound {
            Deletes {
                checkout_id: String,
                deletes: Vec<PendingDelete>,
                provisional_claim: Option<EphemeralClaimId>,
            },
            Rename {
                checkout_id: String,
                rename: Box<PendingRename>,
                provisional_claims: Vec<EphemeralClaimId>,
            },
        }
        struct CommittedOutcome {
            persisted_outbound: Vec<PersistedOutbound>,
            rename_indexed_ancestors: Vec<(String, Vec<(CanonicalPath, bool)>)>,
            rescan_mutations: Vec<RescanMutations>,
            deferred_rescan_dirty: Vec<(String, CanonicalPath)>,
            root_reports: Vec<ProtocolMessage>,
            convergence_readings: Vec<(String, CanonicalPath, EpochId, Option<SubtreeRoot>)>,
        }

        // Phase 1: Fallible pre-transaction reads (disk + read-only DB).
        // `batch` is only borrowed here so any error rolls back EVERY claim,
        // deferred index op, and finished rescan intact.
        let prep_res = (|| -> Result<PreparedPublish, SlaveError> {
            let mut prepared_renames = Vec::new();
            for op in batch.deferred_index.iter() {
                if let DeferredIndexOp::Rename {
                    checkout_id, to, ..
                } = op
                {
                    let (_, central) = self.checkout_id_central(checkout_id)?;
                    let missing_ancestors = self.collect_missing_ancestors_for_batch(
                        checkout_id,
                        to,
                        &batch.deferred_index,
                    )?;
                    prepared_renames.push(PreparedRename {
                        central,
                        missing_ancestors,
                    });
                }
            }

            let mut prepared_rescans = Vec::with_capacity(batch.finished_rescans.len());
            let mut extra_publishing: HashSet<&str> = HashSet::new();
            for walk in &batch.finished_rescans {
                extra_publishing.insert(walk.checkout_id.as_str());
                let ck_live = self.checkout(&walk.checkout_id)?;
                if !walk.root_handle.same_root(&ck_live.root_handle) {
                    return Err(SlaveError::Io {
                        path: ck_live.local.clone(),
                        source: std::io::Error::other(
                            "finished rescan root handle detached from checkout",
                        ),
                    });
                }
                ck_live
                    .root_handle
                    .verify_live_root()
                    .map_err(SlaveError::io(&ck_live.local))?;
                let walk_fs = meta::RootedFs::from_handle(&walk.root_handle, &walk.central);
                let pending_rename_dests = pending_rename_dest_scopes(
                    &self
                        .store
                        .list_pending_outbound(&walk.ck)
                        .map_err(SlaveError::index)?,
                );
                let indexed_paths = self
                    .store
                    .range_meta(&walk.ck, &walk.central)
                    .map_err(SlaveError::index)?;
                let mut absent_paths = HashSet::new();
                for (path, _) in &indexed_paths {
                    if walk.found.contains_key(path)
                        || self
                            .outbound
                            .has_subtree_rename_or_delete(&walk.checkout_id, path)
                        || batch
                            .deferred_index
                            .has_structural_cover(&walk.checkout_id, path)
                        || pending_rename_dests.covers_entry(path)
                    {
                        continue;
                    }
                    if walk_fs.probe_presence(path)? == meta::PathPresence::Gone {
                        absent_paths.insert(path.clone());
                    }
                }
                let unverified = self
                    .store
                    .range_unverified_hashes(&walk.ck, &walk.central)
                    .map_err(SlaveError::index)?;
                let mut absent_unverified = Vec::new();
                for path in unverified {
                    if walk.found.contains_key(&path)
                        || self
                            .outbound
                            .is_blocked(&walk.checkout_id, &path, LockKind::Subtree)
                        || batch
                            .deferred_index
                            .has_structural_cover(&walk.checkout_id, &path)
                        || pending_rename_dests.covers_entry(&path)
                    {
                        continue;
                    }
                    if absent_paths.contains(&path) {
                        absent_unverified.push(path);
                        continue;
                    }
                    if matches!(walk_fs.probe_presence(&path), Ok(meta::PathPresence::Gone)) {
                        absent_unverified.push(path);
                    }
                }
                let emit_root_report = !self.is_central_covered_by_recovery(&walk.checkout_id);
                prepared_rescans.push(PreparedRescan {
                    absent_paths,
                    absent_unverified,
                    emit_root_report,
                });
            }

            if !batch.finished_rescans.is_empty() {
                self.store
                    .repair_legacy_meta_if_seen()
                    .map_err(SlaveError::index)?;
            }

            let convergence_targets =
                if batch.check_convergence || !batch.finished_rescans.is_empty() {
                    self.convergence_targets(&extra_publishing)?
                } else {
                    Vec::new()
                };
            Ok(PreparedPublish {
                renames: prepared_renames,
                rescans: prepared_rescans,
                convergence_targets,
            })
        })();

        let PreparedPublish {
            renames: prepared_renames,
            rescans: prepared_rescans,
            convergence_targets,
        } = match prep_res {
            Ok(prep) => prep,
            Err(err) => {
                self.rollback_planned_batch(batch);
                return Err(err);
            }
        };

        // Phase 2: Commit ALL deferred index mutations, finished rescans,
        // `PENDING_OUTBOUND` rows (with inseparable monotonic sequence
        // allocation), and post-rename `VerificationPolicy` certifications
        // inside ONE single ACID `write_batch_with_receipts` transaction, and
        // read post-commit root/convergence hashes inside the same transaction
        // so nothing after `txn.commit()?` can fail.
        let ops: Vec<&DeferredIndexOp> = batch.deferred_index.iter().collect();
        let tx_res = self.store.write_batch_with_receipts(|tx| {
            let mut persisted_outbound: Vec<PersistedOutbound> = Vec::new();
            let mut rename_indexed_ancestors: Vec<(String, Vec<(CanonicalPath, bool)>)> =
                Vec::new();
            let mut rescan_mutations: Vec<RescanMutations> =
                Vec::with_capacity(batch.finished_rescans.len());
            let mut deferred_rescan_dirty: Vec<(String, CanonicalPath)> = Vec::new();
            let mut root_reports: Vec<ProtocolMessage> =
                Vec::with_capacity(batch.finished_rescans.len());

            // 2a. Apply all deferred index ops in FIFO order, coalescing
            // consecutive non-unverified-only `Delete` runs for the same
            // checkout into one `apply_leaves_in_batch` call.
            let mut rename_idx = 0usize;
            let mut i = 0usize;
            while i < ops.len() {
                match ops[i] {
                    DeferredIndexOp::Delete {
                        ck,
                        clear_unverified_only: false,
                        ..
                    } => {
                        let run_ck = ck;
                        let start = i;
                        while i < ops.len() {
                            match ops[i] {
                                DeferredIndexOp::Delete {
                                    ck: next_ck,
                                    clear_unverified_only: false,
                                    ..
                                } if next_ck == run_ck => i += 1,
                                _ => break,
                            }
                        }
                        let changes: Vec<index::LeafChange<'_>> = ops[start..i]
                            .iter()
                            .map(|op| match op {
                                DeferredIndexOp::Delete { path, .. } => index::LeafChange {
                                    path,
                                    meta: None,
                                    last_synced: index::LastSynced::Keep,
                                },
                                _ => unreachable!(),
                            })
                            .collect();
                        index::apply_leaves_in_batch(tx, run_ck, &changes, &[])?;
                        for op in &ops[start..i] {
                            if let DeferredIndexOp::Delete {
                                checkout_id,
                                durable_specs,
                                existing_deletes,
                                provisional_claim,
                                ..
                            } = op
                            {
                                let mut deletes = Vec::with_capacity(
                                    durable_specs.len() + existing_deletes.len(),
                                );
                                for spec in durable_specs {
                                    let persisted = tx.enqueue_pending_delete(
                                        run_ck,
                                        spec.path().clone(),
                                        spec.basis(),
                                    )?;
                                    deletes.push(persisted);
                                }
                                deletes.extend(existing_deletes.iter().cloned());
                                if !deletes.is_empty() || provisional_claim.is_some() {
                                    persisted_outbound.push(PersistedOutbound::Deletes {
                                        checkout_id: checkout_id.clone(),
                                        deletes,
                                        provisional_claim: *provisional_claim,
                                    });
                                }
                            }
                        }
                    }
                    DeferredIndexOp::Delete {
                        ck,
                        path,
                        clear_unverified_only: true,
                        ..
                    } => {
                        tx.clear_hash_unverified_prefix(ck, path)?;
                        i += 1;
                    }
                    DeferredIndexOp::Rename {
                        checkout_id,
                        ck,
                        from,
                        to,
                        found,
                        rename_spec,
                        provisional_claims,
                        ..
                    } => {
                        let prep = &prepared_renames[rename_idx];
                        rename_idx += 1;
                        let mut filtered_ancestors = Vec::new();
                        for (dir, meta) in &prep.missing_ancestors {
                            if tx.get_meta(ck, dir)?.is_none() {
                                filtered_ancestors.push((dir.clone(), meta.clone()));
                            }
                        }
                        let policy = VerificationPolicy::for_root(prep.central.clone());
                        index::apply_rename_in_batch(
                            tx,
                            ck,
                            from,
                            to,
                            found,
                            &filtered_ancestors,
                            index::LastSynced::Keep,
                            index::RenameVerification::MarkDestinationFiles,
                            Some(&policy),
                        )?;
                        if let Some(spec) = rename_spec {
                            let persisted = tx.enqueue_pending_rename(ck, (**spec).clone())?;
                            persisted_outbound.push(PersistedOutbound::Rename {
                                checkout_id: checkout_id.clone(),
                                rename: Box::new(persisted),
                                provisional_claims: provisional_claims.clone(),
                            });
                        }
                        rename_indexed_ancestors.push((
                            checkout_id.clone(),
                            filtered_ancestors
                                .into_iter()
                                .map(|(dir, m)| (dir, m.is_dir()))
                                .collect(),
                        ));
                        i += 1;
                    }
                    DeferredIndexOp::CertifySubtree {
                        ck,
                        path,
                        central,
                        is_dir,
                        is_file,
                        ..
                    } => {
                        if *is_dir || *is_file {
                            let policy = VerificationPolicy::for_root(central.clone());
                            for (entry_path, meta) in tx.range_meta(ck, path)? {
                                if meta.is_file() && policy.allows_entry(&entry_path) {
                                    tx.mark_hash_unverified(ck, &entry_path)?;
                                }
                            }
                            if *is_file && policy.allows_entry(path) {
                                tx.mark_hash_unverified(ck, path)?;
                            }
                            tx.certify_subtree(ck.clone(), path.clone(), policy);
                        }
                        i += 1;
                    }
                }
            }

            // 2b. Apply all finished rescans against the post-2a transactional
            // `META` state inside the same write batch.
            for (walk, prep) in batch.finished_rescans.iter().zip(prepared_rescans.iter()) {
                let pending_outbound = tx.list_pending_outbound(&walk.ck)?;
                let pending_rename_dests = pending_rename_dest_scopes(&pending_outbound);
                let pending_sources = pending_outbound_source_scopes(&pending_outbound);
                let indexed: BTreeMap<CanonicalPath, FileMetadata> = tx
                    .range_meta(&walk.ck, &walk.central)?
                    .into_iter()
                    .collect();
                let mut missing_paths: Vec<&CanonicalPath> = Vec::new();
                for path in indexed.keys() {
                    if walk.found.contains_key(path)
                        || self
                            .outbound
                            .has_subtree_rename_or_delete(&walk.checkout_id, path)
                        || pending_rename_dests.covers_entry(path)
                        || !prep.absent_paths.contains(path)
                    {
                        continue;
                    }
                    if self
                        .outbound
                        .is_blocked(&walk.checkout_id, path, LockKind::Subtree)
                    {
                        deferred_rescan_dirty.push((walk.checkout_id.clone(), path.clone()));
                        continue;
                    }
                    missing_paths.push(path);
                }

                // Build durable individual `PENDING_OUTBOUND` delete specs for
                // steady-state missing entries that have a `LAST_SYNCED` basis
                // while `META` is intact.
                let mut rescan_durable_specs: Vec<PendingDeleteSpec> = Vec::new();
                for &path in &missing_paths {
                    if self.outbound_mode(&walk.checkout_id, path) != OutboundMode::Steady {
                        continue;
                    }
                    let Some(row) = tx.get_last_synced_row(&walk.ck, path)? else {
                        continue;
                    };
                    if let Some(meta) = indexed.get(path) {
                        rescan_durable_specs.push(build_pending_delete_spec(
                            path.clone(),
                            meta,
                            Some(row.node),
                        ));
                    }
                }

                let mut changes: Vec<index::LeafChange<'_>> =
                    Vec::with_capacity(missing_paths.len());
                let mut mutations: Vec<(CanonicalPath, Option<bool>)> = Vec::new();
                for &path in &missing_paths {
                    changes.push(index::LeafChange {
                        path,
                        meta: None,
                        last_synced: index::LastSynced::Keep,
                    });
                    mutations.push((path.clone(), None));
                }
                for (path, entry) in &walk.found {
                    let lock = if entry.meta.is_dir() {
                        LockKind::Point
                    } else {
                        LockKind::Subtree
                    };
                    if self.outbound.is_blocked(&walk.checkout_id, path, lock) {
                        if indexed.get(path) != Some(&entry.meta) {
                            deferred_rescan_dirty.push((walk.checkout_id.clone(), path.clone()));
                        }
                        continue;
                    }
                    if self.outbound_mode(&walk.checkout_id, path) == OutboundMode::Steady
                        && (pending_sources.covers_entry(path)
                            || pending_rename_dests.covers_entry(path))
                    {
                        continue;
                    }
                    if entry.meta.is_file() && tx.is_hash_unverified(&walk.ck, path)? {
                        continue;
                    }
                    let current = indexed.get(path);
                    if current == Some(&entry.meta) || current != entry.expected.as_ref() {
                        continue;
                    }
                    changes.push(index::LeafChange {
                        path,
                        meta: Some(&entry.meta),
                        last_synced: index::LastSynced::Keep,
                    });
                    mutations.push((path.clone(), Some(entry.meta.is_dir())));
                }
                if !changes.is_empty() {
                    index::apply_leaves_in_batch(tx, &walk.ck, &changes, &[])?;
                }
                let mut rescan_enqueued = Vec::with_capacity(rescan_durable_specs.len());
                for spec in rescan_durable_specs {
                    rescan_enqueued.push(tx.enqueue_pending_delete(
                        &walk.ck,
                        spec.path().clone(),
                        spec.basis(),
                    )?);
                }
                if self.subscribed && !rescan_enqueued.is_empty() {
                    persisted_outbound.push(PersistedOutbound::Deletes {
                        checkout_id: walk.checkout_id.clone(),
                        deletes: rescan_enqueued,
                        provisional_claim: None,
                    });
                }
                for path in &prep.absent_unverified {
                    if !self
                        .outbound
                        .is_blocked(&walk.checkout_id, path, LockKind::Subtree)
                        && !pending_rename_dests.covers_entry(path)
                    {
                        tx.clear_hash_unverified(&walk.ck, path)?;
                    }
                }
                if prep.emit_root_report {
                    let root = index::subtree_root_in_batch(tx, &walk.ck, &walk.central)?;
                    root_reports.push(ProtocolMessage::RootReport {
                        root,
                        path: walk.central.clone(),
                        checkout_id: walk.checkout_id.clone(),
                    });
                }
                rescan_mutations.push(RescanMutations {
                    checkout_id: walk.checkout_id.clone(),
                    entries: mutations,
                });
            }

            // 2c. Compute convergence report roots inside the same transaction.
            let mut convergence_readings = Vec::with_capacity(convergence_targets.len());
            for (id, ck, report_path, epoch_id) in &convergence_targets {
                let root = index::subtree_root_opt_in_batch(tx, ck, report_path)?;
                convergence_readings.push((id.clone(), report_path.clone(), *epoch_id, root));
            }

            Ok(CommittedOutcome {
                persisted_outbound,
                rename_indexed_ancestors,
                rescan_mutations,
                deferred_rescan_dirty,
                root_reports,
                convergence_readings,
            })
        });

        let (outcome, receipts) = match tx_res {
            Ok(committed) => committed,
            Err(err) => {
                self.rollback_planned_batch(batch);
                return Err(SlaveError::index(err));
            }
        };

        // Phase 3: Transaction committed! Execute purely infallible post-commit
        // updates: replace provisional `Staged` claims with committed `Delete`
        // / `Rename` claims and emit their wire messages BEFORE root reports
        // and convergence reports, then schedule post-rename rediscovery.
        for persisted in outcome.persisted_outbound {
            match persisted {
                PersistedOutbound::Deletes {
                    checkout_id,
                    deletes,
                    provisional_claim,
                } => {
                    if let Some(cid) = provisional_claim {
                        self.outbound.release_ephemeral(cid);
                    }
                    self.emit_pending_deletes_into(&checkout_id, deletes, &mut batch);
                }
                PersistedOutbound::Rename {
                    checkout_id,
                    rename,
                    provisional_claims,
                } => {
                    for cid in provisional_claims {
                        self.outbound.release_ephemeral(cid);
                    }
                    self.emit_pending_rename_into(&checkout_id, &rename, &mut batch);
                }
            }
        }
        let committed_ops = batch.deferred_index.take_all();
        let committed_rescans = std::mem::take(&mut batch.finished_rescans);

        for (checkout_id, ancestors) in outcome.rename_indexed_ancestors {
            for (dir, is_dir) in ancestors {
                self.invalidate_hash_for_write(&checkout_id, &dir, is_dir);
            }
        }
        for op in committed_ops {
            match op {
                DeferredIndexOp::Rename {
                    checkout_id,
                    ck,
                    from,
                    to,
                    found,
                    from_present,
                    ..
                } => {
                    self.invalidate_hash_prefix(&checkout_id, &from);
                    self.invalidate_hash_prefix(&checkout_id, &to);
                    self.clear_convergence_cache(&checkout_id);
                    if from_present {
                        self.schedule_rename_rediscovery(&checkout_id, [from]);
                    }
                    if found.is_dir() || found.is_file() {
                        let coverage = receipts
                            .iter()
                            .find_map(|r| {
                                let cov = PersistedCoverage::from_receipt(r, &ck, &to);
                                (cov != PersistedCoverage::NONE).then_some(cov)
                            })
                            .unwrap_or(PersistedCoverage::NONE);
                        self.schedule_rename_rediscovery_with(
                            &checkout_id,
                            [to],
                            DirtyMode::FORCED_SUBTREE.with_persisted(coverage),
                        );
                    }
                }
                DeferredIndexOp::Delete {
                    checkout_id,
                    path,
                    clear_unverified_only,
                    ..
                } => {
                    if !clear_unverified_only {
                        self.invalidate_hash_prefix(&checkout_id, &path);
                        self.clear_convergence_cache(&checkout_id);
                    }
                }
                DeferredIndexOp::CertifySubtree {
                    checkout_id,
                    ck,
                    path,
                    ..
                } => {
                    let coverage = receipts
                        .iter()
                        .find_map(|r| {
                            let cov = PersistedCoverage::from_receipt(r, &ck, &path);
                            (cov != PersistedCoverage::NONE).then_some(cov)
                        })
                        .unwrap_or(PersistedCoverage::NONE);
                    self.schedule_rename_rediscovery_with(
                        &checkout_id,
                        [path],
                        DirtyMode::FORCED_SUBTREE.with_persisted(coverage),
                    );
                }
            }
        }
        for RescanMutations {
            checkout_id,
            entries,
        } in outcome.rescan_mutations
        {
            for (path, is_dir_opt) in entries {
                match is_dir_opt {
                    Some(is_dir) => self.invalidate_hash_for_write(&checkout_id, &path, is_dir),
                    None => self.invalidate_hash_prefix(&checkout_id, &path),
                }
            }
        }
        for (checkout_id, path) in outcome.deferred_rescan_dirty {
            self.outbound
                .mark_dirty(&checkout_id, path, DirtyMode::CHANGED);
        }
        for walk in committed_rescans {
            self.mark_rescan_committed(&walk.checkout_id);
            self.status.rescan(None);
        }
        batch.plan.send.extend(outcome.root_reports);
        batch
            .plan
            .send
            .extend(self.apply_convergence_readings(outcome.convergence_readings));
        Ok(batch.publish())
    }

    /// Roll back every provisional `ClaimId`, deferred index mutation, finished
    /// rescan, and `HashNeed` in an unpublished [`PlannedBatch`] after a
    /// planning error: release every provisional claim (`Hashing`, `Announce`,
    /// `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`, `InboundPull`),
    /// drop any uncommitted `deferred_index` mutations so `redb` stays
    /// untouched, re-queue any rolled-back `finished_rescans`, unwind matching
    /// `active_hash_gen` / `hashing` / `pending_hash` / rescan `awaiting_hash`
    /// state, persist forced verification obligations into `UNVERIFIED_HASHES`
    /// in a single atomic `redb` batch, re-queue affected paths for forced
    /// rediscovery, and invalidate affected recovery convergence caches.
    pub(super) fn rollback_planned_batch(&mut self, mut batch: PlannedBatch) {
        if batch.claims.is_empty()
            && batch.plan.hash.is_empty()
            && batch.deferred_index.is_empty()
            && batch.finished_rescans.is_empty()
            && !batch
                .plan
                .send
                .iter()
                .any(|msg| matches!(msg, ProtocolMessage::RecoveryRootReport { .. }))
        {
            return;
        }
        let mut unverified = VerificationBatch::default();
        let mut rename_scopes: HashMap<String, VerificationScopes> = HashMap::new();
        let mut requeue_renames: Vec<RenameHint> = Vec::new();
        let mut requeue_dirty: Vec<(String, CanonicalPath, DirtyMode)> = Vec::new();
        let mut clear_convergence: HashSet<String> = HashSet::new();

        for msg in &batch.plan.send {
            if let ProtocolMessage::RecoveryRootReport { checkout_id, .. } = msg {
                clear_convergence.insert(checkout_id.clone());
            }
        }

        let mark_if_covered =
            |checkouts: &HashMap<String, super::Checkout>,
             unverified: &mut VerificationBatch,
             checkout_id: &str,
             path: &CanonicalPath| {
                if let Some(checkout) = checkouts.get(checkout_id) {
                    if checkout.central.covers(path) && !is_reserved(&checkout.central, path) {
                        unverified.mark(checkout.id.clone(), path.clone());
                    }
                }
            };

        for handle in batch.claims {
            let Some(released) = self.outbound.rollback_claim_handle(handle) else {
                continue;
            };
            let checkout_id = released.checkout_id;
            match released.op {
                ClaimOp::Hashing { path } => {
                    let key = HashKey::Checkout {
                        id: checkout_id.clone(),
                        path: path.clone(),
                    };
                    self.active_hash_gen.remove(&key);
                    self.hashing.remove(&key);
                    self.pending_hash.retain(|need| need.key != key);
                    self.crawl.clear_awaiting_hash(&checkout_id, &path);
                    self.finish_rescan_hash(&checkout_id, &path, None);
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &path);
                }
                ClaimOp::Announce { path, .. } => {
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &path);
                    requeue_dirty.push((checkout_id, path, DirtyMode::FORCED_SUBTREE));
                }
                ClaimOp::Delete { root, .. } => {
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &root);
                    requeue_dirty.push((checkout_id, root, DirtyMode::FORCED_SUBTREE));
                }
                ClaimOp::Rename { from, to, .. } => {
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &from);
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &to);
                    self.add_blocked_scope(&mut rename_scopes, &checkout_id, &from, true);
                    self.add_blocked_scope(&mut rename_scopes, &checkout_id, &to, true);
                    requeue_dirty.push((checkout_id.clone(), from, DirtyMode::FORCED_SUBTREE));
                    requeue_dirty.push((checkout_id, to, DirtyMode::FORCED_SUBTREE));
                }
                ClaimOp::RecoveryPush { path, .. } | ClaimOp::RecoveryDelete { path, .. } => {
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &path);
                    clear_convergence.insert(checkout_id.clone());
                    requeue_dirty.push((checkout_id, path, DirtyMode::FORCED_SUBTREE));
                }
                ClaimOp::Staged { .. }
                | ClaimOp::InboundTransfer { .. }
                | ClaimOp::InboundMeta { .. }
                | ClaimOp::InboundPull { .. } => {}
            }
        }

        for op in batch.deferred_index.take_all() {
            match op {
                DeferredIndexOp::Delete {
                    checkout_id, path, ..
                } => {
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &path);
                    requeue_dirty.push((checkout_id, path, DirtyMode::FORCED_SUBTREE));
                }
                DeferredIndexOp::Rename {
                    checkout_id,
                    from,
                    to,
                    rename_spec,
                    ..
                } => {
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &from);
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &to);
                    self.add_blocked_scope(&mut rename_scopes, &checkout_id, &from, true);
                    self.add_blocked_scope(&mut rename_scopes, &checkout_id, &to, true);
                    if rename_spec.is_some() {
                        requeue_renames.push(RenameHint::new(checkout_id, from, to));
                    } else {
                        requeue_dirty.push((checkout_id.clone(), from, DirtyMode::FORCED_SUBTREE));
                        requeue_dirty.push((checkout_id, to, DirtyMode::FORCED_SUBTREE));
                    }
                }
                DeferredIndexOp::CertifySubtree {
                    checkout_id, path, ..
                } => {
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &path);
                    self.add_blocked_scope(&mut rename_scopes, &checkout_id, &path, true);
                    requeue_dirty.push((checkout_id, path, DirtyMode::FORCED_SUBTREE));
                }
            }
        }

        for need in batch.plan.hash {
            if need.generation != 0 {
                if self.active_hash_gen.get(&need.key) != Some(&need.generation) {
                    continue;
                }
                self.active_hash_gen.remove(&need.key);
            }
            self.hashing.remove(&need.key);
            self.pending_hash.retain(|p| p.key != need.key);
            if let HashKey::Checkout { id, path } = need.key {
                self.outbound.release_hashing(&id, &path);
                self.crawl.clear_awaiting_hash(&id, &path);
                self.finish_rescan_hash(&id, &path, None);
                mark_if_covered(&self.checkouts, &mut unverified, &id, &path);
            }
        }

        if unverified.has_marks() {
            if let Err(err) = unverified.commit_marks(&self.store) {
                log::warn!("persist unresolved hashes on unpublished batch rollback: {err}");
            }
        }
        for hint in requeue_renames {
            self.outbound.push_rename_hint(hint);
        }
        if !rename_scopes.is_empty() {
            match self.persist_blocked_scopes(rename_scopes) {
                Ok(receipts) => self.outbound.rename_hints.apply_receipts(&receipts),
                Err(err) => {
                    log::warn!("persist rename scopes on unpublished batch rollback: {err}");
                }
            }
        }

        for (checkout_id, path, mode) in requeue_dirty {
            self.outbound
                .mark_dirty(&checkout_id, path, mode.with_persisted(PersistedCoverage::NONE));
        }
        for checkout_id in clear_convergence {
            self.clear_convergence_cache(&checkout_id);
        }
        for walk in batch.finished_rescans {
            if !self.checkouts.contains_key(&walk.checkout_id) {
                continue;
            }
            if let Err(err) = self.start_rescan(&walk.checkout_id) {
                log::warn!(
                    "re-queue rescan for {} after batch rollback failed: {err}",
                    walk.checkout_id
                );
                self.outbound.mark_dirty(
                    &walk.checkout_id,
                    walk.central,
                    DirtyMode::FORCED_SUBTREE,
                );
            }
        }
    }

    pub(super) fn enqueue_hash(&mut self, mut need: HashNeed) -> PlannedBatch {
        let mut batch = PlannedBatch::default();
        if let HashKey::Checkout { ref id, ref path } = need.key {
            self.crawl.defer_to_hash(id, path);
            let Some(claim_id) = self.outbound.record_hashing(id, path.clone()) else {
                return batch;
            };
            batch.push_ephemeral_claim(claim_id);
        } else if self.hashing.contains(&need.key) {
            return batch;
        }
        let generation = self.alloc_hash_gen();
        need.generation = generation;
        self.hashing.insert(need.key.clone());
        self.active_hash_gen.insert(need.key.clone(), generation);
        batch.plan.hash.push(need);
        batch
    }

    fn finish_rescan_hash(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        entry: Option<(FileMetadata, Option<FileMetadata>)>,
    ) {
        let Some(walk) = self.crawl.rescan_for_mut(checkout_id) else {
            return;
        };
        walk.awaiting_hash.remove(path);
        match entry {
            Some((meta, expected)) => {
                if walk.central.covers(path) {
                    walk.found
                        .insert(path.clone(), RescanEntry { meta, expected });
                }
            }
            None => {
                walk.found.remove(path);
            }
        }
    }

    pub(super) fn dispatch_path(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        mode: DirtyMode,
    ) -> Result<PlannedBatch, SlaveError> {
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        if is_reserved(&central, &path) {
            return Ok(PlannedBatch::default());
        }
        let indexed = self.indexed_meta(checkout_id, &path)?;
        let force_rehash = mode.force_rehash || indexed.needs_verification();
        let (inspected, same_stat_forced) = self
            .checkout_fs(checkout_id)?
            .inspect_for_hash(&path, indexed.meta(), force_rehash)?;
        let mut unverified = VerificationBatch::default();
        if same_stat_forced && !indexed.needs_verification() {
            unverified.mark(ck.clone(), path.clone());
        }
        let mut staged = Vec::new();
        let mut batch = PlannedBatch::default();
        let res = (|| -> Result<(), SlaveError> {
            let walked = match self.admit_inspected_into(
                checkout_id,
                &ck,
                &central,
                &path,
                inspected,
                AdmissionPolicy::Reconcile,
                &mut batch,
            )? {
                AdmitInspected::Admitted(admitted) => self.apply_admitted_dirty(
                    checkout_id,
                    &ck,
                    &path,
                    mode,
                    indexed.into_meta(),
                    admitted,
                    StageTarget::SingleReconcile(&mut staged),
                    &mut unverified,
                    &mut batch,
                )?,
                AdmitInspected::Blocked {
                    needs_unverified,
                    obstructed_dirtied,
                    ..
                } => {
                    if needs_unverified {
                        unverified.mark(ck.clone(), path.clone());
                    }
                    self.outbound
                        .mark_dirty(checkout_id, path, DirtyMode::FORCED_SUBTREE);
                    obstructed_dirtied
                }
            };
            unverified
                .commit_marks(&self.store)
                .map_err(SlaveError::index)?;
            self.commit_staged(std::mem::take(&mut staged), &mut batch)?;
            unverified
                .commit_clears(&self.store)
                .map_err(SlaveError::index)?;
            if walked {
                batch.extend_from(self.pump_outbound_batch(None)?);
            }
            Ok(())
        })();
        if !staged.is_empty() {
            self.release_staged(staged);
        }
        if let Err(err) = res {
            if unverified.has_marks() {
                if let Err(mark_err) = unverified.commit_marks(&self.store) {
                    log::warn!("persist unresolved hashes on dispatch_path error: {mark_err}");
                }
            }
            self.rollback_planned_batch(batch);
            return Err(err);
        }
        Ok(batch)
    }

    pub(super) fn announce_new_to_index(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        found: FileMetadata,
        batch: &mut PlannedBatch,
    ) -> Result<bool, SlaveError> {
        if self.meta(checkout_id, &path)?.as_ref() == Some(&found) {
            return Ok(false);
        }
        match self.stage_announce(checkout_id, path, found)? {
            Some(row) => {
                let index_updated = row.update_index;
                self.commit_staged(vec![row], batch)?;
                Ok(index_updated)
            }
            None => Ok(false),
        }
    }

    pub(super) fn stage_announce(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        found: FileMetadata,
    ) -> Result<Option<StagedAnnounce>, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        if is_reserved(&central, &path) {
            return Ok(None);
        }
        let last_synced = self.last_synced(checkout_id, &path)?;
        let is_recovery_push = matches!(
            self.outbound_mode(checkout_id, &path),
            OutboundMode::RecoveryPush(_)
        );
        let update_index = self.meta(checkout_id, &path)?.as_ref() != Some(&found);
        let notify_master = is_recovery_push || last_synced != Some(file_node(&found));
        if !update_index && !notify_master {
            return Ok(None);
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        Ok(Some(StagedAnnounce {
            checkout_id: checkout_id.into(),
            ck,
            path,
            found,
            last_synced,
            update_index,
            notify_master,
            claim_id: None,
        }))
    }

    pub(super) fn release_staged(&mut self, staged: Vec<StagedAnnounce>) {
        for row in staged {
            if let Some(claim_id) = row.claim_id {
                self.outbound.release_ephemeral(claim_id);
            }
        }
    }

    pub(super) fn commit_staged(
        &mut self,
        staged: Vec<StagedAnnounce>,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        self.commit_staged_tracking(staged, batch).map(|_| ())
    }

    /// Commit staged rows into `batch`, returning `released_transient_claim`
    /// (`true` if any row held a `Staged` claim that was released without
    /// promoting to a steady `Announce` claim).
    pub(super) fn commit_staged_tracking(
        &mut self,
        staged: Vec<StagedAnnounce>,
        batch: &mut PlannedBatch,
    ) -> Result<bool, SlaveError> {
        if staged.is_empty() {
            return Ok(false);
        }
        let write_res = (|| -> Result<(), SlaveError> {
            let mut by_ck: HashMap<CheckoutId, Vec<index::LeafChange<'_>>> = HashMap::new();
            let mut clear_only = VerificationBatch::default();
            for row in &staged {
                if row.update_index {
                    self.index_ancestors(&row.checkout_id, &row.path, index::LastSynced::Keep)?;
                    by_ck.entry(row.ck.clone()).or_default().push(index::LeafChange {
                        path: &row.path,
                        meta: Some(&row.found),
                        last_synced: index::LastSynced::Keep,
                    });
                } else {
                    clear_only.clear_for_meta(
                        row.ck.clone(),
                        row.path.clone(),
                        row.found.is_dir(),
                    );
                }
            }
            for (ck, changes) in by_ck {
                self.write_indexes(&ck, changes)?;
                self.clear_convergence_cache(ck.as_str());
            }
            clear_only
                .commit_clears(&self.store)
                .map_err(SlaveError::index)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            self.release_staged(staged);
            return Err(err);
        }
        let mut released_transient = false;
        for row in staged {
            if !row.notify_master {
                if let Some(claim_id) = row.claim_id {
                    self.outbound.release_ephemeral(claim_id);
                    released_transient = true;
                }
                continue;
            }
            match self.outbound_mode(&row.checkout_id, &row.path) {
                OutboundMode::Steady => {
                    let transfer_id = self.alloc_transfer_id();
                    let claim_id = self.outbound.register_announce(
                        row.claim_id,
                        transfer_id,
                        &row.checkout_id,
                        row.path.clone(),
                        row.found.kind(),
                        row.found.content_hash(),
                        file_node(&row.found),
                    );
                    batch.push_ephemeral_claim(claim_id);
                    batch.plan.send.push(ProtocolMessage::FileAnnounce {
                        transfer_id,
                        checkout_id: row.checkout_id,
                        path: row.path,
                        new: row.found,
                        basis: row.last_synced,
                    });
                }
                OutboundMode::RecoveryPush(epoch_id) => {
                    if let Some(claim_id) = row.claim_id {
                        self.outbound.release_ephemeral(claim_id);
                        released_transient = true;
                    }
                    let transfer_id = self.alloc_transfer_id();
                    if let Some(claim_id) = self.register_recovery_push(
                        transfer_id,
                        &row.checkout_id,
                        epoch_id,
                        row.path.clone(),
                        file_node(&row.found),
                    ) {
                        batch.push_ephemeral_claim(claim_id);
                    }
                    batch.plan.send.push(ProtocolMessage::RecoveryPush {
                        transfer_id,
                        checkout_id: row.checkout_id,
                        epoch_id,
                        path: row.path,
                        new: row.found,
                    });
                }
                OutboundMode::Suppress => {
                    if let Some(claim_id) = row.claim_id {
                        self.outbound.release_ephemeral(claim_id);
                        released_transient = true;
                    }
                }
            }
        }
        Ok(released_transient)
    }

    pub(super) fn note_removed_into(
        &mut self,
        permit: DeletePermit<'_>,
        batch: &mut PlannedBatch,
    ) -> Result<bool, SlaveError> {
        let checkout_id = permit.checkout_id();
        let path = permit.path();
        let central = self.checkout(checkout_id)?.central.clone();
        if is_reserved(&central, path) {
            return Ok(false);
        }
        match self.checkout_fs(checkout_id)?.probe_presence(path)? {
            meta::PathPresence::Here => return Ok(false),
            meta::PathPresence::Unreadable => {
                self.mark_unresolved(checkout_id, path)?;
                return Ok(false);
            }
            meta::PathPresence::Gone => {}
        }
        let deferred = self.reconcile_delete_into(checkout_id, path, batch)?;
        Ok(!deferred)
    }

    pub(super) fn collect_pending_delete_entries(
        &self,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<Vec<PendingDelete>, SlaveError> {
        let mut out: Vec<PendingDelete> = self
            .store
            .range_pending_outbound(ck, path)
            .map_err(SlaveError::index)?
            .into_iter()
            .filter_map(|(_, op)| match op {
                DurableOutboundOp::Delete(delete) => Some(delete),
                DurableOutboundOp::Rename(_) => None,
            })
            .collect();
        sort_pending_deletes_deepest_first(&mut out);
        Ok(out)
    }

    pub(super) fn emit_pending_deletes_into(
        &mut self,
        checkout_id: &str,
        mut deletes: Vec<PendingDelete>,
        batch: &mut PlannedBatch,
    ) -> Vec<CanonicalPath> {
        if deletes.is_empty() {
            return Vec::new();
        }
        deletes.sort_by(|a, b| {
            a.path()
                .depth()
                .cmp(&b.path().depth())
                .then_with(|| a.path().cmp(b.path()))
        });
        deletes.dedup_by(|a, b| a.path() == b.path());
        let mut groups: BTreeMap<CanonicalPath, Vec<PendingDelete>> = BTreeMap::new();
        for entry in deletes {
            let existing_root = entry
                .path()
                .ancestors()
                .find(|anc| groups.contains_key(anc));
            match existing_root {
                Some(root) => {
                    groups.get_mut(&root).expect("root exists").push(entry);
                }
                None => {
                    let root = entry.path().clone();
                    groups.insert(root, vec![entry]);
                }
            }
        }
        let mut roots = Vec::with_capacity(groups.len());
        for (root, mut entries) in groups {
            sort_pending_deletes_deepest_first(&mut entries);
            let mut msgs = Vec::with_capacity(entries.len());
            let mut remaining = HashMap::with_capacity(entries.len());
            for entry in entries {
                let (_, dir_basis) = delete_basis_parts(entry.basis());
                let transfer_id = self.alloc_transfer_id();
                let op_id = entry.op_id();
                let path = entry.path().clone();
                self.outbound.on_journal_dispatched(checkout_id, op_id);
                remaining.insert(transfer_id, (path, op_id, dir_basis));
                msgs.push(entry.to_wire_message(transfer_id, checkout_id));
            }
            if let Some(claim_id) =
                self.outbound
                    .record_delete(checkout_id, root.clone(), remaining)
            {
                batch.push_durable_claim(claim_id);
            }
            roots.push(root);
            batch.plan.send.extend(msgs);
        }
        roots
    }

    pub(super) fn restore_pending_outbound_into(
        &mut self,
        batch: &mut PlannedBatch,
    ) -> Result<bool, SlaveError> {
        let mut scheduled_dirty = false;
        for id in self.sorted_checkout_ids() {
            let ck = self.checkout(&id)?.id.clone();
            let entries = self
                .store
                .list_pending_outbound(&ck)
                .map_err(SlaveError::index)?;
            if entries.is_empty() {
                continue;
            }
            scheduled_dirty |= self.restore_pending_entries_into(&id, entries, batch)?;
        }
        Ok(scheduled_dirty)
    }

    /// Replay durable `PENDING_OUTBOUND` entries for `checkout_id` remote-first
    /// so Master authoritatively resolves each `op_id` before any local offline
    /// recreation is announced.
    ///
    /// Returns `true` if any dirty path was scheduled (from a recreated entry
    /// queued behind its active `Delete` claim until Master settles `op_id`).
    pub(super) fn restore_pending_entries_into(
        &mut self,
        checkout_id: &str,
        mut entries: Vec<(CanonicalPath, DurableOutboundOp)>,
        batch: &mut PlannedBatch,
    ) -> Result<bool, SlaveError> {
        if entries.is_empty() {
            return Ok(false);
        }
        entries.sort_by(|(a, _), (b, _)| a.depth().cmp(&b.depth()).then_with(|| a.cmp(b)));

        let mut valid_deletes: Vec<PendingDelete> = Vec::new();
        let mut scheduled_dirty = false;

        for (_, op) in entries {
            match op {
                DurableOutboundOp::Delete(pending) => {
                    if !self
                        .outbound
                        .is_journal_op_ready(checkout_id, pending.op_id())
                    {
                        continue;
                    }
                    let path = pending.path();
                    let policy = self.path_policy(checkout_id, path);
                    if policy.quarantined
                        || policy.source_shielded
                        || policy.outbound != OutboundMode::Steady
                    {
                        continue;
                    }
                    if self.outbound.has_active_structural_cover(checkout_id, path) {
                        continue;
                    }
                    valid_deletes.push(pending);
                }
                DurableOutboundOp::Rename(pending) => {
                    if !self
                        .outbound
                        .is_journal_op_ready(checkout_id, pending.op_id())
                    {
                        continue;
                    }
                    let from_policy = self.path_policy(checkout_id, pending.from());
                    let to_policy = self.path_policy(checkout_id, pending.to());
                    if from_policy.quarantined
                        || from_policy.source_shielded
                        || from_policy.outbound != OutboundMode::Steady
                        || to_policy.quarantined
                        || to_policy.source_shielded
                        || to_policy.outbound != OutboundMode::Steady
                    {
                        continue;
                    }
                    if self
                        .outbound
                        .has_active_structural_cover(checkout_id, pending.from())
                        || self
                            .outbound
                            .has_active_structural_cover(checkout_id, pending.to())
                    {
                        continue;
                    }
                    self.replay_pending_rename_into(checkout_id, pending, batch)?;
                }
            }
        }

        valid_deletes.retain(|d| {
            !self
                .outbound
                .has_active_structural_cover(checkout_id, d.path())
        });
        let roots = self.emit_pending_deletes_into(checkout_id, valid_deletes, batch);
        if !roots.is_empty() {
            for root in roots {
                match self.checkout_fs(checkout_id)?.probe_presence(&root)? {
                    meta::PathPresence::Here => {
                        self.outbound
                            .mark_dirty(checkout_id, root, DirtyMode::FORCED_SUBTREE);
                        scheduled_dirty = true;
                    }
                    meta::PathPresence::Unreadable => {
                        self.mark_unresolved(checkout_id, &root)?;
                    }
                    meta::PathPresence::Gone => {}
                }
            }
        }
        Ok(scheduled_dirty)
    }

    /// Schedule newly committed `PendingDelete` operations for dispatch.
    ///
    /// When subscribed, immediately dispatches every ready, steady-state,
    /// unblocked delete via [`Self::restore_pending_entries_into`]. For any
    /// delete that could not be dispatched immediately (e.g. currently blocked
    /// by a pre-existing structural claim, or not yet subscribed), marks its
    /// path dirty (`DirtyMode::RECONCILE`) and flags `needs_pump` so it has a
    /// guaranteed forward-progress owner when the blocker settles or
    /// subscription occurs.
    pub(super) fn schedule_committed_deletes_into(
        &mut self,
        checkout_id: &str,
        deletes: Vec<PendingDelete>,
        batch: &mut PlannedBatch,
    ) -> Result<bool, SlaveError> {
        if deletes.is_empty() {
            return Ok(false);
        }
        for d in &deletes {
            self.outbound.enqueue_journal_ready(checkout_id, d.op_id());
        }
        let mut scheduled_dirty = false;
        let paths: Vec<CanonicalPath> = deletes.iter().map(|d| d.path().clone()).collect();
        let pre_covered: HashSet<CanonicalPath> = if self.subscribed {
            paths
                .iter()
                .filter(|p| self.outbound.has_active_structural_cover(checkout_id, p))
                .cloned()
                .collect()
        } else {
            HashSet::new()
        };
        if self.subscribed {
            let entries: Vec<(CanonicalPath, DurableOutboundOp)> = deletes
                .into_iter()
                .map(|d| (d.path().clone(), DurableOutboundOp::Delete(d)))
                .collect();
            scheduled_dirty |= self.restore_pending_entries_into(checkout_id, entries, batch)?;
        }
        for path in paths {
            let dispatched = self.subscribed
                && !pre_covered.contains(&path)
                && self.outbound.has_active_structural_cover(checkout_id, &path);
            if !dispatched {
                let policy = self.path_policy(checkout_id, &path);
                if policy.outbound == OutboundMode::Steady
                    && !policy.quarantined
                    && !policy.source_shielded
                {
                    self.outbound
                        .mark_dirty(checkout_id, path, DirtyMode::RECONCILE);
                    self.outbound.mark_needs_pump();
                    scheduled_dirty = true;
                }
            }
        }
        Ok(scheduled_dirty)
    }

    pub(super) fn reconcile_delete_into(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        batch: &mut PlannedBatch,
    ) -> Result<bool, SlaveError> {
        if batch.has_deferred_delete_cover(checkout_id, path) {
            return Ok(true);
        }
        let Some(previous) = self.meta(checkout_id, path)? else {
            let policy = self.path_policy(checkout_id, path);
            if policy.quarantined
                || policy.source_shielded
                || policy.outbound != OutboundMode::Steady
            {
                return Ok(false);
            }
            let ck = self.checkout(checkout_id)?.id.clone();
            let entries: Vec<PendingDelete> = self
                .collect_pending_delete_entries(&ck, path)?
                .into_iter()
                .filter(|entry| {
                    let p = self.path_policy(checkout_id, entry.path());
                    !p.quarantined
                        && !p.source_shielded
                        && p.outbound == OutboundMode::Steady
                        && self.outbound.is_journal_op_ready(checkout_id, entry.op_id())
                        && !self
                            .outbound
                            .has_active_structural_cover(checkout_id, entry.path())
                })
                .collect();
            if entries.is_empty() {
                return Ok(false);
            }
            self.emit_pending_deletes_into(checkout_id, entries, batch);
            batch.push_deferred_index(DeferredIndexOp::Delete {
                checkout_id: checkout_id.into(),
                ck,
                path: path.clone(),
                clear_unverified_only: true,
                durable_specs: Vec::new(),
                existing_deletes: Vec::new(),
                provisional_claim: None,
            });
            return Ok(true);
        };
        let ck = self.checkout(checkout_id)?.id.clone();
        let policy = self.path_policy(checkout_id, path);
        match policy.outbound {
            OutboundMode::RecoveryPush(epoch_id) => {
                let recursive = previous.is_dir();
                batch.push_deferred_index(DeferredIndexOp::Delete {
                    checkout_id: checkout_id.into(),
                    ck,
                    path: path.clone(),
                    clear_unverified_only: false,
                    durable_specs: Vec::new(),
                    existing_deletes: Vec::new(),
                    provisional_claim: None,
                });
                if policy.can_emit_recovery_delete {
                    let transfer_id = self.alloc_transfer_id();
                    if let Some(claim_id) = self.register_recovery_delete(
                        transfer_id,
                        checkout_id,
                        epoch_id,
                        path.clone(),
                    ) {
                        batch.push_ephemeral_claim(claim_id);
                    }
                    batch.plan.send.push(ProtocolMessage::RecoveryDelete {
                        transfer_id,
                        checkout_id: checkout_id.into(),
                        epoch_id,
                        path: path.clone(),
                        recursive,
                    });
                }
                return Ok(true);
            }
            OutboundMode::Suppress => {
                batch.push_deferred_index(DeferredIndexOp::Delete {
                    checkout_id: checkout_id.into(),
                    ck,
                    path: path.clone(),
                    clear_unverified_only: false,
                    durable_specs: Vec::new(),
                    existing_deletes: Vec::new(),
                    provisional_claim: None,
                });
                return Ok(true);
            }
            OutboundMode::Steady => {}
        }
        let is_dir = previous.is_dir();
        let meta_entries = if is_dir {
            self.store.range_meta(&ck, path).map_err(SlaveError::index)?
        } else {
            vec![(path.clone(), previous)]
        };
        let mut seen: HashSet<CanonicalPath> = HashSet::with_capacity(meta_entries.len());
        let mut durable_specs = Vec::with_capacity(meta_entries.len());
        for (entry_path, entry_meta) in meta_entries {
            if self.outbound_mode(checkout_id, &entry_path) != OutboundMode::Steady {
                continue;
            }
            let last_synced = self.last_synced(checkout_id, &entry_path)?;
            seen.insert(entry_path.clone());
            durable_specs.push(build_pending_delete_spec(
                entry_path,
                &entry_meta,
                last_synced,
            ));
        }
        sort_pending_delete_specs_deepest_first(&mut durable_specs);
        let mut existing_deletes = Vec::new();
        if is_dir {
            for entry in self.collect_pending_delete_entries(&ck, path)? {
                if self.outbound_mode(checkout_id, entry.path()) == OutboundMode::Steady
                    && self.outbound.is_journal_op_ready(checkout_id, entry.op_id())
                    && seen.insert(entry.path().clone())
                {
                    existing_deletes.push(entry);
                }
            }
        }
        let provisional_claim = (!durable_specs.is_empty() || !existing_deletes.is_empty())
            .then(|| {
                let claim_id = self
                    .outbound
                    .record_staged_subtree(checkout_id, path.clone());
                batch.push_ephemeral_claim(claim_id);
                claim_id
            });
        batch.push_deferred_index(DeferredIndexOp::Delete {
            checkout_id: checkout_id.into(),
            ck,
            path: path.clone(),
            clear_unverified_only: false,
            durable_specs,
            existing_deletes,
            provisional_claim,
        });
        Ok(true)
    }
}
