use std::collections::{HashMap, HashSet, VecDeque};

use crate::crawl::RescanEntry;
use crate::hashing::{HashDone, HashKey, HashNeed, HashPlan, VerifiedHash};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata};
use crate::path::CanonicalPath;
use crate::protocol::ProtocolMessage;
use crate::storage::{CheckoutId, VerificationBatch, VerificationScopes};
use crate::watch::LocalEvent;

use super::operations::{ClaimId, ClaimOp, DirCasBasis, LockKind};
use super::outbound::{DirtyMode, PersistedCoverage, StageMode};
use super::recovery::OutboundMode;
use super::{Slave, SlaveError, StagedAnnounce, is_reserved};

/// Deferred local `redb` index mutation queued inside a [`PlannedBatch`].
///
/// Local `Rename` and `Delete` planning acquires provisional `Subtree` claims
/// in `OperationRegistry` immediately (preventing any subsequent entry in the
/// same batch from conflicting), while deferring `redb` mutations until
/// [`Slave::commit_deferred_index_ops`] / [`Slave::publish_planned_batch`]
/// succeeds after all fallible filesystem inspection completes. Dropping an
/// unpublished [`PlannedBatch`] on error leaves `redb` completely unmutated.
pub(super) enum DeferredIndexOp {
    Rename {
        checkout_id: String,
        ck: CheckoutId,
        from: CanonicalPath,
        to: CanonicalPath,
        found: FileMetadata,
        from_present: bool,
    },
    Delete {
        checkout_id: String,
        ck: CheckoutId,
        path: CanonicalPath,
        clear_unverified_only: bool,
    },
}

/// Owned transaction for a `Slave` planning step.
///
/// Every provisional `ClaimId` registered in `OperationRegistry` (`Hashing`,
/// `Announce`, `Delete`, `Rename`, `RecoveryPush`, `RecoveryDelete`,
/// `InboundPull`) is recorded in `claims`, and every deferred local `Delete` /
/// `Rename` index mutation is queued in `deferred_index`. Calling
/// [`Slave::publish_planned_batch`] commits all deferred index ops, emits any
/// deferred convergence reports, and hands the completed `HashPlan` to the
/// caller; any error path MUST call [`Slave::rollback_planned_batch`] to
/// release every provisional claim, drop uncommitted deferred index ops, and
/// preserve durable verification obligations.
#[derive(Default)]
pub(super) struct PlannedBatch {
    pub(super) plan: HashPlan,
    pub(super) claims: Vec<ClaimId>,
    pub(super) deferred_index: VecDeque<DeferredIndexOp>,
    pub(super) check_convergence: bool,
}

impl PlannedBatch {
    pub(super) fn push_claim(&mut self, claim_id: ClaimId) {
        self.claims.push(claim_id);
    }

    pub(super) fn push_deferred_index(&mut self, op: DeferredIndexOp) {
        self.deferred_index.push_back(op);
    }

    pub(super) fn has_deferred_delete_cover(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> bool {
        self.deferred_index.iter().any(|op| match op {
            DeferredIndexOp::Delete {
                checkout_id: op_ck,
                path: op_path,
                clear_unverified_only: false,
                ..
            } => op_ck == checkout_id && op_path.covers(path),
            _ => false,
        })
    }

    pub(super) fn extend_from(&mut self, other: Self) {
        self.plan.append(other.plan);
        self.claims.extend(other.claims);
        self.deferred_index.extend(other.deferred_index);
        self.check_convergence |= other.check_convergence;
    }

    fn publish(self) -> HashPlan {
        debug_assert!(
            self.deferred_index.is_empty(),
            "deferred index ops must be committed before PlannedBatch::publish"
        );
        self.plan
    }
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
                let host = self.host_for(&id, &path)?;
                let verified = done.verify_at(&host);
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
                        if self.outbound.is_blocked(&id, &path, LockKind::Subtree) {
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
                    VerifiedHash::Absent => {
                        if staged_paths.contains_key(&key) {
                            self.finish_rescan_hash(&id, &path, None);
                            self.outbound
                                .mark_dirty(&id, path, DirtyMode::FORCED_SUBTREE);
                            current_in_progress = None;
                            continue;
                        }
                        if self.outbound.is_blocked(&id, &path, LockKind::Subtree) {
                            self.outbound
                                .mark_dirty(&id, path.clone(), DirtyMode::FORCED_SUBTREE);
                            self.finish_rescan_hash(&id, &path, None);
                            current_in_progress = None;
                            continue;
                        }
                        self.finish_rescan_hash(&id, &path, None);
                        let current = self.meta(&id, &path)?;
                        if current.as_ref() == done.previous.as_ref() {
                            let should_clear = self.note_removed_into(&id, &path, batch)?;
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

    pub(super) fn commit_deferred_index_ops(
        &mut self,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        while let Some(op) = batch.deferred_index.pop_front() {
            match op {
                DeferredIndexOp::Rename {
                    checkout_id,
                    ck,
                    from,
                    to,
                    found,
                    from_present,
                } => {
                    self.index_ancestors(&checkout_id, &to, index::LastSynced::Keep)?;
                    let receipt =
                        self.rename_index(&ck, &from, &to, &found, index::LastSynced::Keep)?;
                    self.clear_convergence_cache(&checkout_id);
                    if from_present {
                        self.schedule_rename_rediscovery(&checkout_id, [from]);
                    }
                    if found.is_dir() || found.is_file() {
                        // `rename_index` atomically persisted `UNVERIFIED_HASHES`
                        // for `to` and all moved regular-file descendants via
                        // `MarkDestinationFiles`.
                        self.schedule_rename_rediscovery_with(
                            &checkout_id,
                            [to.clone()],
                            DirtyMode::FORCED_SUBTREE.with_persisted(
                                PersistedCoverage::from_receipt(&receipt, &ck, &to),
                            ),
                        );
                    }
                }
                DeferredIndexOp::Delete {
                    checkout_id,
                    ck,
                    path,
                    clear_unverified_only,
                } => {
                    if clear_unverified_only {
                        self.clear_unresolved_prefix(&checkout_id, &path)?;
                    } else {
                        self.write_index(&ck, &path, None, index::LastSynced::Keep)?;
                        self.clear_convergence_cache(&checkout_id);
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn publish_planned_batch(
        &mut self,
        mut batch: PlannedBatch,
    ) -> Result<HashPlan, SlaveError> {
        let res = (|| -> Result<(), SlaveError> {
            self.commit_deferred_index_ops(&mut batch)?;
            if batch.check_convergence {
                batch
                    .plan
                    .send
                    .extend(self.maybe_emit_convergence_reports()?);
            }
            Ok(())
        })();
        if let Err(err) = res {
            self.rollback_planned_batch(batch);
            return Err(err);
        }
        Ok(batch.publish())
    }

    /// Roll back every provisional `ClaimId`, deferred index mutation, and
    /// `HashNeed` in an unpublished [`PlannedBatch`] after a planning error:
    /// release every provisional claim (`Hashing`, `Announce`, `Delete`,
    /// `Rename`, `RecoveryPush`, `RecoveryDelete`, `InboundPull`), drop any
    /// uncommitted `deferred_index` mutations so `redb` stays untouched,
    /// unwind matching `active_hash_gen` / `hashing` / `pending_hash` / rescan
    /// `awaiting_hash` state, persist forced verification obligations into
    /// `UNVERIFIED_HASHES` in a single atomic `redb` batch, re-queue affected
    /// paths for forced rediscovery, and invalidate affected recovery
    /// convergence caches.
    pub(super) fn rollback_planned_batch(&mut self, batch: PlannedBatch) {
        if batch.claims.is_empty()
            && batch.plan.hash.is_empty()
            && batch.deferred_index.is_empty()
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

        for claim_id in batch.claims {
            let Some(released) = self.outbound.release(claim_id) else {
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
                | ClaimOp::InboundPull { .. } => {}
            }
        }

        for op in batch.deferred_index {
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
                    ..
                } => {
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &from);
                    mark_if_covered(&self.checkouts, &mut unverified, &checkout_id, &to);
                    self.add_blocked_scope(&mut rename_scopes, &checkout_id, &from, true);
                    self.add_blocked_scope(&mut rename_scopes, &checkout_id, &to, true);
                    requeue_dirty.push((checkout_id.clone(), from, DirtyMode::FORCED_SUBTREE));
                    requeue_dirty.push((checkout_id, to, DirtyMode::FORCED_SUBTREE));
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
        if !rename_scopes.is_empty() {
            if let Err(err) = self.persist_blocked_scopes(rename_scopes) {
                log::warn!("persist rename scopes on unpublished batch rollback: {err}");
            }
        }

        for (checkout_id, path, mode) in requeue_dirty {
            self.outbound
                .mark_dirty(&checkout_id, path, mode.with_persisted(PersistedCoverage::NONE));
        }
        for checkout_id in clear_convergence {
            self.clear_convergence_cache(&checkout_id);
        }
    }

    pub(super) fn enqueue_hash(&mut self, mut need: HashNeed) -> PlannedBatch {
        let mut batch = PlannedBatch::default();
        if let HashKey::Checkout { ref id, ref path } = need.key {
            self.crawl.defer_to_hash(id, path);
            let Some(claim_id) = self.outbound.record_hashing(id, path.clone()) else {
                return batch;
            };
            batch.push_claim(claim_id);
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
        let host = self.host_for(checkout_id, &path)?;
        let indexed = self.indexed_meta(checkout_id, &path)?;
        let force_rehash = mode.force_rehash || indexed.needs_verification();
        let (inspected, same_stat_forced) =
            meta::inspect_for_hash_forced(&host, indexed.meta(), force_rehash)
                .map_err(SlaveError::io(&host))?;
        let mut unverified = VerificationBatch::default();
        if same_stat_forced && !indexed.needs_verification() {
            unverified.mark(ck.clone(), path.clone());
        }
        let mut staged = Vec::new();
        let mut batch = PlannedBatch::default();
        let res = (|| -> Result<(), SlaveError> {
            let walked = self.apply_inspected_dirty(
                checkout_id,
                &ck,
                path,
                mode,
                indexed.into_meta(),
                inspected,
                StageMode::Direct(&mut staged),
                &mut unverified,
                &mut batch,
            )?;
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
                self.outbound.release(claim_id);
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
                    self.outbound.release(claim_id);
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
                    batch.push_claim(claim_id);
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
                        self.outbound.release(claim_id);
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
                        batch.push_claim(claim_id);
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
                        self.outbound.release(claim_id);
                        released_transient = true;
                    }
                }
            }
        }
        Ok(released_transient)
    }

    pub(super) fn note_removed_into(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        batch: &mut PlannedBatch,
    ) -> Result<bool, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        if is_reserved(&central, path) {
            return Ok(false);
        }
        let host = self.host_for(checkout_id, path)?;
        if meta::still_present(&host).map_err(SlaveError::io(&host))? {
            return Ok(false);
        }
        let deferred = self.reconcile_delete_into(checkout_id, path, batch)?;
        Ok(!deferred)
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
            if policy.outbound == OutboundMode::Steady {
                if let Some(basis) = self.last_synced(checkout_id, path)? {
                    let ck = self.checkout(checkout_id)?.id.clone();
                    let transfer_id = self.alloc_transfer_id();
                    let mut remaining = HashMap::with_capacity(1);
                    remaining.insert(transfer_id, (path.clone(), None));
                    if let Some(claim_id) =
                        self.outbound
                            .record_delete(checkout_id, path.clone(), remaining)
                    {
                        batch.push_claim(claim_id);
                    }
                    batch.plan.send.push(ProtocolMessage::Delete {
                        transfer_id,
                        checkout_id: checkout_id.into(),
                        path: path.clone(),
                        basis,
                    });
                    batch.push_deferred_index(DeferredIndexOp::Delete {
                        checkout_id: checkout_id.into(),
                        ck,
                        path: path.clone(),
                        clear_unverified_only: true,
                    });
                    return Ok(true);
                }
            }
            return Ok(false);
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
                });
                if policy.can_emit_recovery_delete {
                    let transfer_id = self.alloc_transfer_id();
                    if let Some(claim_id) = self.register_recovery_delete(
                        transfer_id,
                        checkout_id,
                        epoch_id,
                        path.clone(),
                    ) {
                        batch.push_claim(claim_id);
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
                });
                return Ok(true);
            }
            OutboundMode::Steady => {}
        }
        let entries = if previous.is_dir() {
            let mut entries = self.store.range_meta(&ck, path).map_err(SlaveError::index)?;
            entries.sort_by_key(|(entry_path, _)| std::cmp::Reverse(entry_path.depth()));
            entries
        } else {
            vec![(path.clone(), previous)]
        };
        let mut msgs = Vec::with_capacity(entries.len());
        let mut remaining = HashMap::with_capacity(entries.len());
        for (entry_path, entry_meta) in entries {
            if self.outbound_mode(checkout_id, &entry_path) != OutboundMode::Steady {
                continue;
            }
            let basis = self
                .last_synced(checkout_id, &entry_path)?
                .unwrap_or_else(|| file_node(&entry_meta));
            let dir_basis = entry_meta.is_dir().then_some(DirCasBasis {
                basis,
                mode: entry_meta.mode(),
                retried: false,
            });
            let transfer_id = self.alloc_transfer_id();
            remaining.insert(transfer_id, (entry_path.clone(), dir_basis));
            msgs.push(ProtocolMessage::Delete {
                transfer_id,
                checkout_id: checkout_id.into(),
                path: entry_path,
                basis,
            });
        }
        batch.push_deferred_index(DeferredIndexOp::Delete {
            checkout_id: checkout_id.into(),
            ck,
            path: path.clone(),
            clear_unverified_only: false,
        });
        if let Some(claim_id) = self
            .outbound
            .record_delete(checkout_id, path.clone(), remaining)
        {
            batch.push_claim(claim_id);
        }
        batch.plan.send.extend(msgs);
        Ok(true)
    }
}
