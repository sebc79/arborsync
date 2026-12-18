use std::collections::{BTreeMap, HashSet};
use std::io;

use crate::apply;
use crate::crawl::{
    DirListPage, RescanStat, RescanStated, RescanWalk, STEP_BUDGET, WalkError, Walked,
};
use crate::hash::ContentHash;
use crate::hashing::{HashKey, HashNeed};
use crate::index;
use crate::merkle::{DirChild, file_node};
use crate::meta::{self, DirMetadata, EntryKind, FileMetadata, Inspected};
use crate::path::{CanonicalPath, EntryName, confine_host, join_central};
use crate::protocol::{OperationId, ProtocolMessage};
use crate::rules::{LocalReconcileState, TreeAuthority, WalkAction, decide_under};
use crate::storage::DurableOutboundOp;
use crate::storage::{CheckoutId, IndexedMeta, VerificationBatch};

use super::local::{DeferredIndexOp, PlannedBatch};
use super::operations::LockKind;
use super::outbound::{Admission, DirtyMode, OutboundIntent};
use super::{RemoveOutcome, Reply, SidecarPolicy, Slave, SlaveError, is_reserved};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EnsuredDir {
    /// A real directory was verified on disk and indexed.
    Ready,
    /// A concurrent local modification displaced or removed the directory
    /// before index commitment; the index was NOT mutated, safe rollback
    /// ran, and the path was scheduled for forced re-observation.
    Diverged,
}

impl Slave {
    pub fn crawl_pending(&self) -> bool {
        self.crawl.pending()
    }

    /// Leftover dir-list pages must not enqueue more asks while a fulfill is
    /// in flight. Rescan hashing can still step; those announces are not pages.
    pub fn should_step_crawl(&self, serving: bool) -> bool {
        self.crawl.runnable() && !(serving && self.crawl.has_pages())
    }

    pub fn crawl_step(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut batch = PlannedBatch::default();
        if let Err(err) = self.step_crawl_into(STEP_BUDGET, &mut batch) {
            self.rollback_planned_batch(batch);
            return Err(err);
        }
        let plan = self.publish_planned_batch(batch)?;
        self.pending_hash.extend(plan.hash);
        for msg in &plan.send {
            self.status.outbound(None, msg);
        }
        Ok(plan.send)
    }

    pub fn crawl_has_pages(&self) -> bool {
        self.crawl.has_pages()
    }

    pub fn rescan_wants_stat(&self) -> bool {
        self.crawl
            .front_rescan()
            .is_some_and(RescanWalk::wants_stat)
    }

    pub fn take_rescan_stats(&mut self) -> Result<Vec<RescanStat>, SlaveError> {
        let Some(walk) = self.crawl.front_rescan_mut() else {
            return Ok(Vec::new());
        };
        let ck = walk.ck.clone();
        let read_txn = self.store.begin_read().map_err(SlaveError::index)?;
        walk.take_unstated(STEP_BUDGET, |path| read_txn.get_indexed_meta(&ck, path))
            .map_err(into_slave_walk_err)
    }

    pub fn abort_rescan(&mut self, checkout_id: &str) {
        if let Err(err) = self.persist_in_flight_obligations(Some(checkout_id)) {
            log::warn!("persist unresolved hashes on abort_rescan {checkout_id}: {err}");
        }
        self.crawl.drop_rescan(checkout_id);
        self.invalidate_hash_checkout(checkout_id);
    }

    pub fn apply_rescan_stats(
        &mut self,
        done: Vec<RescanStated>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        if self.crawl.front_rescan().is_none() {
            return Ok(Vec::new());
        }
        let front_id = self
            .crawl
            .front_rescan()
            .expect("front checked")
            .checkout_id
            .clone();
        let root_check = {
            let ck = self.checkout(&front_id)?;
            let walk = self.crawl.front_rescan().expect("front checked");
            if !walk.root_handle.same_root(&ck.root_handle) {
                Err(SlaveError::Io {
                    path: ck.local.clone(),
                    source: io::Error::other("rescan walk root handle detached from checkout"),
                })
            } else {
                ck.root_handle
                    .verify_live_root()
                    .map_err(SlaveError::io(&ck.local))
            }
        };
        if let Err(err) = root_check {
            self.abort_rescan(&front_id);
            return Err(err);
        }
        let mut batch = PlannedBatch::default();
        let mut first_err: Option<SlaveError> = None;
        for stated in done {
            let outcome = {
                let Some(walk) = self.crawl.front_rescan_mut() else {
                    break;
                };
                if stated.walk_id() != walk.id || stated.checkout_id() != walk.checkout_id {
                    None
                } else {
                    Some(walk.apply_stated(stated))
                }
            };
            let Some(outcome) = outcome else {
                continue;
            };
            match outcome {
                Ok(Some(row)) => {
                    if first_err.is_none() {
                        if let Err(err) =
                            self.absorb_walked_into(&front_id, std::iter::once(row), &mut batch)
                        {
                            first_err = Some(err);
                        }
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(into_slave_walk_err(err));
                    }
                }
            }
        }
        if let Some(err) = first_err {
            self.rollback_planned_batch(batch);
            self.abort_rescan(&front_id);
            return Err(err);
        }
        if let Some(walk) = self.crawl.take_finished_rescan() {
            batch.finished_rescans.push(walk);
            batch.check_convergence = true;
        }
        let plan = self.publish_planned_batch(batch)?;
        self.pending_hash.extend(plan.hash);
        for msg in &plan.send {
            self.status.outbound(None, msg);
        }
        Ok(plan.send)
    }

    pub fn request_rescan(&mut self, checkout_id: &str) -> Result<(), SlaveError> {
        self.start_rescan(checkout_id)
    }

    pub fn finish_crawl(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        self.drain_crawl_until(|s| s.crawl.pending() || !s.pending_hash.is_empty())
    }

    pub fn rescan(&mut self, checkout_id: &str) -> Result<Vec<ProtocolMessage>, SlaveError> {
        self.start_rescan(checkout_id)?;
        self.drain_crawl_until(|s| s.crawl.has_rescan())
    }

    /// Synchronously drain queued hash jobs and crawl steps while `keep_going`
    /// holds.
    ///
    /// Pre-existing `pending_hash` jobs are drained BEFORE stepping the crawl so
    /// forced-rehash work (for example from `on_commit_diverged` on a
    /// same-size/same-mtime replacement) commits into `redb` and releases its
    /// `Hashing` claim before `RescanWalk` inspects the path or emits a
    /// `RootReport`. Breaks cleanly when no local hash jobs remain and the
    /// front crawl item is blocked on externally held hash or stat work.
    fn drain_crawl_until(
        &mut self,
        mut keep_going: impl FnMut(&Self) -> bool,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut outer = PlannedBatch::default();
        let mut pumped_outbound = false;
        let res = (|| -> Result<(), SlaveError> {
            loop {
                let mut pending = self.take_hash_jobs();
                pending.extend(std::mem::take(&mut outer.plan.hash));
                if !pending.is_empty() {
                    self.drain_hash_jobs_into(pending, &mut outer)?;
                    pumped_outbound = true;
                    continue;
                }
                if !pumped_outbound {
                    pumped_outbound = true;
                    self.pump_outbound_batch_into(None, &mut outer)?;
                    if !outer.plan.hash.is_empty() || !self.pending_hash.is_empty() {
                        continue;
                    }
                }
                if !keep_going(self) {
                    break;
                }
                if !self.crawl.runnable() {
                    break;
                }
                self.step_crawl_into(usize::MAX, &mut outer)?;
                let jobs = std::mem::take(&mut outer.plan.hash);
                if !jobs.is_empty() {
                    self.drain_hash_jobs_into(jobs, &mut outer)?;
                }
            }
            Ok(())
        })();
        if let Err(err) = res {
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

    pub(super) fn on_subscribe_reject(
        &mut self,
        reason: String,
        denied_centrals: Vec<CanonicalPath>,
    ) -> Result<Reply, SlaveError> {
        for central in denied_centrals {
            log::warn!("subscribe rejected {}: {reason}", central.as_str());
            self.denied_centrals.insert(central);
        }
        if self
            .cfg
            .checkouts()
            .iter()
            .any(|checkout| !self.denied_centrals.contains(checkout.central()))
        {
            Ok(Reply::Send(vec![self.subscribe_message()]))
        } else {
            Ok(Reply::Hangup { reason })
        }
    }

    pub(super) fn on_subscribe_ack(&mut self) -> Result<Reply, SlaveError> {
        self.persist_in_flight_obligations(None)?;
        self.subscribed = true;
        self.outbound.clear_session();
        self.invalidate_all_hashes();
        let ids = self.sorted_checkout_ids();
        let mut batch = PlannedBatch::default();
        let res = (|| -> Result<Vec<String>, SlaveError> {
            let restored = self.restore_pending_outbound_into(&mut batch)?;
            if restored || !self.outbound.rename_hints.is_empty() {
                self.pump_outbound_batch_into(None, &mut batch)?;
            }
            for id in &ids {
                self.start_rescan(id)?;
            }
            self.step_crawl_into(STEP_BUDGET, &mut batch)?;
            let still_rescanning: Vec<String> = ids
                .into_iter()
                .filter(|id| self.crawl.rescanning(id))
                .collect();
            if self
                .checkouts
                .values()
                .any(|ck| !ck.quarantined_prefixes.is_empty())
            {
                batch.plan.send.push(self.epoch_report());
            }
            batch.check_convergence = true;
            Ok(still_rescanning)
        })();
        let still_rescanning = match res {
            Ok(ids) => ids,
            Err(err) => {
                self.rollback_planned_batch(batch);
                return Err(err);
            }
        };
        let plan = self.publish_planned_batch(batch)?;
        self.pending_hash.extend(plan.hash);
        let reports = if !still_rescanning.is_empty() {
            self.root_reports_for(&still_rescanning)?
        } else {
            Vec::new()
        };
        let out = if reports.is_empty() {
            plan.send
        } else {
            let mut out = reports;
            out.extend(plan.send);
            out
        };
        Ok(Reply::Send(out))
    }

    fn root_reports_for(&self, ids: &[String]) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let (ck, central) = self.checkout_id_central(id)?;
            if !self.is_central_covered_by_recovery(id) {
                out.push(self.root_report(id, &ck, &central)?);
            }
        }
        Ok(out)
    }

    pub(super) fn root_report(
        &self,
        checkout_id: &str,
        ck: &CheckoutId,
        path: &CanonicalPath,
    ) -> Result<ProtocolMessage, SlaveError> {
        Ok(ProtocolMessage::RootReport {
            root: index::subtree_root(&self.store, ck, path).map_err(SlaveError::index)?,
            path: path.clone(),
            checkout_id: checkout_id.into(),
        })
    }

    pub(super) fn on_root_ack(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        matched: bool,
    ) -> Result<Reply, SlaveError> {
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        if !matched {
            if let Some(msgs) = self.handle_recovery_root_ack_mismatch(checkout_id, &path)? {
                return Ok(Reply::Send(msgs));
            }
        }
        let _ = self.outbound.advance_reconcile_round(checkout_id);
        if matched {
            if !self
                .store
                .has_any_pending_outbound(&ck)
                .map_err(SlaveError::index)?
            {
                self.outbound.clear_ready_journal_ops(checkout_id);
                return Ok(Reply::Send(Vec::new()));
            }
            let mut batch = PlannedBatch::default();
            let res = (|| -> Result<(), SlaveError> {
                let entries = self
                    .store
                    .list_pending_outbound(&ck)
                    .map_err(SlaveError::index)?;
                let present_ops: HashSet<OperationId> =
                    entries.iter().map(|(_, op)| op.op_id()).collect();
                self.outbound
                    .retain_ready_journal_ops(checkout_id, |op_id| present_ops.contains(&op_id));
                let scheduled =
                    self.restore_pending_entries_into(checkout_id, entries, &mut batch)?;
                if scheduled {
                    self.pump_outbound_batch_into(None, &mut batch)?;
                }
                Ok(())
            })();
            if let Err(err) = res {
                self.rollback_planned_batch(batch);
                return Err(err);
            }
            let plan = self.publish_planned_batch(batch)?;
            self.pending_hash.extend(plan.hash);
            return Ok(Reply::Send(plan.send));
        }
        let req_path = if central.covers(&path) { path } else { central };
        let queued: HashSet<OperationId> = self
            .outbound
            .ready_journal_ops(checkout_id)
            .cloned()
            .unwrap_or_default();
        if queued.is_empty() {
            return Ok(Reply::Send(vec![dir_list_request(checkout_id, req_path)]));
        }
        if !self
            .store
            .has_any_pending_outbound(&ck)
            .map_err(SlaveError::index)?
        {
            self.outbound.clear_ready_journal_ops(checkout_id);
            return Ok(Reply::Send(vec![dir_list_request(checkout_id, req_path)]));
        }
        let mut batch = PlannedBatch::default();
        let res = (|| -> Result<(), SlaveError> {
            let all_entries = self
                .store
                .list_pending_outbound(&ck)
                .map_err(SlaveError::index)?;
            let present_ops: HashSet<OperationId> =
                all_entries.iter().map(|(_, op)| op.op_id()).collect();
            self.outbound
                .retain_ready_journal_ops(checkout_id, |op_id| present_ops.contains(&op_id));
            let queued_entries: Vec<(CanonicalPath, DurableOutboundOp)> = all_entries
                .iter()
                .filter(|(_, op)| queued.contains(&op.op_id()))
                .cloned()
                .collect();
            if !queued_entries.is_empty() {
                let dir_delete_roots: Vec<CanonicalPath> = queued_entries
                    .iter()
                    .filter_map(|(p, op)| match op {
                        DurableOutboundOp::Delete(del) if del.basis().is_dir() => Some(p.clone()),
                        _ => None,
                    })
                    .collect();
                let entries: Vec<(CanonicalPath, DurableOutboundOp)> = if dir_delete_roots.is_empty()
                {
                    queued_entries
                } else {
                    all_entries
                        .into_iter()
                        .filter(|(p, op)| {
                            queued.contains(&op.op_id())
                                || dir_delete_roots.iter().any(|root| root.covers(p))
                        })
                        .collect()
                };
                let scheduled =
                    self.restore_pending_entries_into(checkout_id, entries, &mut batch)?;
                if scheduled {
                    self.pump_outbound_batch_into(None, &mut batch)?;
                }
            }
            batch.plan.send.push(dir_list_request(checkout_id, req_path));
            Ok(())
        })();
        if let Err(err) = res {
            self.rollback_planned_batch(batch);
            return Err(err);
        }
        let plan = self.publish_planned_batch(batch)?;
        self.pending_hash.extend(plan.hash);
        Ok(Reply::Send(plan.send))
    }

    pub(super) fn on_dir_list(
        &mut self,
        checkout_id: String,
        path: CanonicalPath,
        after: Option<EntryName>,
        entries: Vec<DirChild>,
        more: bool,
    ) -> Result<Reply, SlaveError> {
        self.outbound.remove_inbound_pull(&checkout_id, &path);
        if self.maybe_materialize_sealed_dir(&checkout_id, &path)? == EnsuredDir::Diverged {
            let mut batch = PlannedBatch::default();
            let res = (|| -> Result<(), SlaveError> {
                self.pump_outbound_batch_into(None, &mut batch)?;
                self.step_crawl_into(STEP_BUDGET, &mut batch)?;
                batch.check_convergence = true;
                Ok(())
            })();
            if let Err(err) = res {
                self.rollback_planned_batch(batch);
                return Err(err);
            }
            let plan = self.publish_planned_batch(batch)?;
            self.pending_hash.extend(plan.hash);
            return Ok(Reply::Send(plan.send));
        }
        let ck = self.checkout(&checkout_id)?.id.clone();
        let page_end = entries
            .last()
            .map(|child| child.name().as_str().to_string());
        let local = if more && page_end.is_none() {
            Vec::new()
        } else {
            let until = more.then_some(page_end.as_deref()).flatten();
            index::list_children_range(&self.store, &ck, &path, after.as_ref(), until)
                .map_err(SlaveError::index)?
        };

        let mut by_name: BTreeMap<String, (Option<DirChild>, Option<DirChild>)> = BTreeMap::new();
        for child in local {
            by_name.insert(child.name().as_str().to_string(), (Some(child), None));
        }
        for child in entries {
            let key = child.name().as_str().to_string();
            match by_name.entry(key) {
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    slot.get_mut().1 = Some(child);
                }
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert((None, Some(child)));
                }
            }
        }

        self.crawl.push_page(DirListPage::from_merge(
            checkout_id,
            path,
            after,
            more,
            page_end,
            by_name,
        ));
        let mut batch = PlannedBatch::default();
        if let Err(err) = self.step_crawl_into(STEP_BUDGET, &mut batch) {
            self.rollback_planned_batch(batch);
            return Err(err);
        }
        batch.check_convergence = true;
        let plan = self.publish_planned_batch(batch)?;
        self.pending_hash.extend(plan.hash);
        Ok(Reply::Send(plan.send))
    }

    pub(super) fn ensure_local_dir(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<EnsuredDir, SlaveError> {
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        let host = confine_host(&local, &relative)?;
        let default_dir = DirMetadata::new(0, 0o040755);

        // Step 1: Attempt conditional creation via the no-replace mutation layer
        // (never calling raw `fs::create_dir_all`, which follows symlinks).
        let validated = match apply::PreparedMutation::execute(
            &local,
            &relative,
            apply::Mutation::Create(apply::PreparedEntry::Dir(default_dir)),
            apply::DisplacedDisposition::DisposableTrash,
            None,
        )? {
            apply::TxOutcome::Ready(validated) => validated,
            apply::TxOutcome::Diverged(obs) => {
                // Existing real directory on disk: preserve it and its children
                // untouched, only ensuring its verified DirMetadata is indexed.
                if let Some(existing_dir) = obs.as_meta().and_then(FileMetadata::as_dir) {
                    self.index_ensured_dir(checkout_id, path, existing_dir)?;
                    return Ok(EnsuredDir::Ready);
                }
                if matches!(obs, apply::ObservedEntry::NonDirAncestor) {
                    return Err(SlaveError::Io {
                        path: host,
                        source: io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "cannot create directory under non-directory ancestor",
                        ),
                    });
                }
                if matches!(obs, apply::ObservedEntry::Unreadable)
                    && !self.suppress_sidecar(checkout_id, path)
                {
                    return Err(self.unreadable_err(checkout_id, path)?);
                }

                // Unexpected non-directory occupant (e.g. unindexed local symlink
                // pointing to a directory, dangling symlink, or regular file):
                // replace with a real directory while preserving the displaced
                // occupant as a conflict sidecar before committing the index.
                let disposition = if self.suppress_sidecar(checkout_id, path) {
                    apply::DisplacedDisposition::DisposableTrash
                } else {
                    apply::DisplacedDisposition::PreserveAsConflict {
                        canonical_path: path.clone(),
                    }
                };
                match apply::PreparedMutation::execute(
                    &local,
                    &relative,
                    apply::Mutation::ForceInstall(apply::PreparedEntry::Dir(default_dir)),
                    disposition,
                    None,
                )? {
                    apply::TxOutcome::Ready(validated) => validated,
                    apply::TxOutcome::Diverged(_) => {
                        unreachable!("ForceInstall(Dir) never diverges")
                    }
                }
            }
        };

        if let Some(displaced) = validated.displaced() {
            if let Err(err) = self.preserve_displaced(
                checkout_id,
                path,
                displaced,
                Some(EntryKind::Dir),
                ContentHash::ZERO,
                SidecarPolicy::AlwaysIfDiffers,
            ) {
                if let Err(rb_err) = validated.rollback() {
                    log::error!(
                        "slave ensure_local_dir rollback failed after preserve_displaced error ({err}): {rb_err}"
                    );
                }
                return Err(err);
            }
        }

        let ck = self.checkout(checkout_id)?.id.clone();
        let (committed, indexed_ancestors) = match validated.commit_with(|mutation_id, obs| {
            let apply::InstalledObservation::Dir(dir_meta) = obs else {
                unreachable!("ensure_local_dir installs a directory");
            };
            let dir_file_meta = dir_meta.into_file_metadata();
            let need_index = self.meta(checkout_id, path)?.as_ref() != Some(&dir_file_meta);
            if !need_index {
                if let Some(id) = mutation_id {
                    self.store
                        .write_batch(|batch| batch.put_committed_mutation(id))
                        .map_err(SlaveError::index)?;
                }
                return Ok(None);
            }
            let missing_ancestors = self.collect_missing_ancestors(checkout_id, path)?;
            let mut changes: Vec<index::LeafChange<'_>> =
                Vec::with_capacity(missing_ancestors.len() + 1);
            for (dir, meta) in &missing_ancestors {
                changes.push(index::LeafChange {
                    path: dir,
                    meta: Some(meta),
                    last_synced: index::LastSynced::Keep,
                });
            }
            changes.push(index::LeafChange {
                path,
                meta: Some(&dir_file_meta),
                last_synced: index::LastSynced::Keep,
            });
            index::commit_leaves_with_hook(
                &self.store,
                &ck,
                changes.iter().copied(),
                |batch| {
                    if let Some(id) = mutation_id {
                        batch.put_committed_mutation(id)?;
                    }
                    Ok(())
                },
            )
            .map_err(SlaveError::index)?;
            Ok(Some(missing_ancestors))
        }) {
            Ok(apply::CommitOutcome::Committed(committed, indexed_ancestors)) => {
                (committed, indexed_ancestors)
            }
            Ok(apply::CommitOutcome::Diverged) => {
                self.on_commit_diverged(checkout_id, &[path]);
                return Ok(EnsuredDir::Diverged);
            }
            Err(err) => return Err(err.into_error_logged("slave ensure_local_dir")),
        };
        if let Some(missing_ancestors) = indexed_ancestors {
            for (dir, meta) in &missing_ancestors {
                self.invalidate_hash_for_write(checkout_id, dir, meta.is_dir());
            }
            self.invalidate_hash_for_write(checkout_id, path, true);
        } else {
            self.clear_unresolved(checkout_id, path)?;
        }
        committed.reclaim_with_store(&self.store)?;
        Ok(EnsuredDir::Ready)
    }

    fn index_ensured_dir(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        dir_meta: DirMetadata,
    ) -> Result<(), SlaveError> {
        let dir_file_meta = dir_meta.into_file_metadata();
        if self.meta(checkout_id, path)?.as_ref() == Some(&dir_file_meta) {
            self.clear_unresolved(checkout_id, path)?;
            return Ok(());
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        let missing_ancestors = self.collect_missing_ancestors(checkout_id, path)?;
        let mut changes: Vec<index::LeafChange<'_>> =
            Vec::with_capacity(missing_ancestors.len() + 1);
        for (dir, meta) in &missing_ancestors {
            changes.push(index::LeafChange {
                path: dir,
                meta: Some(meta),
                last_synced: index::LastSynced::Keep,
            });
        }
        changes.push(index::LeafChange {
            path,
            meta: Some(&dir_file_meta),
            last_synced: index::LastSynced::Keep,
        });
        index::commit_leaves(&self.store, &ck, changes).map_err(SlaveError::index)?;
        for (dir, meta) in &missing_ancestors {
            self.invalidate_hash_for_write(checkout_id, dir, meta.is_dir());
        }
        self.invalidate_hash_for_write(checkout_id, path, true);
        Ok(())
    }

    pub(super) fn start_rescan(&mut self, checkout_id: &str) -> Result<(), SlaveError> {
        if self.crawl.rescanning(checkout_id) {
            return Ok(());
        }
        let (ck, root_handle, central) = {
            let checkout = self.checkout(checkout_id)?;
            (
                checkout.id.clone(),
                checkout.root_handle.clone(),
                checkout.central.clone(),
            )
        };
        let indexed = self
            .store
            .get_indexed_meta(&ck, &central)
            .map_err(SlaveError::index)?;
        let root = match self
            .checkout_fs(checkout_id)?
            .collect_for_rescan_status(&central, indexed.cache_hint())?
        {
            meta::Collected::Present(meta) => {
                if meta.is_dir() {
                    self.clear_unresolved(checkout_id, &central)?;
                } else {
                    self.clear_unresolved_prefix(checkout_id, &central)?;
                }
                Some(meta)
            }
            meta::Collected::Absent | meta::Collected::Obstructed(_) => {
                self.clear_unresolved_prefix(checkout_id, &central)?;
                None
            }
            meta::Collected::Skipped => {
                self.mark_unresolved(checkout_id, &central)?;
                None
            }
        };
        let previous = indexed.into_meta();
        self.crawl.push_rescan(RescanWalk::begin(
            checkout_id.into(),
            ck,
            root_handle,
            central,
            CanonicalPath::root(),
            root,
            previous,
        )?);
        for path in self.outbound.active_hashing_paths(checkout_id) {
            self.crawl.defer_to_hash(checkout_id, &path);
        }
        Ok(())
    }

    pub(super) fn step_crawl_into(
        &mut self,
        budget: usize,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        if self.crawl.has_pages() {
            return self.step_dir_list_into(budget, batch);
        }
        self.step_rescan_into(budget, batch)
    }

    fn step_rescan_into(
        &mut self,
        budget: usize,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        let Some(checkout_id) = self
            .crawl
            .front_rescan()
            .map(|walk| walk.checkout_id.clone())
        else {
            return Ok(());
        };
        let root_check = {
            let ck = self.checkout(&checkout_id)?;
            let walk = self.crawl.front_rescan().expect("front checked");
            if !walk.root_handle.same_root(&ck.root_handle) {
                Err(SlaveError::Io {
                    path: ck.local.clone(),
                    source: io::Error::other("rescan walk root handle detached from checkout"),
                })
            } else {
                ck.root_handle
                    .verify_live_root()
                    .map_err(SlaveError::io(&ck.local))
            }
        };
        if let Err(err) = root_check {
            self.abort_rescan(&checkout_id);
            return Err(err);
        }
        let walk = self.crawl.front_rescan_mut().expect("front checked");
        let ck = walk.ck.clone();
        let newly = {
            let read_txn = self.store.begin_read().map_err(SlaveError::index)?;
            match walk
                .collect(budget, |path| read_txn.get_indexed_meta(&ck, path))
                .map_err(into_slave_walk_err)
            {
                Ok(newly) => newly,
                Err(err) => {
                    drop(read_txn);
                    self.abort_rescan(&checkout_id);
                    return Err(err);
                }
            }
        };
        if let Err(err) = self.absorb_walked_into(&checkout_id, newly, batch) {
            self.abort_rescan(&checkout_id);
            return Err(err);
        }
        let Some(walk) = self.crawl.take_finished_rescan() else {
            return Ok(());
        };
        batch.finished_rescans.push(walk);
        batch.check_convergence = true;
        Ok(())
    }

    fn absorb_walked_into(
        &mut self,
        checkout_id: &str,
        newly: impl IntoIterator<Item = Walked>,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        let ck = self.checkout(checkout_id)?.id.clone();
        let mut unverified = VerificationBatch::default();
        let res = (|| -> Result<(), SlaveError> {
            for row in newly {
                match row {
                    Walked::Ready(path, found, previous) => {
                        if self.outbound.has_hashing(checkout_id, &path) {
                            self.crawl.defer_to_hash(checkout_id, &path);
                            continue;
                        }
                        if self.admit_outbound_intent_into(
                            checkout_id,
                            &ck,
                            OutboundIntent::ReconcileAnnounce {
                                path: &path,
                                kind: found.kind(),
                                node: file_node(&found),
                            },
                            batch,
                        )? == Admission::Blocked
                        {
                            self.outbound
                                .mark_dirty(checkout_id, path.clone(), DirtyMode::FORCED_SUBTREE);
                            if let Some(walk) = self.crawl.rescan_for_mut(checkout_id) {
                                walk.found.remove(&path);
                            }
                            continue;
                        }
                        if found.is_file() && self.is_unresolved(checkout_id, &path)? {
                            if let Some(walk) = self.crawl.rescan_for_mut(checkout_id) {
                                walk.found.remove(&path);
                            }
                            if self.outbound.is_blocked(checkout_id, &path, LockKind::Subtree) {
                                self.outbound
                                    .mark_dirty(checkout_id, path, DirtyMode::FORCED_SUBTREE);
                                continue;
                            }
                            let target = self.checkout_fs(checkout_id)?.target(&path)?;
                            let current = self.meta(checkout_id, &path)?;
                            let need = HashNeed {
                                key: HashKey::Checkout {
                                    id: checkout_id.into(),
                                    path,
                                },
                                target,
                                previous: current,
                                generation: 0,
                            };
                            batch.extend_from(self.enqueue_hash(need));
                            continue;
                        }
                        let current = self.meta(checkout_id, &path)?;
                        if current != previous {
                            if let Some(walk) = self.crawl.rescan_for_mut(checkout_id) {
                                walk.found.remove(&path);
                            }
                            continue;
                        }
                        let index_updated = self.announce_new_to_index(
                            checkout_id,
                            path.clone(),
                            found.clone(),
                            batch,
                        )?;
                        if !index_updated {
                            if found.is_dir() {
                                unverified.clear_exact(ck.clone(), path.clone());
                            } else if found.is_symlink() {
                                unverified.clear_prefix(ck.clone(), path.clone());
                            }
                        }
                        if index_updated {
                            if let Some(walk) = self.crawl.rescan_for_mut(checkout_id) {
                                if let Some(entry) = walk.found.get_mut(&path) {
                                    entry.expected = Some(found);
                                }
                            }
                        }
                    }
                    Walked::Needs(need) => {
                        if let HashKey::Checkout { id, path } = &need.key {
                            if self.outbound.has_hashing(id, path) {
                                self.crawl.defer_to_hash(id, path);
                                continue;
                            }
                            if self.admit_outbound_intent_into(
                                id,
                                &ck,
                                OutboundIntent::AnnounceEntry(path),
                                batch,
                            )? == Admission::Blocked
                            {
                                self.outbound
                                    .mark_dirty(id, path.clone(), DirtyMode::FORCED_SUBTREE);
                                if let Some(walk) = self.crawl.rescan_for_mut(checkout_id) {
                                    walk.awaiting_hash.remove(path);
                                }
                                continue;
                            }
                        }
                        batch.extend_from(self.enqueue_hash(need));
                    }
                    Walked::Skipped(path) => {
                        unverified.mark(ck.clone(), path);
                    }
                }
            }
            unverified
                .commit_marks(&self.store)
                .map_err(SlaveError::index)?;
            unverified
                .commit_clears(&self.store)
                .map_err(SlaveError::index)?;
            Ok(())
        })();
        if let Err(err) = res {
            if unverified.has_marks() {
                if let Err(mark_err) = unverified.commit_marks(&self.store) {
                    log::warn!("persist skipped hashes on absorb_walked error: {mark_err}");
                }
            }
            return Err(err);
        }
        Ok(())
    }

    fn step_dir_list_into(
        &mut self,
        budget: usize,
        planned: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        let (checkout_id, parent, batch, next) = {
            let Some(page) = self.crawl.front_page_mut() else {
                return Ok(());
            };
            let checkout_id = page.checkout_id.clone();
            let parent = page.path.clone();
            let after = page.after.clone();
            let more = page.more;
            let page_end = page.page_end.clone();
            let mut batch = Vec::new();
            let mut used = 0;
            while used < budget {
                let Some((entry, (slave_child, master_child))) = page.remaining.pop_front() else {
                    break;
                };
                if after
                    .as_ref()
                    .is_some_and(|cursor| entry.as_str() <= cursor.as_str())
                {
                    continue;
                }
                if more
                    && page_end
                        .as_ref()
                        .is_none_or(|end| entry.as_str() > end.as_str() && master_child.is_none())
                {
                    continue;
                }
                used += 1;
                batch.push((entry, slave_child, master_child));
            }
            let finished = page.remaining.is_empty();
            let next = if finished {
                page.next_page_request()
            } else {
                None
            };
            (checkout_id, parent, batch, next)
        };
        self.crawl.pop_page_if_empty();
        for (entry, slave_child, master_child) in batch {
            self.apply_dir_child(
                &checkout_id,
                &parent,
                &entry,
                slave_child.as_ref(),
                master_child.as_ref(),
                planned,
            )?;
        }
        if let Some(next) = next {
            planned.plan.send.push(next);
        } else if !self.crawl.has_pages() {
            planned.check_convergence = true;
        }
        Ok(())
    }

    fn apply_dir_child(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        entry: &str,
        slave_child: Option<&DirChild>,
        master_child: Option<&DirChild>,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        self.outbound.reap_dead_inbound_meta();
        let child_path = join_central(path, entry)?;
        let central = self.checkout(checkout_id)?.central.clone();
        if is_reserved(&central, &child_path) {
            return Ok(());
        }
        let policy = self.path_policy(checkout_id, &child_path);
        if policy.quarantined
            || self
                .outbound
                .has_subtree_rename_or_delete(checkout_id, &child_path)
        {
            return Ok(());
        }
        let authority = policy.tree_authority;
        if policy.source_shielded && authority != TreeAuthority::PushSource {
            return Ok(());
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        let last_synced = self.last_synced(checkout_id, &child_path)?;
        let local_indexed = self.indexed_meta(checkout_id, &child_path)?;
        let local_meta = local_indexed.meta();
        let local_file = local_meta.map(file_node);
        let local_state = match local_file {
            Some(node) => LocalReconcileState::Present(node),
            None => match self
                .store
                .get_pending_outbound(&ck, &child_path)
                .map_err(SlaveError::index)?
            {
                Some(DurableOutboundOp::Delete(_)) => LocalReconcileState::PendingDelete,
                Some(DurableOutboundOp::Rename(_)) => LocalReconcileState::PendingRename,
                None => LocalReconcileState::Absent,
            },
        };
        match decide_under(
            authority,
            slave_child,
            master_child,
            last_synced,
            local_state,
        ) {
            WalkAction::Matched => {}
            WalkAction::Recurse => batch
                .plan
                .send
                .push(dir_list_request(checkout_id, child_path)),
            WalkAction::ReplayPending => {
                let entries = self
                    .store
                    .range_pending_outbound(&ck, &child_path)
                    .map_err(SlaveError::index)?;
                if self.restore_pending_entries_into(checkout_id, entries, batch)? {
                    self.pump_outbound_batch_into(None, batch)?;
                }
            }
            WalkAction::Pull => {
                if self.crawl.rescanning(checkout_id)
                    && self.rescan_path_unindexed_or_dirty(
                        checkout_id,
                        &child_path,
                        &local_indexed,
                    )?
                {
                    return Ok(());
                }
                let master_dir = matches!(master_child, Some(DirChild::Directory { .. }));
                if !master_dir
                    && self.outbound.has_active_inbound_pull_or_matching(
                        checkout_id,
                        &child_path,
                        master_child,
                    )
                {
                    return Ok(());
                }
                if authority == TreeAuthority::Restore {
                    self.sidecar_diverged(checkout_id, &child_path)?;
                }
                let slave_dir = matches!(slave_child, Some(DirChild::Directory { .. }));
                if slave_child.is_some()
                    && master_dir != slave_dir
                    && self.drop_local(checkout_id, &child_path)? == RemoveOutcome::Diverged
                {
                    batch.extend_from(self.pump_outbound_batch(None)?);
                    return Ok(());
                }
                if master_dir {
                    match self.ensure_local_dir(checkout_id, &child_path)? {
                        EnsuredDir::Ready => {
                            self.clear_convergence_cache(checkout_id);
                            batch
                                .plan
                                .send
                                .push(dir_list_request(checkout_id, child_path));
                        }
                        EnsuredDir::Diverged => {
                            // Do NOT request children for a path that diverged from a directory;
                            // ensure_local_dir already marked it dirty for forced re-observation
                            // and cleared the convergence cache.
                            batch.extend_from(self.pump_outbound_batch(None)?);
                        }
                    }
                } else {
                    if let Some(claim_id) = self
                        .outbound
                        .insert_inbound_pull(checkout_id, child_path.clone())
                    {
                        batch.push_ephemeral_claim(claim_id);
                    }
                    batch
                        .plan
                        .send
                        .push(dir_list_request(checkout_id, child_path));
                }
            }
            WalkAction::AnnounceCreate | WalkAction::AnnounceCas => {
                if self
                    .outbound
                    .has_active_inbound_or_hashing(checkout_id, &child_path)
                {
                    if local_meta.is_some_and(FileMetadata::is_dir) {
                        batch
                            .plan
                            .send
                            .push(dir_list_request(checkout_id, child_path));
                    }
                    return Ok(());
                }
                if master_child.is_none() && last_synced.is_some() && local_file == last_synced {
                    self.write_last_synced(checkout_id, &child_path, None, None)?;
                }
                let walk_dir = local_meta.is_some_and(FileMetadata::is_dir);
                if walk_dir {
                    batch.extend_from(self.dispatch_path(
                        checkout_id,
                        child_path.clone(),
                        DirtyMode::SINGLE_ENTRY,
                    )?);
                    batch
                        .plan
                        .send
                        .push(dir_list_request(checkout_id, child_path));
                } else {
                    batch.extend_from(self.dispatch_path(
                        checkout_id,
                        child_path,
                        DirtyMode::RECONCILE,
                    )?);
                }
            }
            WalkAction::DropLocal => {
                if self.drop_local(checkout_id, &child_path)? == RemoveOutcome::Diverged {
                    batch.extend_from(self.pump_outbound_batch(None)?);
                }
                self.clear_convergence_cache(checkout_id);
            }
            WalkAction::AuthoritativePush => {
                let Some(epoch_id) = policy.active_source_epoch else {
                    return Ok(());
                };
                let (inspected, _) = self.checkout_fs(checkout_id)?.inspect_for_hash(
                    &child_path,
                    local_indexed.cache_hint(),
                    false,
                )?;
                let mut pump_obstructed = false;
                if let Inspected::Obstructed(ref obstructing_ancestor) = inspected {
                    let (_, central) = self.checkout_id_central(checkout_id)?;
                    if !is_reserved(&central, obstructing_ancestor) {
                        self.outbound.mark_dirty(
                            checkout_id,
                            obstructing_ancestor.clone(),
                            DirtyMode::FORCED_SUBTREE,
                        );
                        pump_obstructed = true;
                    }
                }
                match inspected {
                    Inspected::Ready(found) => {
                        if local_meta != Some(&found) {
                            let ck = self.checkout(checkout_id)?.id.clone();
                            self.index_ancestors(
                                checkout_id,
                                &child_path,
                                index::LastSynced::Keep,
                            )?;
                            self.write_index(
                                &ck,
                                &child_path,
                                Some(&found),
                                index::LastSynced::Keep,
                            )?;
                        } else if found.is_dir() {
                            self.clear_unresolved(checkout_id, &child_path)?;
                        } else if found.is_symlink() {
                            self.clear_unresolved_prefix(checkout_id, &child_path)?;
                        }
                        if matches!(master_child, Some(DirChild::Directory { .. }))
                            && !found.is_dir()
                        {
                            let del_id = self.alloc_transfer_id();
                            if let Some(claim_id) = self.register_recovery_delete(
                                del_id,
                                checkout_id,
                                epoch_id,
                                child_path.clone(),
                            ) {
                                batch.push_ephemeral_claim(claim_id);
                            }
                            batch.plan.send.push(ProtocolMessage::RecoveryDelete {
                                transfer_id: del_id,
                                checkout_id: checkout_id.into(),
                                epoch_id,
                                path: child_path.clone(),
                                recursive: true,
                            });
                        }
                        let push_id = self.alloc_transfer_id();
                        if let Some(claim_id) = self.register_recovery_push(
                            push_id,
                            checkout_id,
                            epoch_id,
                            child_path.clone(),
                            file_node(&found),
                        ) {
                            batch.push_ephemeral_claim(claim_id);
                        }
                        let is_dir = found.is_dir();
                        batch.plan.send.push(ProtocolMessage::RecoveryPush {
                            transfer_id: push_id,
                            checkout_id: checkout_id.into(),
                            epoch_id,
                            path: child_path.clone(),
                            new: found,
                        });
                        if is_dir {
                            batch
                                .plan
                                .send
                                .push(dir_list_request(checkout_id, child_path));
                        }
                    }
                    Inspected::NeedHash(target) => {
                        batch.extend_from(self.enqueue_hash(HashNeed {
                            key: HashKey::Checkout {
                                id: checkout_id.into(),
                                path: child_path,
                            },
                            target,
                            previous: local_indexed.into_meta(),
                            generation: 0,
                        }));
                    }
                    Inspected::Absent | Inspected::Obstructed(_) => {
                        let ck = self.checkout(checkout_id)?.id.clone();
                        batch.push_deferred_index(DeferredIndexOp::Delete {
                            checkout_id: checkout_id.into(),
                            ck,
                            path: child_path.clone(),
                            clear_unverified_only: local_meta.is_none(),
                            durable_specs: Vec::new(),
                            existing_deletes: Vec::new(),
                            provisional_claim: None,
                        });
                        if master_child.is_some() {
                            let transfer_id = self.alloc_transfer_id();
                            if let Some(claim_id) = self.register_recovery_delete(
                                transfer_id,
                                checkout_id,
                                epoch_id,
                                child_path.clone(),
                            ) {
                                batch.push_ephemeral_claim(claim_id);
                            }
                            batch.plan.send.push(ProtocolMessage::RecoveryDelete {
                                transfer_id,
                                checkout_id: checkout_id.into(),
                                epoch_id,
                                path: child_path,
                                recursive: matches!(master_child, Some(DirChild::Directory { .. })),
                            });
                        }
                        if pump_obstructed {
                            self.pump_outbound_batch_into(None, batch)?;
                        }
                    }
                    Inspected::Skipped => {
                        self.mark_unresolved(checkout_id, &child_path)?;
                    }
                }
            }
            WalkAction::AuthoritativeDelete => {
                let Some(epoch_id) = policy.active_source_epoch else {
                    return Ok(());
                };
                if !policy.can_emit_recovery_delete {
                    return Ok(());
                }
                if self.checkout_fs(checkout_id)?.still_present(&child_path)? {
                    batch.extend_from(self.dispatch_path(
                        checkout_id,
                        child_path,
                        DirtyMode::RECONCILE,
                    )?);
                } else {
                    let transfer_id = self.alloc_transfer_id();
                    if let Some(claim_id) = self.register_recovery_delete(
                        transfer_id,
                        checkout_id,
                        epoch_id,
                        child_path.clone(),
                    ) {
                        batch.push_ephemeral_claim(claim_id);
                    }
                    batch.plan.send.push(ProtocolMessage::RecoveryDelete {
                        transfer_id,
                        checkout_id: checkout_id.into(),
                        epoch_id,
                        path: child_path,
                        recursive: matches!(master_child, Some(DirChild::Directory { .. })),
                    });
                }
            }
        }
        Ok(())
    }

    fn rescan_path_unindexed_or_dirty(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        indexed: &IndexedMeta,
    ) -> Result<bool, SlaveError> {
        match self
            .checkout_fs(checkout_id)?
            .inspect_for_hash(path, indexed.cache_hint(), false)?
            .0
        {
            Inspected::Absent | Inspected::Obstructed(_) => Ok(false),
            Inspected::NeedHash(_) | Inspected::Skipped => Ok(true),
            Inspected::Ready(live) => Ok(indexed.meta() != Some(&live)),
        }
    }
}

fn into_slave_walk_err(err: WalkError<crate::storage::RedbStoreError>) -> SlaveError {
    match err {
        WalkError::Io { path, source } => SlaveError::Io { path, source },
        WalkError::Index(err) => SlaveError::index(err),
        WalkError::Path(err) => err.into(),
    }
}

pub(super) fn dir_list_request(checkout_id: &str, path: CanonicalPath) -> ProtocolMessage {
    ProtocolMessage::DirListRequest {
        checkout_id: checkout_id.into(),
        path,
        after: None,
    }
}
