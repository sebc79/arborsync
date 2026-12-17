use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::apply;
use crate::hash::FileNode;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata, Observation, PathPresence};
use crate::path::{CanonicalPath, canonical_to_host, confine_host, strip_central};
use crate::protocol::{OperationId, ProtocolMessage, TransferFailure, TransferId};
use crate::storage::{
    DurableDeleteBasis, DurableOutboundOp, ImmutableRenamePayload, PendingDelete,
    PendingDeleteSpec, PendingRename, SubtreeFallback,
};

use super::local::{DeferredIndexOp, DeferredJournalOp, PlannedBatch, build_pending_delete_spec};
use super::operations::DirCasBasis;
use super::outbound::DirtyMode;
use super::recovery::OutboundMode;
use super::{
    RemoveOutcome, RenameAction, Reply, SidecarPolicy, Slave, SlaveError, SlaveStep,
    append_step_messages, decide_rename, is_reserved,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApplyRenameOutcome {
    Applied,
    Fallback,
    CommitDiverged,
}

impl Slave {
    pub(super) fn on_rename(
        &mut self,
        transfer_id: TransferId,
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
    ) -> Result<SlaveStep, SlaveError> {
        let central = self.checkout(&checkout_id)?.central.clone();
        let from_policy = self.path_policy(&checkout_id, &from);
        let to_policy = self.path_policy(&checkout_id, &to);
        if from == central
            || to == central
            || self.reserved_inbound(&checkout_id, &from)?
            || self.reserved_inbound(&checkout_id, &to)?
            || from_policy.inbound_blocked
            || to_policy.inbound_blocked
        {
            return Ok(SlaveStep::Reply(Reply::Send(Vec::new())));
        }
        if from.covers(&to) || to.covers(&from) {
            return Ok(SlaveStep::Reply(Reply::Send(vec![
                ProtocolMessage::transfer_failed(
                    transfer_id,
                    checkout_id,
                    to,
                    TransferFailure::InvalidRename,
                ),
            ])));
        }
        self.outbound.clear_inbound_under(&checkout_id, &from);
        self.outbound.clear_inbound_under(&checkout_id, &to);
        self.outbound
            .clear_dirty_for_path(&checkout_id, &from, false);
        self.outbound
            .clear_dirty_for_path(&checkout_id, &to, to_new.is_dir());

        let from_indexed = self.meta(&checkout_id, &from)?;
        let from_obs = self.observe_live(&checkout_id, &from)?;
        let to_indexed = self.meta(&checkout_id, &to)?;
        let to_obs = self.observe_live(&checkout_id, &to)?;
        if !from_policy.suppress_sidecar && matches!(from_obs, Observation::Unreadable) {
            return Err(self.unreadable_err(&checkout_id, &from)?);
        }
        if !to_policy.suppress_sidecar && matches!(to_obs, Observation::Unreadable) {
            return Err(self.unreadable_err(&checkout_id, &to)?);
        }
        let from_live = from_obs.as_meta();
        let to_live = to_obs.as_meta();
        let last_synced_from = self.last_synced(&checkout_id, &from)?;
        let last_synced_from_content = self.last_synced_content(&checkout_id, &from)?;
        let can_move_local = from_live
            .is_some_and(|local| local.kind() == to_new.kind() && local.content() == to_new.content());

        match decide_rename(
            from_live,
            to_live,
            from_basis,
            last_synced_from,
            &to_new,
        ) {
            RenameAction::NoopRefresh => {
                let ck = self.checkout(&checkout_id)?.id.clone();
                if from_indexed.is_some() {
                    self.write_index(&ck, &from, None, index::LastSynced::AdoptLeaf)?;
                } else {
                    self.store
                        .write_batch(|batch| {
                            batch.del_last_synced(&ck, &from)?;
                            batch.clear_hash_unverified_prefix(&ck, &from)?;
                            batch.cancel_pending_subtree(&ck, &from)
                        })
                        .map_err(SlaveError::index)?;
                    self.invalidate_hash_prefix(&checkout_id, &from);
                }
                if to_indexed.as_ref() != Some(&to_new) {
                    self.index_ancestors(&checkout_id, &to, index::LastSynced::AdoptLeaf)?;
                    self.write_index(&ck, &to, Some(&to_new), index::LastSynced::AdoptLeaf)?;
                } else {
                    self.store
                        .write_batch(|batch| {
                            batch.put_last_synced(
                                &ck,
                                &to,
                                file_node(&to_new),
                                Some(to_new.content_hash()),
                            )?;
                            if to_new.is_dir() {
                                batch.clear_hash_unverified(&ck, &to)?;
                            } else {
                                batch.clear_hash_unverified_prefix(&ck, &to)?;
                            }
                            batch.cancel_pending_for_replacement(&ck, &to, to_new.is_dir())
                        })
                        .map_err(SlaveError::index)?;
                    self.invalidate_hash_for_write(&checkout_id, &to, to_new.is_dir());
                }
                self.clear_convergence_cache(&checkout_id);
                Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)))
            }
            RenameAction::CreateAtTo => {
                let ck = self.checkout(&checkout_id)?.id.clone();
                if from_indexed.is_some() {
                    self.write_index(&ck, &from, None, index::LastSynced::AdoptLeaf)?;
                } else {
                    self.store
                        .write_batch(|batch| {
                            batch.del_last_synced(&ck, &from)?;
                            batch.clear_hash_unverified_prefix(&ck, &from)?;
                            batch.cancel_pending_subtree(&ck, &from)
                        })
                        .map_err(SlaveError::index)?;
                    self.invalidate_hash_prefix(&checkout_id, &from);
                }
                self.apply_new(&checkout_id, to, to_new, SidecarPolicy::AlwaysIfDiffers)
            }
            action @ (RenameAction::SidecarThenApply | RenameAction::Apply) => {
                if can_move_local {
                    let expected_from = from_live.map(apply::ExpectedEntry::from_meta);
                    match self.apply_rename(
                        &checkout_id,
                        &from,
                        &to,
                        expected_from.as_ref(),
                        &to_new,
                    )? {
                        ApplyRenameOutcome::Applied | ApplyRenameOutcome::CommitDiverged => {
                            self.clear_convergence_cache(&checkout_id);
                            return Ok(SlaveStep::Reply(Reply::Send(self.pump_and_report()?)));
                        }
                        ApplyRenameOutcome::Fallback => {}
                    }
                }
                let from_policy = if action == RenameAction::SidecarThenApply {
                    SidecarPolicy::AlwaysIfDiffers
                } else {
                    SidecarPolicy::IfChangedFrom(last_synced_from_content)
                };
                let from_removed =
                    self.remove_path_with_policy(&checkout_id, &from, from_policy)?;
                let step =
                    self.apply_new(&checkout_id, to, to_new, SidecarPolicy::AlwaysIfDiffers)?;
                if from_removed == RemoveOutcome::Diverged {
                    let pumped = self.pump_outbound_to_pending()?;
                    return Ok(append_step_messages(step, pumped));
                }
                Ok(step)
            }
        }
    }

    fn apply_rename(
        &mut self,
        checkout_id: &str,
        from: &CanonicalPath,
        to: &CanonicalPath,
        expected_from: Option<&apply::ExpectedEntry>,
        to_new: &FileMetadata,
    ) -> Result<ApplyRenameOutcome, SlaveError> {
        let (local, from_rel, to_rel) = {
            let checkout = self.checkout(checkout_id)?;
            (
                checkout.local.clone(),
                strip_central(&checkout.central, from)?,
                strip_central(&checkout.central, to)?,
            )
        };
        let disposition = if self.suppress_sidecar(checkout_id, to) {
            apply::DisplacedDisposition::DisposableTrash
        } else {
            apply::DisplacedDisposition::PreserveAsConflict {
                canonical_path: to.clone(),
            }
        };
        let validated = match apply::PreparedRename::execute_force(
            &local,
            &from_rel,
            &to_rel,
            expected_from,
            to_new,
            disposition,
        )? {
            apply::RenameOutcome::Ready(validated) => validated,
            apply::RenameOutcome::DivergedFrom(_) | apply::RenameOutcome::DivergedTo(_) => {
                return Ok(ApplyRenameOutcome::Fallback);
            }
        };
        let ck = self.checkout(checkout_id)?.id.clone();
        if let Some(displaced_to) = validated.displaced() {
            if let Err(err) = self.preserve_displaced(
                checkout_id,
                to,
                displaced_to,
                Some(to_new.kind()),
                to_new.content_hash(),
                SidecarPolicy::AlwaysIfDiffers,
            ) {
                if let Err(rb_err) = validated.rollback() {
                    log::error!(
                        "slave rename rollback failed after pre-commit error ({err}): {rb_err}"
                    );
                }
                return Err(err);
            }
        }
        let (committed, missing_ancestors) = match validated.commit_with(|mutation_id, _obs| {
            let missing_ancestors = self.collect_missing_ancestors(checkout_id, to)?;
            index::rename_subtree_with_hook(
                &self.store,
                &ck,
                from,
                to,
                to_new,
                &missing_ancestors,
                index::LastSynced::AdoptLeaf,
                index::RenameVerification::PreserveExisting,
                |batch| {
                    if let Some(id) = mutation_id {
                        batch.put_committed_mutation(id)?;
                    }
                    Ok(())
                },
            )
            .map_err(SlaveError::index)?;
            Ok(missing_ancestors)
        }) {
            Ok(apply::CommitOutcome::Committed(committed, missing_ancestors)) => {
                (committed, missing_ancestors)
            }
            Ok(apply::CommitOutcome::Diverged) => {
                self.on_commit_diverged(checkout_id, &[from, to]);
                return Ok(ApplyRenameOutcome::CommitDiverged);
            }
            Err(err) => return Err(err.into_error_logged("slave rename")),
        };
        for (dir, found) in &missing_ancestors {
            self.invalidate_hash_for_write(checkout_id, dir, found.is_dir());
        }
        self.invalidate_hash_prefix(checkout_id, from);
        self.invalidate_hash_prefix(checkout_id, to);
        committed.reclaim_with_store(&self.store)?;
        Ok(ApplyRenameOutcome::Applied)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn emit_rename_into(
        &mut self,
        checkout_id: &str,
        op_id: OperationId,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        from_dir_mode: Option<u32>,
        live_to: FileMetadata,
        replay_to_node: Option<FileNode>,
        batch: &mut PlannedBatch,
    ) {
        let from_dir = from_dir_mode.map(|mode| {
            (
                DirCasBasis {
                    basis: from_basis,
                    mode,
                    retried: false,
                },
                live_to.clone(),
            )
        });
        let transfer_id = self.alloc_transfer_id();
        let claim_id = self.outbound.record_rename(
            transfer_id,
            op_id,
            checkout_id,
            from.clone(),
            to.clone(),
            file_node(&live_to),
            replay_to_node,
            from_dir,
        );
        batch.push_claim(claim_id);
        batch.plan.send.push(ProtocolMessage::Rename {
            transfer_id,
            op_id,
            checkout_id: checkout_id.into(),
            from,
            to,
            from_basis,
            to_new: live_to,
        });
    }

    /// Revalidate a durable [`PendingRename`] against uncached live disk state
    /// and either:
    /// - replay it via [`Self::emit_rename_into`] with mandatory transactional
    ///   destination certification (`DeferredIndexOp::CertifySubtree`),
    /// - degrade it atomically into a [`PendingDelete`] + `FORCED_SUBTREE` on
    ///   `to` when `from` is still absent but `to` diverged, or
    /// - cancel it and force rediscovery of `[from, to]` when `from` reappeared.
    ///
    /// Returns `true` iff unblocked dirty rediscovery paths were scheduled.
    pub(super) fn replay_pending_rename_into(
        &mut self,
        checkout_id: &str,
        pending: PendingRename,
        valid_deletes: &mut Vec<PendingDelete>,
        batch: &mut PlannedBatch,
    ) -> Result<bool, SlaveError> {
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        let from = pending.from().clone();
        let to = pending.to().clone();
        let from_host = self.host_for(checkout_id, &from)?;
        let to_host = self.host_for(checkout_id, &to)?;
        let from_present = meta::still_present(&from_host).map_err(SlaveError::io(&from_host))?;
        let to_collected =
            meta::collect_for_rescan_status(&to_host, None).map_err(SlaveError::io(&to_host))?;

        if !from_present {
            if let meta::Collected::Present(live) = to_collected {
                if pending.evidence().matches_live(&live) {
                    let is_file = live.is_file();
                    let needs_certify = live.is_dir() || is_file;
                    self.emit_rename_into(
                        checkout_id,
                        pending.op_id(),
                        from,
                        to.clone(),
                        pending.from_basis(),
                        pending.from_dir_mode(),
                        live,
                        Some(pending.expected_to_node()),
                        batch,
                    );
                    if needs_certify {
                        batch.push_deferred_index(DeferredIndexOp::CertifySubtree {
                            checkout_id: checkout_id.into(),
                            ck,
                            path: to,
                            central,
                            is_file,
                        });
                    }
                    return Ok(false);
                }
            } else if matches!(to_collected, meta::Collected::Skipped) {
                self.mark_unresolved(checkout_id, &to)?;
            }
            batch.push_deferred_index(DeferredIndexOp::Journal(DeferredJournalOp::CancelExact {
                ck: ck.clone(),
                path: from.clone(),
            }));
            match pending.fallback() {
                SubtreeFallback::Complete(specs) => {
                    for spec in specs {
                        let op_id = self.alloc_op_id(checkout_id)?;
                        let del = PendingDelete::new(op_id, spec.path().clone(), spec.basis())
                            .expect("alloc_op_id returns non-zero OperationId");
                        batch.push_deferred_index(DeferredIndexOp::Journal(
                            DeferredJournalOp::Put {
                                ck: ck.clone(),
                                op: DurableOutboundOp::Delete(del.clone()),
                            },
                        ));
                        valid_deletes.push(del);
                    }
                    self.schedule_rename_rediscovery(checkout_id, [to]);
                }
                SubtreeFallback::RequiresReconciliation => {
                    self.schedule_rename_rediscovery(checkout_id, [from, to]);
                }
            }
            return Ok(true);
        }

        if matches!(to_collected, meta::Collected::Skipped) {
            self.mark_unresolved(checkout_id, &to)?;
        }
        batch.push_deferred_index(DeferredIndexOp::Journal(DeferredJournalOp::CancelExact {
            ck,
            path: from.clone(),
        }));
        self.schedule_rename_rediscovery(checkout_id, [from, to]);
        Ok(true)
    }

    pub(super) fn dispatch_rename_into(
        &mut self,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
        pre_marked: Option<(&str, &HashSet<CanonicalPath>)>,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        let (from_res, to_res) = (is_reserved(&central, &from), is_reserved(&central, &to));
        if from_res || to_res || from == to || from.covers(&to) || to.covers(&from) {
            self.schedule_rename_rediscovery(checkout_id, [from, to]);
            return Ok(());
        }
        let from_host = self.host_for(checkout_id, &from)?;
        let from_present = meta::still_present(&from_host).map_err(SlaveError::io(&from_host))?;
        let from_policy = self.path_policy(checkout_id, &from);
        let to_policy = self.path_policy(checkout_id, &to);
        if from_policy.quarantined
            || from_policy.source_shielded
            || from_policy.outbound != OutboundMode::Steady
            || to_policy.quarantined
            || to_policy.source_shielded
            || to_policy.outbound != OutboundMode::Steady
        {
            self.schedule_rename_rediscovery(checkout_id, [from, to]);
            return Ok(());
        }

        let host = self.host_for(checkout_id, &to)?;
        let from_indexed = self.indexed_meta(checkout_id, &from)?;
        if from_indexed.meta().is_none() {
            let ck = self.checkout(checkout_id)?.id.clone();
            if let Some(DurableOutboundOp::Rename(pending)) = self
                .store
                .get_pending_outbound(&ck, &from)
                .map_err(SlaveError::index)?
            {
                let same_dest = pending.to() == &to;
                let dest_policy = self.path_policy(checkout_id, pending.to());
                let dest_ok = !dest_policy.quarantined
                    && !dest_policy.source_shielded
                    && dest_policy.outbound == OutboundMode::Steady
                    && (same_dest
                        || !self
                            .outbound
                            .has_subtree_rename_or_delete(checkout_id, pending.to()));
                if dest_ok {
                    let mut degraded_deletes = Vec::new();
                    self.replay_pending_rename_into(
                        checkout_id,
                        pending,
                        &mut degraded_deletes,
                        batch,
                    )?;
                    self.emit_pending_deletes_into(checkout_id, degraded_deletes, batch);
                    if !same_dest {
                        self.schedule_rename_rediscovery(checkout_id, [to]);
                    }
                    return Ok(());
                }
            }
            if from_present {
                self.schedule_rename_rediscovery(checkout_id, [from, to]);
            } else {
                self.schedule_rename_rediscovery(checkout_id, [to]);
            }
            return Ok(());
        }
        let from_cache_hint = if pre_marked
            .is_some_and(|(cid, set)| cid == checkout_id && set.contains(&from))
        {
            from_indexed.meta()
        } else {
            from_indexed.cache_hint()
        };
        let found = match meta::collect_for_rescan_status(&host, from_cache_hint)
            .map_err(SlaveError::io(&host))?
        {
            meta::Collected::Present(found) => found,
            meta::Collected::Absent => {
                self.schedule_rename_rediscovery(checkout_id, [from, to]);
                return Ok(());
            }
            meta::Collected::Skipped => {
                self.mark_unresolved(checkout_id, &to)?;
                return Ok(());
            }
        };
        let from_prev = from_indexed.into_meta().expect("checked present");
        let from_basis = self
            .last_synced(checkout_id, &from)?
            .unwrap_or_else(|| file_node(&from_prev));
        let same_content = found.kind() == from_prev.kind() && found.content() == from_prev.content();
        let agreed_matches = match self.last_synced_content(checkout_id, &from)? {
            Some(agreed) if !found.is_dir() => agreed == found.content_hash(),
            _ => true,
        };
        let dir_matches = !from_present
            || !found.is_dir()
            || (found == from_prev
                && self.dir_index_matches_disk(checkout_id, &from, &host, pre_marked)?);
        if !same_content || !agreed_matches || !dir_matches {
            self.schedule_rename_rediscovery(checkout_id, [from, to]);
            return Ok(());
        }

        let ck = self.checkout(checkout_id)?.id.clone();
        let from_dir_mode = from_prev.is_dir().then(|| from_prev.mode());
        let op_id = self.alloc_op_id(checkout_id)?;
        let to_payload = ImmutableRenamePayload::new(found.clone());
        let durable_rename = if let Some(mode) = from_dir_mode {
            let mut source_deletes = Vec::new();
            let mut seen = HashSet::new();
            seen.insert(from.clone());
            source_deletes.push(PendingDeleteSpec::new(
                from.clone(),
                DurableDeleteBasis::Directory {
                    basis: from_basis,
                    mode,
                },
            ));
            for (entry_path, entry_meta) in self
                .store
                .range_meta(&ck, &from)
                .map_err(SlaveError::index)?
            {
                if !seen.insert(entry_path.clone()) {
                    continue;
                }
                if self.outbound_mode(checkout_id, &entry_path) != OutboundMode::Steady {
                    continue;
                }
                let last_synced = self.last_synced(checkout_id, &entry_path)?;
                source_deletes.push(build_pending_delete_spec(
                    entry_path,
                    &entry_meta,
                    last_synced,
                ));
            }
            for entry in self.collect_pending_delete_entries(&ck, &from)? {
                if self.outbound_mode(checkout_id, entry.path()) == OutboundMode::Steady
                    && seen.insert(entry.path().clone())
                {
                    source_deletes.push(PendingDeleteSpec::new(
                        entry.path().clone(),
                        entry.basis(),
                    ));
                }
            }
            PendingRename::subtree(
                op_id,
                from.clone(),
                to.clone(),
                from_basis,
                mode,
                to_payload,
                source_deletes,
            )
        } else {
            PendingRename::leaf(op_id, from.clone(), to.clone(), from_basis, to_payload)
        };
        self.emit_rename_into(
            checkout_id,
            durable_rename.as_ref().map_or(op_id, PendingRename::op_id),
            from.clone(),
            to.clone(),
            from_basis,
            from_dir_mode,
            found.clone(),
            None,
            batch,
        );
        batch.push_deferred_index(DeferredIndexOp::Rename {
            checkout_id: checkout_id.into(),
            ck,
            from,
            to,
            found,
            from_present,
            durable_rename,
        });
        Ok(())
    }

    pub(super) fn schedule_rename_rediscovery(
        &mut self,
        checkout_id: &str,
        paths: impl IntoIterator<Item = CanonicalPath>,
    ) {
        self.schedule_rename_rediscovery_with(checkout_id, paths, DirtyMode::FORCED_SUBTREE);
    }

    pub(super) fn schedule_rename_rediscovery_with(
        &mut self,
        checkout_id: &str,
        paths: impl IntoIterator<Item = CanonicalPath>,
        mode: DirtyMode,
    ) {
        let Ok(central) = self.checkout(checkout_id).map(|ck| ck.central.clone()) else {
            return;
        };
        for path in paths {
            if !is_reserved(&central, &path) {
                self.outbound.mark_dirty(checkout_id, path, mode.clone());
            }
        }
    }

    fn dir_index_matches_disk(
        &self,
        checkout_id: &str,
        from: &CanonicalPath,
        to_host: &Path,
        pre_marked: Option<(&str, &HashSet<CanonicalPath>)>,
    ) -> Result<bool, SlaveError> {
        let ck = self.checkout(checkout_id)?.id.clone();
        for (entry_path, indexed_meta) in self
            .store
            .range_meta(&ck, from)
            .map_err(SlaveError::index)?
        {
            if &entry_path == from {
                continue;
            }
            if !pre_marked
                .is_some_and(|(cid, set)| cid == checkout_id && set.contains(&entry_path))
                && self.is_unresolved(checkout_id, &entry_path)?
            {
                return Ok(false);
            }
            let rel = strip_central(from, &entry_path)?;
            let child_host = canonical_to_host(to_host, &rel);
            match meta::inspect_for_hash(&child_host, Some(&indexed_meta))
                .map_err(SlaveError::io(&child_host))?
            {
                meta::Inspected::Ready(live) if live != indexed_meta => return Ok(false),
                meta::Inspected::Absent | meta::Inspected::NeedHash(_) => return Ok(false),
                meta::Inspected::Ready(_) | meta::Inspected::Skipped => {}
            }
        }
        Ok(true)
    }

    pub(super) fn undo_rename_disk(
        &self,
        checkout_id: &str,
        from: &CanonicalPath,
        to: &CanonicalPath,
    ) -> Result<bool, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        let from_host = confine_host(&checkout.local, &strip_central(&checkout.central, from)?)?;
        let to_host = confine_host(&checkout.local, &strip_central(&checkout.central, to)?)?;
        let to_exists =
            meta::probe_presence(&to_host).map_err(SlaveError::io(&to_host))? == PathPresence::Here;
        let from_gone = meta::probe_presence(&from_host).map_err(SlaveError::io(&from_host))?
            == PathPresence::Gone;
        if to_exists && from_gone {
            if let Some(parent) = from_host.parent() {
                fs::create_dir_all(parent).map_err(SlaveError::io(parent))?;
            }
            fs::rename(&to_host, &from_host).map_err(SlaveError::io(&from_host))?;
            return Ok(true);
        }
        Ok(false)
    }
}
