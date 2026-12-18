use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::apply;
use crate::hash::FileNode;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata, Observation, PathPresence};
use crate::path::{CanonicalPath, confine_host, strip_central};
use crate::protocol::{ProtocolMessage, TransferFailure, TransferId};
use crate::storage::{
    DurableDeleteBasis, DurableOutboundOp, ImmutableRenamePayload, PendingDeleteSpec,
    PendingRename, PendingRenameSpec,
};

use super::local::{DeferredIndexOp, PlannedBatch, build_pending_delete_spec};
use super::operations::{DirCasBasis, LockKind};
use super::outbound::{Admission, DirtyMode, OutboundIntent};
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

    pub(super) fn emit_pending_rename_into(
        &mut self,
        checkout_id: &str,
        pending: &PendingRename,
        batch: &mut PlannedBatch,
    ) {
        let from_dir = pending.from_dir_mode().map(|mode| {
            (
                DirCasBasis {
                    basis: pending.from_basis(),
                    mode,
                    retried: pending.retried(),
                },
                pending.to_payload().to_wire_metadata(),
            )
        });
        let transfer_id = self.alloc_transfer_id();
        let claim_id = self.outbound.record_rename(
            transfer_id,
            pending.op_id(),
            checkout_id,
            pending.from().clone(),
            pending.to().clone(),
            pending.expected_to_node(),
            from_dir,
        );
        self.outbound
            .on_journal_dispatched(checkout_id, pending.op_id());
        batch.push_claim(claim_id);
        batch
            .plan
            .send
            .push(pending.to_wire_message(transfer_id, checkout_id));
    }

    /// Replay a durable [`PendingRename`] with its exact immutable wire payload
    /// BEFORE evaluating any local post-rename divergence, so Master
    /// authoritatively resolves whether `op_id` already committed.
    ///
    /// Always attaches mandatory post-settlement `FORCED_SUBTREE` rediscovery
    /// on `to` via [`DeferredIndexOp::CertifySubtree`] (and schedules
    /// `FORCED_SUBTREE` on `from` if `from` has reappeared on disk, blocked
    /// behind the `Rename` claim until settlement).
    pub(super) fn replay_pending_rename_into(
        &mut self,
        checkout_id: &str,
        pending: PendingRename,
        batch: &mut PlannedBatch,
    ) -> Result<(), SlaveError> {
        let (ck, _, central) = self.checkout_info(checkout_id)?;
        let from = pending.from().clone();
        let to = pending.to().clone();
        let is_dir = pending.to_payload().kind() == crate::meta::EntryKind::Dir;
        let is_file = pending.to_payload().kind() == crate::meta::EntryKind::File;
        let from_presence = self.checkout_fs(checkout_id)?.probe_presence(&from)?;

        self.emit_pending_rename_into(checkout_id, &pending, batch);
        batch.push_deferred_index(DeferredIndexOp::CertifySubtree {
            checkout_id: checkout_id.into(),
            ck,
            path: to,
            central,
            is_dir,
            is_file,
        });
        match from_presence {
            PathPresence::Here => {
                self.schedule_rename_rediscovery(checkout_id, [from]);
            }
            PathPresence::Unreadable => {
                self.mark_unresolved(checkout_id, &from)?;
            }
            PathPresence::Gone => {}
        }
        Ok(())
    }

    pub(super) fn dispatch_rename_into(
        &mut self,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
        pre_marked: Option<(&str, &HashSet<CanonicalPath>)>,
        batch: &mut PlannedBatch,
    ) -> Result<Admission, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        let (from_res, to_res) = (is_reserved(&central, &from), is_reserved(&central, &to));
        if from_res || to_res || from == to || from.covers(&to) || to.covers(&from) {
            self.schedule_rename_rediscovery(checkout_id, [from, to]);
            return Ok(Admission::Allowed);
        }
        let from_presence = self.checkout_fs(checkout_id)?.probe_presence(&from)?;
        let from_present = match from_presence {
            PathPresence::Here => true,
            PathPresence::Gone => false,
            PathPresence::Unreadable => {
                self.mark_unresolved(checkout_id, &from)?;
                true
            }
        };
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
            return Ok(Admission::Allowed);
        }

        let host = self.host_for(checkout_id, &to)?;
        let from_indexed = self.indexed_meta(checkout_id, &from)?;
        let ck = self.checkout(checkout_id)?.id.clone();
        if from_indexed.meta().is_none() {
            if let Some(DurableOutboundOp::Rename(pending)) = self
                .store
                .get_pending_outbound(&ck, &from)
                .map_err(SlaveError::index)?
            {
                let same_dest = pending.to() == &to;
                let dest_policy = self.path_policy(checkout_id, pending.to());
                let dest_policy_ok = !dest_policy.quarantined
                    && !dest_policy.source_shielded
                    && dest_policy.outbound == OutboundMode::Steady;
                if dest_policy_ok {
                    if !self
                        .outbound
                        .is_journal_op_ready(checkout_id, pending.op_id())
                    {
                        return Ok(Admission::Blocked);
                    }
                    if !same_dest
                        && self
                            .outbound
                            .is_blocked(checkout_id, pending.to(), LockKind::Subtree)
                    {
                        return Ok(Admission::Blocked);
                    }
                    let unrelated_overlap: Vec<_> = self
                        .store
                        .collect_overlapping_pending_outbound(&ck, &[pending.to()])
                        .map_err(SlaveError::index)?
                        .into_iter()
                        .filter(|(k, _)| k != &from)
                        .collect();
                    if !unrelated_overlap.is_empty() {
                        if self.subscribed {
                            let to_path = pending.to().clone();
                            self.dispatch_blocking_pending_ops_into(
                                checkout_id,
                                &ck,
                                &[&to_path],
                                unrelated_overlap,
                                batch,
                            )?;
                        }
                        return Ok(Admission::Blocked);
                    }
                    self.replay_pending_rename_into(checkout_id, pending, batch)?;
                    if !same_dest {
                        self.schedule_rename_rediscovery(checkout_id, [to]);
                    }
                    return Ok(Admission::Allowed);
                }
            }
            if from_present {
                self.schedule_rename_rediscovery(checkout_id, [from, to]);
            } else {
                self.schedule_rename_rediscovery(checkout_id, [to]);
            }
            return Ok(Admission::Allowed);
        }
        if self.admit_outbound_intent_into(
            checkout_id,
            &ck,
            OutboundIntent::Rename {
                from: &from,
                to: &to,
            },
            batch,
        )? == Admission::Blocked
        {
            return Ok(Admission::Blocked);
        }
        let from_cache_hint = if pre_marked
            .is_some_and(|(cid, set)| cid == checkout_id && set.contains(&from))
        {
            from_indexed.meta()
        } else {
            from_indexed.cache_hint()
        };
        match self.checkout_fs(checkout_id)?.inspect_target(&to)? {
            meta::TargetState::Obstructed(obstructing_ancestor) => {
                self.schedule_rename_rediscovery(checkout_id, [obstructing_ancestor, from, to]);
                return Ok(Admission::Allowed);
            }
            meta::TargetState::Missing => {
                self.schedule_rename_rediscovery(checkout_id, [from, to]);
                return Ok(Admission::Allowed);
            }
            meta::TargetState::Unreadable => {
                self.mark_unresolved(checkout_id, &to)?;
                return Ok(Admission::Allowed);
            }
            meta::TargetState::Present(_) => {}
        }
        let found = match self
            .checkout_fs(checkout_id)?
            .collect_for_rescan_status(&to, from_cache_hint)?
        {
            meta::Collected::Present(found) => found,
            meta::Collected::Absent => {
                self.schedule_rename_rediscovery(checkout_id, [from, to]);
                return Ok(Admission::Allowed);
            }
            meta::Collected::Obstructed(obstructing_ancestor) => {
                self.schedule_rename_rediscovery(checkout_id, [obstructing_ancestor, from, to]);
                return Ok(Admission::Allowed);
            }
            meta::Collected::Skipped => {
                self.mark_unresolved(checkout_id, &to)?;
                return Ok(Admission::Allowed);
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
            return Ok(Admission::Allowed);
        }

        let from_dir_mode = from_prev.is_dir().then(|| from_prev.mode());
        let to_payload = ImmutableRenamePayload::new(found.clone());
        let rename_spec = if let Some(mode) = from_dir_mode {
            let mut source_deletes = Vec::new();
            let mut seen = HashSet::new();
            seen.insert(from.clone());
            source_deletes.push(PendingDeleteSpec::new(
                from.clone(),
                DurableDeleteBasis::Directory {
                    basis: from_basis,
                    mode,
                    retried: false,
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
            PendingRenameSpec::subtree(
                from.clone(),
                to.clone(),
                from_basis,
                mode,
                to_payload,
                source_deletes,
            )
        } else {
            PendingRenameSpec::leaf(from.clone(), to.clone(), from_basis, to_payload)
        };
        let Some(rename_spec) = rename_spec else {
            self.schedule_rename_rediscovery(checkout_id, [from, to]);
            return Ok(Admission::Allowed);
        };
        let from_claim = self
            .outbound
            .record_staged_subtree(checkout_id, from.clone());
        let to_claim = self.outbound.record_staged_subtree(checkout_id, to.clone());
        batch.push_claim(from_claim);
        batch.push_claim(to_claim);
        batch.push_deferred_index(DeferredIndexOp::Rename {
            checkout_id: checkout_id.into(),
            ck,
            from,
            to,
            found,
            from_present,
            rename_spec: Some(Box::new(rename_spec)),
            provisional_claims: vec![from_claim, to_claim],
        });
        Ok(Admission::Allowed)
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
        let to_fs = meta::RootedFs::at_root(to_host);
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
            match to_fs.inspect_for_hash_cached(&rel, Some(&indexed_meta))? {
                meta::Inspected::Ready(live) if live != indexed_meta => return Ok(false),
                meta::Inspected::Absent
                | meta::Inspected::Obstructed(_)
                | meta::Inspected::NeedHash(_) => return Ok(false),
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
        let fs = self.checkout_fs(checkout_id)?;
        let to_exists = fs.probe_presence(to)? == PathPresence::Here;
        let from_gone = fs.probe_presence(from)? == PathPresence::Gone;
        if to_exists && from_gone {
            let checkout = self.checkout(checkout_id)?;
            let from_host =
                confine_host(&checkout.local, &strip_central(&checkout.central, from)?)?;
            let to_host = confine_host(&checkout.local, &strip_central(&checkout.central, to)?)?;
            if let Some(parent) = from_host.parent() {
                fs::create_dir_all(parent).map_err(SlaveError::io(parent))?;
            }
            fs::rename(&to_host, &from_host).map_err(SlaveError::io(&from_host))?;
            return Ok(true);
        }
        Ok(false)
    }
}
