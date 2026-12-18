use std::collections::HashSet;
use std::path::Path;

use crate::apply;
use crate::hash::FileNode;
use crate::hashing::HashPlan;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata};
use crate::path::{CanonicalPath, canonical_to_host, strip_central};
use crate::protocol::{OperationId, ProtocolMessage, TransferFailure, TransferId};
use crate::rules::{RenameFanoutRoute, route_rename_fanout};
use crate::storage::{CheckoutId, CommittedOpOutcome, VerificationBatch};

use super::roster::{InterestKey, Origin};
use super::{CasDecision, Fanout, Master, MasterError, Reply, decide_cas, path_is_reserved};

struct PreparedRenameCommit {
    missing_ancestors: Vec<(CanonicalPath, FileMetadata)>,
    keys: HashSet<InterestKey>,
    from_entries: Vec<(CanonicalPath, FileMetadata)>,
    to_entries: Vec<(CanonicalPath, FileMetadata)>,
}

impl Master {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_rename(
        &mut self,
        peer: [u8; 32],
        transfer_id: TransferId,
        op_id: Option<OperationId>,
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
    ) -> Result<Reply, MasterError> {
        let (session, checkout) =
            match self.check_session_path_failure(&peer, &checkout_id, &from, false) {
                Ok(pair) => pair,
                Err(failure) => {
                    return Ok(Reply::Send(ProtocolMessage::transfer_failed(
                        transfer_id,
                        checkout_id,
                        from,
                        failure,
                    )));
                }
            };
        if !session.central.covers(&to) {
            return Ok(Reply::Send(ProtocolMessage::transfer_failed(
                transfer_id,
                checkout_id,
                to,
                TransferFailure::OutsideCentral,
            )));
        }
        if let Some(failure) =
            self.check_steady_write_failure(&session.slave, &checkout, &[&from, &to])
        {
            return Ok(Reply::Send(ProtocolMessage::transfer_failed(
                transfer_id,
                checkout_id,
                to,
                failure,
            )));
        }
        for p in [&from, &to] {
            if path_is_reserved(&session.central, p) {
                return Ok(Reply::Send(ProtocolMessage::transfer_failed(
                    transfer_id,
                    checkout_id,
                    p.clone(),
                    TransferFailure::ReservedName,
                )));
            }
        }
        if from.as_str() == "/" || to.as_str() == "/" {
            let bad = if from.as_str() == "/" { from } else { to };
            return Ok(Reply::Send(ProtocolMessage::transfer_failed(
                transfer_id,
                checkout_id,
                bad,
                TransferFailure::InvalidRoot,
            )));
        }
        if from.covers(&to) || to.covers(&from) {
            return Ok(Reply::Send(ProtocolMessage::transfer_failed(
                transfer_id,
                checkout_id,
                to,
                TransferFailure::InvalidRename,
            )));
        }
        if let Some(op_id) = op_id {
            if let Some(CommittedOpOutcome::RenameAccepted {
                from: rec_from,
                to: rec_to,
                to_node,
            }) = self
                .store
                .get_committed_operation(session.slave.as_str(), checkout.as_str(), op_id)
                .map_err(MasterError::index)?
            {
                if rec_from == from && rec_to == to {
                    return Ok(Reply::Send(ProtocolMessage::transfer_accepted(
                        transfer_id,
                        checkout_id,
                        to,
                        Some(to_node),
                    )));
                }
            }
        }
        self.drop_pending_peer_checkout_under(peer, &checkout_id, &from);
        self.drop_pending_peer_checkout_under(peer, &checkout_id, &to);

        let current_from = self.meta(&from)?;
        let current_to = self.meta(&to)?;
        if let CasDecision::Reject { current } =
            decide_cas(current_to.as_ref(), None, Some(to_new.kind()))
        {
            return Ok(Reply::Send(ProtocolMessage::transfer_rejected(
                transfer_id,
                checkout_id,
                to,
                current,
            )));
        }
        if self.has_non_dir_ancestor(&to)? {
            return Ok(Reply::Send(ProtocolMessage::transfer_rejected(
                transfer_id,
                checkout_id,
                to,
                current_to,
            )));
        }
        if let CasDecision::Reject { current } =
            decide_cas(current_from.as_ref(), Some(from_basis), None)
        {
            return Ok(Reply::Send(ProtocolMessage::transfer_rejected(
                transfer_id,
                checkout_id,
                from,
                current,
            )));
        }
        let from_previous = current_from.expect("from CAS accepted a live path");
        let content_matches =
            to_new.kind() == from_previous.kind() && to_new.content() == from_previous.content();
        if !content_matches {
            return Ok(Reply::Send(ProtocolMessage::transfer_rejected(
                transfer_id,
                checkout_id,
                from,
                Some(from_previous),
            )));
        }

        let expected_from = apply::ExpectedEntry::from_meta(&from_previous);
        let validated = match apply::PreparedRename::execute_conditional(
            &self.central_root,
            &from,
            &to,
            expected_from,
            &to_new,
        )? {
            apply::RenameOutcome::Ready(validated) => validated,
            apply::RenameOutcome::DivergedFrom(obs) => {
                return Ok(Reply::Send(ProtocolMessage::transfer_rejected(
                    transfer_id,
                    checkout_id,
                    from,
                    obs.into_meta(),
                )));
            }
            apply::RenameOutcome::DivergedTo(obs) => {
                return Ok(Reply::Send(ProtocolMessage::transfer_rejected(
                    transfer_id,
                    checkout_id,
                    to,
                    obs.into_meta(),
                )));
            }
        };
        let origin = Origin::Slave {
            slave: session.slave,
            checkout,
        };
        match self.commit_applied_rename(
            validated,
            &origin,
            op_id,
            &from,
            &to,
            &from_previous,
            &to_new,
        )? {
            Some(committed) => {
                committed.reclaim_with_store(&self.store)?;
                Ok(Reply::Send(ProtocolMessage::transfer_accepted(
                    transfer_id,
                    checkout_id,
                    to,
                    Some(file_node(&to_new)),
                )))
            }
            None => {
                let observed = self.observe_central_for_reject(&to)?;
                Ok(Reply::Send(ProtocolMessage::transfer_rejected(
                    transfer_id,
                    checkout_id,
                    to,
                    observed,
                )))
            }
        }
    }

    fn prepare_rename_commit(
        &self,
        origin: &Origin,
        from: &CanonicalPath,
        to: &CanonicalPath,
        from_previous: &FileMetadata,
        to_new: &FileMetadata,
    ) -> Result<PreparedRenameCommit, MasterError> {
        let missing_ancestors = self.collect_missing_ancestors(to)?;

        let mut keys: HashSet<InterestKey> = self.roster.interested(from).into_iter().collect();
        keys.extend(self.roster.interested(to));
        if from_previous.is_dir() {
            keys.extend(self.roster.interested_under(from));
        }
        if to_new.is_dir() {
            keys.extend(self.roster.interested_under(to));
        }

        let need_from_tree = from_previous.is_dir()
            && keys.iter().any(|key| {
                !origin.committed(key)
                    && self.roster.central_of(key).is_some_and(|central| {
                        route_rename_fanout(central, from, to) == RenameFanoutRoute::DeleteFrom
                    })
            });
        let need_to_tree = to_new.is_dir()
            && keys.iter().any(|key| {
                !origin.committed(key)
                    && self.roster.central_of(key).is_some_and(|central| {
                        route_rename_fanout(central, from, to) == RenameFanoutRoute::AnnounceTo
                    })
            });

        let raw_from_entries = if need_from_tree || need_to_tree {
            self.store
                .range_meta(&CheckoutId::master(), from)
                .map_err(MasterError::index)?
        } else {
            Vec::new()
        };

        let to_entries = if need_to_tree {
            let mut entries = Vec::with_capacity(raw_from_entries.len().max(1));
            entries.push((to.clone(), to_new.clone()));
            for (old_path, meta) in &raw_from_entries {
                if old_path != from {
                    entries.push((index::remap_prefix(from, to, old_path), meta.clone()));
                }
            }
            entries.sort_by(|(a, _), (b, _)| a.depth().cmp(&b.depth()).then_with(|| a.cmp(b)));
            entries
        } else {
            Vec::new()
        };

        let from_entries = if need_from_tree {
            let mut entries = raw_from_entries;
            entries.sort_by(|(a, _), (b, _)| b.depth().cmp(&a.depth()).then_with(|| a.cmp(b)));
            entries
        } else {
            Vec::new()
        };

        Ok(PreparedRenameCommit {
            missing_ancestors,
            keys,
            from_entries,
            to_entries,
        })
    }

    fn finish_rename_commit(
        &mut self,
        origin: &Origin,
        from: &CanonicalPath,
        to: &CanonicalPath,
        from_previous: &FileMetadata,
        to_new: &FileMetadata,
        prepared: PreparedRenameCommit,
    ) {
        let PreparedRenameCommit {
            missing_ancestors,
            keys,
            from_entries,
            to_entries,
        } = prepared;

        for (dir, found) in &missing_ancestors {
            self.invalidate_hash_for_write(dir, found.is_dir());
        }
        self.invalidate_hash_prefix(from);
        self.invalidate_hash_prefix(to);
        self.drop_pending_under(from);
        self.drop_pending_under(to);
        self.note_central_change(from);
        self.note_central_change(to);

        for key in keys {
            if origin.committed(&key) {
                continue;
            }
            let Some(central) = self.roster.central_of(&key).cloned() else {
                continue;
            };
            let checkout_id = key.checkout.as_str().to_string();
            match route_rename_fanout(&central, from, to) {
                RenameFanoutRoute::Rename => {
                    let payload = Fanout::Rename {
                        from: from.clone(),
                        to: to.clone(),
                        from_basis: file_node(from_previous),
                        to_new: to_new.clone(),
                    };
                    self.roster
                        .push(&key, payload.to_message(checkout_id, from));
                }
                RenameFanoutRoute::DeleteFrom => {
                    if from_previous.is_dir() {
                        for (entry_path, entry_meta) in &from_entries {
                            if central.covers(entry_path)
                                && entry_path != &central
                                && !path_is_reserved(&central, entry_path)
                            {
                                self.roster.push(
                                    &key,
                                    ProtocolMessage::Delete {
                                        transfer_id: TransferId::NONE,
                                        op_id: None,
                                        checkout_id: checkout_id.clone(),
                                        path: entry_path.clone(),
                                        basis: file_node(entry_meta),
                                    },
                                );
                            }
                        }
                    } else if central.covers(from)
                        && from != &central
                        && !path_is_reserved(&central, from)
                    {
                        self.roster.push(
                            &key,
                            ProtocolMessage::Delete {
                                transfer_id: TransferId::NONE,
                                op_id: None,
                                checkout_id,
                                path: from.clone(),
                                basis: file_node(from_previous),
                            },
                        );
                    }
                }
                RenameFanoutRoute::AnnounceTo => {
                    if to_new.is_dir() {
                        for (entry_path, entry_meta) in &to_entries {
                            if central.covers(entry_path) && !path_is_reserved(&central, entry_path)
                            {
                                self.roster.push(
                                    &key,
                                    ProtocolMessage::FileAnnounce {
                                        transfer_id: TransferId::NONE,
                                        checkout_id: checkout_id.clone(),
                                        path: entry_path.clone(),
                                        new: entry_meta.clone(),
                                        basis: None,
                                    },
                                );
                            }
                        }
                    } else if central.covers(to) && !path_is_reserved(&central, to) {
                        self.roster.push(
                            &key,
                            ProtocolMessage::FileAnnounce {
                                transfer_id: TransferId::NONE,
                                checkout_id,
                                path: to.clone(),
                                new: to_new.clone(),
                                basis: None,
                            },
                        );
                    }
                }
                RenameFanoutRoute::Skip => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_applied_rename(
        &mut self,
        validated: apply::ValidatedMutation,
        origin: &Origin,
        op_id: Option<OperationId>,
        from: &CanonicalPath,
        to: &CanonicalPath,
        from_previous: &FileMetadata,
        to_new: &FileMetadata,
    ) -> Result<Option<apply::CommittedMutation>, MasterError> {
        let (committed, prepared) = match validated.commit_with(|mutation_id, _obs| {
            let prepared =
                self.prepare_rename_commit(origin, from, to, from_previous, to_new)?;
            index::rename_subtree_with_hook(
                &self.store,
                &CheckoutId::master(),
                from,
                to,
                to_new,
                &prepared.missing_ancestors,
                index::LastSynced::AdoptLeaf,
                index::RenameVerification::PreserveExisting,
                |batch| {
                    if let Some(id) = mutation_id {
                        batch.put_committed_mutation(id)?;
                    }
                    if let Origin::Slave { slave, checkout } = origin {
                        if let Some(op_id) = op_id {
                            batch.put_committed_operation(
                                slave.as_str(),
                                checkout.as_str(),
                                op_id,
                                &CommittedOpOutcome::RenameAccepted {
                                    from: from.clone(),
                                    to: to.clone(),
                                    to_node: file_node(to_new),
                                },
                            )?;
                        }
                    }
                    Ok(())
                },
            )
            .map_err(MasterError::index)?;
            Ok(prepared)
        }) {
            Ok(apply::CommitOutcome::Committed(committed, prepared)) => (committed, prepared),
            Ok(apply::CommitOutcome::Diverged) => {
                self.note_central_change(from);
                self.note_central_change(to);
                return Ok(None);
            }
            Err(err) => return Err(err.into_error_logged("master rename")),
        };

        self.finish_rename_commit(origin, from, to, from_previous, to_new, prepared);
        Ok(Some(committed))
    }

    fn commit_local_rename(
        &mut self,
        origin: &Origin,
        from: &CanonicalPath,
        to: &CanonicalPath,
        from_previous: &FileMetadata,
        to_new: &FileMetadata,
    ) -> Result<(), MasterError> {
        let prepared = self.prepare_rename_commit(origin, from, to, from_previous, to_new)?;
        index::rename_subtree_with_hook(
            &self.store,
            &CheckoutId::master(),
            from,
            to,
            to_new,
            &prepared.missing_ancestors,
            index::LastSynced::AdoptLeaf,
            index::RenameVerification::MarkDestinationFiles,
            |_| Ok(()),
        )
        .map_err(MasterError::index)?;
        self.finish_rename_commit(origin, from, to, from_previous, to_new, prepared);
        Ok(())
    }

    pub(super) fn note_renamed(
        &mut self,
        from: CanonicalPath,
        to: CanonicalPath,
        pre_marked: Option<&HashSet<CanonicalPath>>,
        unverified: &mut VerificationBatch,
    ) -> Result<HashPlan, MasterError> {
        let from_reserved = from.has_reserved_root_name();
        let to_reserved = to.has_reserved_root_name();
        if from_reserved || to_reserved || from == to || from.covers(&to) || to.covers(&from) {
            let paths = if from == to || to.covers(&from) {
                [Some(to), None]
            } else if from.covers(&to) {
                [Some(from), None]
            } else {
                [Some(from), Some(to)]
            };
            return self.rediscover_rename_paths(paths.into_iter().flatten(), unverified);
        }
        let from_present = self.central_fs().still_present(&from)?;
        let from_indexed = self.indexed_meta(&from)?;
        if from_indexed.meta().is_none() {
            if from_present {
                return self.rediscover_rename_paths([to, from], unverified);
            }
            return self.rediscover_rename_paths([to], unverified);
        }
        let from_cache_hint = if pre_marked.is_some_and(|set| set.contains(&from)) {
            from_indexed.meta()
        } else {
            from_indexed.cache_hint()
        };
        match self.central_fs().inspect_target(&to)? {
            meta::TargetState::Obstructed(obstructing_ancestor) => {
                return self.rediscover_rename_paths([obstructing_ancestor, from, to], unverified);
            }
            meta::TargetState::Missing => {
                return self.rediscover_rename_paths([from, to], unverified);
            }
            meta::TargetState::Unreadable => {
                unverified.mark(CheckoutId::master(), to);
                return Ok(HashPlan::default());
            }
            meta::TargetState::Present(_) => {}
        }
        let found = match self
            .central_fs()
            .collect_for_rescan_status(&to, from_cache_hint)?
        {
            meta::Collected::Present(found) => found,
            meta::Collected::Absent => {
                return self.rediscover_rename_paths([from, to], unverified);
            }
            meta::Collected::Obstructed(obstructing_ancestor) => {
                return self.rediscover_rename_paths([obstructing_ancestor, from, to], unverified);
            }
            meta::Collected::Skipped => {
                unverified.mark(CheckoutId::master(), to);
                return Ok(HashPlan::default());
            }
        };
        let from_previous = from_indexed.into_meta().expect("checked present");
        let same_content =
            found.kind() == from_previous.kind() && found.content() == from_previous.content();
        let dir_matches = if from_present && found.is_dir() {
            let host_to = canonical_to_host(&self.central_root, &to);
            found == from_previous && self.dir_index_matches_disk(&from, &host_to, pre_marked)?
        } else {
            true
        };
        if !same_content || !dir_matches {
            return self.rediscover_rename_paths([from, to], unverified);
        }
        self.commit_local_rename(&Origin::Local, &from, &to, &from_previous, &found)?;
        let mut rediscover = Vec::new();
        if found.is_dir() || found.is_file() {
            rediscover.push(to);
        }
        if from_present {
            rediscover.push(from);
        }
        self.rediscover_rename_paths(rediscover, unverified)
    }

    fn rediscover_rename_paths(
        &mut self,
        paths: impl IntoIterator<Item = CanonicalPath>,
        unverified: &mut VerificationBatch,
    ) -> Result<HashPlan, MasterError> {
        let mut plan = HashPlan::default();
        for path in paths {
            if !path.has_reserved_root_name() {
                match self.note_forced_subtree(path, unverified) {
                    Ok(sub) => plan.append(sub),
                    Err(err) => {
                        self.retire_unpublished_plan(plan);
                        return Err(err);
                    }
                }
            }
        }
        Ok(plan)
    }

    fn dir_index_matches_disk(
        &self,
        from: &CanonicalPath,
        to_host: &Path,
        pre_marked: Option<&HashSet<CanonicalPath>>,
    ) -> Result<bool, MasterError> {
        let indexed = self
            .store
            .range_meta(&CheckoutId::master(), from)
            .map_err(MasterError::index)?;
        let to_fs = meta::RootedFs::at_root(to_host);
        for (entry_path, indexed_meta) in indexed {
            if &entry_path == from {
                continue;
            }
            if !pre_marked.is_some_and(|set| set.contains(&entry_path))
                && self.is_unresolved(&entry_path)?
            {
                return Ok(false);
            }
            let rel = strip_central(from, &entry_path)?;
            match to_fs.inspect_for_hash_cached(&rel, Some(&indexed_meta))? {
                meta::Inspected::Ready(live) => {
                    if live != indexed_meta {
                        return Ok(false);
                    }
                }
                meta::Inspected::Absent
                | meta::Inspected::Obstructed(_)
                | meta::Inspected::NeedHash(_) => return Ok(false),
                meta::Inspected::Skipped => {}
            }
        }
        Ok(true)
    }
}
