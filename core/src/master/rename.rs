use std::path::Path;

use crate::apply;
use crate::hash::FileNode;
use crate::hashing::HashPlan;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata};
use crate::path::{CanonicalPath, canonical_to_host, strip_central};
use crate::protocol::{ProtocolMessage, TransferFailure, TransferId};
use crate::storage::CheckoutId;

use super::roster::Origin;
use super::{CasDecision, Master, MasterError, Reply, decide_cas, path_is_reserved};

impl Master {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_rename(
        &mut self,
        peer: [u8; 32],
        transfer_id: TransferId,
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
        base_seq: Option<u64>,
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
        if let Some(existing) = self.find_case_collision(&to, Some(&from))? {
            return Ok(Reply::Send(ProtocolMessage::transfer_failed(
                transfer_id,
                checkout_id,
                to,
                TransferFailure::CaseCollision {
                    existing: existing.as_str().into(),
                },
            )));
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
        let seq_matched = base_seq.is_some()
            && current_from.is_some()
            && self.store.entry_seq(&from).map_err(MasterError::index)? == base_seq;
        if !seq_matched {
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
        let committed = match apply::mutate_rename(
            &self.central_root,
            &from,
            &to,
            expected_from,
            &to_new,
        )? {
            apply::RenameMutationResult::Applied(committed) => committed,
            apply::RenameMutationResult::DivergedFrom(obs) => {
                return Ok(Reply::Send(ProtocolMessage::transfer_rejected(
                    transfer_id,
                    checkout_id,
                    from,
                    obs.into_meta(),
                )));
            }
            apply::RenameMutationResult::DivergedTo(obs) => {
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
        let seq = match self.commit_rename(&origin, &from, &to, &from_previous, &to_new) {
            Ok(seq) => seq,
            Err(err) => {
                committed.rollback();
                return Err(err);
            }
        };
        Ok(Reply::Send(ProtocolMessage::transfer_accepted_seq(
            transfer_id,
            checkout_id,
            to,
            Some(file_node(&to_new)),
            seq,
        )))
    }

    pub(super) fn commit_rename(
        &mut self,
        origin: &Origin,
        from: &CanonicalPath,
        to: &CanonicalPath,
        from_previous: &FileMetadata,
        to_new: &FileMetadata,
    ) -> Result<u64, MasterError> {
        self.drop_pending_under(from);
        self.drop_pending_under(to);

        self.index_ancestors(to)?;
        self.rename_index(from, to, to_new, index::LastSynced::AdoptLeaf)?;
        let seq = self
            .store
            .entry_seq(to)
            .map_err(MasterError::index)?
            .unwrap_or_else(|| self.store.master_seq().unwrap_or(0));
        self.notify_change(origin, from, from_previous.is_dir(), seq);
        self.notify_change(origin, to, to_new.is_dir(), seq);
        Ok(seq)
    }

    pub(super) fn note_renamed(
        &mut self,
        from: CanonicalPath,
        to: CanonicalPath,
    ) -> Result<HashPlan, MasterError> {
        let from_reserved = from.has_reserved_root_name();
        let to_reserved = to.has_reserved_root_name();
        if from_reserved && to_reserved {
            return Ok(HashPlan::default());
        }
        if !to_reserved {
            if let Some(existing) = self.find_case_collision(&to, Some(&from))? {
                return Err(MasterError::CaseCollision { path: to, existing });
            }
        }
        if from_reserved {
            return self.note_changed(to);
        }
        let host_from = canonical_to_host(&self.central_root, &from);
        let from_present =
            meta::still_present(&host_from).map_err(MasterError::io(&host_from))?;
        if to_reserved {
            if from_present {
                return self.note_changed(from);
            }
            self.note_removed(&from)?;
            return Ok(HashPlan::default());
        }
        if from == to || from.covers(&to) || to.covers(&from) {
            return self.note_changed(to);
        }
        let from_previous = self.meta(&from)?;
        let Some(from_previous) = from_previous else {
            let mut plan = self.note_changed(to)?;
            if from_present {
                plan.append(self.note_changed(from)?);
            }
            return Ok(plan);
        };
        let host_to = canonical_to_host(&self.central_root, &to);
        let found = match meta::collect_for_rescan_status(&host_to, Some(&from_previous))
            .map_err(MasterError::io(&host_to))?
        {
            meta::Collected::Present(found) => found,
            meta::Collected::Absent => {
                if from_present {
                    return self.note_changed(from);
                }
                self.note_removed(&from)?;
                return Ok(HashPlan::default());
            }
            meta::Collected::Skipped => return Ok(HashPlan::default()),
        };
        let same_content =
            found.kind() == from_previous.kind() && found.content() == from_previous.content();
        let dir_matches = if from_present && found.is_dir() {
            found == from_previous && self.dir_index_matches_disk(&from, &host_to)?
        } else {
            true
        };
        if !same_content || !dir_matches {
            let mut plan = if from_present {
                self.note_changed(from)?
            } else {
                self.note_removed(&from)?;
                HashPlan::default()
            };
            let walk = found.is_dir();
            self.note_present(to.clone(), found)?;
            if walk {
                plan.append(self.plan_existing_children(&to)?);
            }
            return Ok(plan);
        }
        self.commit_rename(&Origin::Local, &from, &to, &from_previous, &found)?;
        if from_present {
            return self.note_changed(from);
        }
        Ok(HashPlan::default())
    }

    fn dir_index_matches_disk(
        &self,
        from: &CanonicalPath,
        to_host: &Path,
    ) -> Result<bool, MasterError> {
        let indexed = self
            .store
            .range_meta(&CheckoutId::master(), from)
            .map_err(MasterError::index)?;
        for (entry_path, indexed_meta) in indexed {
            if &entry_path == from {
                continue;
            }
            let rel = strip_central(from, &entry_path)?;
            let child_host = canonical_to_host(to_host, &rel);
            match meta::inspect_for_hash(&child_host, Some(&indexed_meta))
                .map_err(MasterError::io(&child_host))?
            {
                meta::Inspected::Ready(live) => {
                    if live != indexed_meta {
                        return Ok(false);
                    }
                }
                meta::Inspected::Absent | meta::Inspected::NeedHash(_) => return Ok(false),
                meta::Inspected::Skipped => {}
            }
        }
        Ok(true)
    }
}
