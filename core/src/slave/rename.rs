use std::fs;
use std::io;
use std::path::Path;

use crate::apply::{self, ContentHook};
use crate::hash::FileNode;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata};
use crate::path::{CanonicalPath, canonical_to_host, confine_host, strip_central};
use crate::protocol::ProtocolMessage;

use super::outbound::DirtyMode;
use super::recovery::OutboundMode;
use super::{HandlePlan, RenameAction, Reply, Slave, SlaveError, decide_rename, is_reserved};

impl<C: ContentHook> Slave<C> {
    pub(super) fn on_rename(
        &mut self,
        checkout_id: String,
        from: CanonicalPath,
        to: CanonicalPath,
        from_basis: FileNode,
        to_new: FileMetadata,
    ) -> Result<HandlePlan, SlaveError> {
        if self.reserved_inbound(&checkout_id, &from)?
            || self.reserved_inbound(&checkout_id, &to)?
        {
            return Ok(HandlePlan::Reply(Reply::Send(Vec::new())));
        }
        if self.is_inbound_blocked(&checkout_id, &from)
            || self.is_inbound_blocked(&checkout_id, &to)
        {
            return Ok(HandlePlan::Reply(Reply::Send(Vec::new())));
        }
        let central = self.checkout(&checkout_id)?.central.clone();
        if from == central || to == central {
            return Ok(HandlePlan::Reply(Reply::Send(Vec::new())));
        }
        if from.covers(&to) || to.covers(&from) {
            return Ok(HandlePlan::Reply(Reply::Send(vec![
                ProtocolMessage::error(
                    "invalid_rename",
                    format!("cannot rename {} to {}", from.as_str(), to.as_str()),
                ),
            ])));
        }
        self.clear_pending_under(&checkout_id, &from);
        self.clear_pending_under(&checkout_id, &to);
        if !to_new.is_valid() {
            return Ok(HandlePlan::Reply(Reply::Send(vec![
                ProtocolMessage::error(
                    "invalid_metadata",
                    format!(
                        "{}: directory must have zero size and zero hash",
                        to.as_str()
                    ),
                ),
            ])));
        }
        self.outbound
            .clear_dirty_for_path(&checkout_id, &from, false);
        self.outbound
            .clear_dirty_for_path(&checkout_id, &to, to_new.kind == EntryKind::Dir);
        let from_indexed = self.meta(&checkout_id, &from)?;
        let from_live = self.live_meta(&checkout_id, &from, from_indexed.as_ref())?;
        let from_local = from_live.clone().or(from_indexed);
        let to_indexed = self.meta(&checkout_id, &to)?;
        let to_local = self
            .live_meta(&checkout_id, &to, to_indexed.as_ref())?
            .or(to_indexed);
        let last_synced_from = self.last_synced(&checkout_id, &from)?;
        let can_move_local = from_live.as_ref().is_some_and(|local| {
            local.kind == to_new.kind
                && (local.kind == EntryKind::Dir
                    || (local.content_hash == to_new.content_hash && local.size == to_new.size))
        });
        match decide_rename(
            from_local.as_ref(),
            to_local.as_ref(),
            from_basis,
            last_synced_from,
            &to_new,
        ) {
            RenameAction::NoopRefresh => {
                self.write_last_synced(&checkout_id, &from, None, None)?;
                self.write_last_synced(
                    &checkout_id,
                    &to,
                    Some(file_node(&to_new)),
                    Some(to_new.content_hash),
                )?;
                self.clear_convergence_cache(&checkout_id);
                let mut out = self.pump_outbound_to_pending()?;
                out.extend(self.maybe_emit_convergence_reports()?);
                Ok(HandlePlan::Reply(Reply::Send(out)))
            }
            RenameAction::CreateAtTo => {
                self.sidecar_local(&checkout_id, &to, to_local.as_ref(), to_new.content_hash)?;
                self.write_last_synced(&checkout_id, &from, None, None)?;
                self.apply_new(&checkout_id, to, to_new)
            }
            RenameAction::SidecarThenApply => {
                self.sidecar_local(
                    &checkout_id,
                    &from,
                    from_local.as_ref(),
                    to_new.content_hash,
                )?;
                self.sidecar_local(&checkout_id, &to, to_local.as_ref(), to_new.content_hash)?;
                self.finish_rename_move(
                    &checkout_id,
                    from,
                    to,
                    from_local.as_ref(),
                    to_local.as_ref(),
                    to_new,
                    can_move_local,
                )
            }
            RenameAction::Apply => {
                self.sidecar_local(&checkout_id, &to, to_local.as_ref(), to_new.content_hash)?;
                self.finish_rename_move(
                    &checkout_id,
                    from,
                    to,
                    from_local.as_ref(),
                    to_local.as_ref(),
                    to_new,
                    can_move_local,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_rename_move(
        &mut self,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
        from_local: Option<&FileMetadata>,
        to_local: Option<&FileMetadata>,
        to_new: FileMetadata,
        can_move_local: bool,
    ) -> Result<HandlePlan, SlaveError> {
        if can_move_local {
            if to_local.is_some_and(|local| local.kind == EntryKind::Dir)
                && to_new.kind != EntryKind::Dir
            {
                self.sidecar_dir_contents(checkout_id, &to)?;
                self.remove_path(checkout_id, &to, to_local)?;
            }
            self.apply_rename(checkout_id, from, to, to_new)?;
            self.clear_convergence_cache(checkout_id);
            let mut out = self.pump_outbound_to_pending()?;
            out.extend(self.maybe_emit_convergence_reports()?);
            Ok(HandlePlan::Reply(Reply::Send(out)))
        } else {
            if from_local.is_some_and(|local| local.kind == EntryKind::Dir) {
                self.sidecar_dir_contents(checkout_id, &from)?;
            }
            self.remove_path(checkout_id, &from, from_local)?;
            self.apply_new(checkout_id, to, to_new)
        }
    }

    fn apply_rename(
        &mut self,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
        to_new: FileMetadata,
    ) -> Result<(), SlaveError> {
        let (local, from_rel, to_rel) = {
            let checkout = self.checkout(checkout_id)?;
            (
                checkout.local.clone(),
                strip_central(&checkout.central, &from)?,
                strip_central(&checkout.central, &to)?,
            )
        };
        self.checkout_mut(checkout_id)?
            .inflight
            .arm(to.clone(), to_new.inflight_hash());
        if let Err(err) = apply::rename_live(&local, &from_rel, &to_rel, &to_new) {
            self.checkout_mut(checkout_id)?.inflight.disarm(&to);
            return Err(err.into());
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        self.index_ancestors(checkout_id, &to, index::LastSynced::AdoptLeaf)?;
        self.rename_index(&ck, &from, &to, &to_new, index::LastSynced::AdoptLeaf)?;
        Ok(())
    }

    pub(super) fn dispatch_rename(
        &mut self,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        let from_reserved = is_reserved(&central, &from);
        let to_reserved = is_reserved(&central, &to);
        if from_reserved && to_reserved {
            return Ok(Vec::new());
        }
        if from_reserved {
            self.outbound
                .mark_dirty(checkout_id, to, DirtyMode::CHANGED);
            return Ok(Vec::new());
        }
        if to_reserved {
            self.outbound
                .mark_dirty(checkout_id, from, DirtyMode::CHANGED);
            return Ok(Vec::new());
        }
        if from == to || from.covers(&to) || to.covers(&from) {
            self.outbound
                .mark_dirty(checkout_id, to, DirtyMode::CHANGED);
            return Ok(Vec::new());
        }
        let from_host = self.host_for(checkout_id, &from)?;
        let from_present = meta::still_present(&from_host).map_err(SlaveError::io(&from_host))?;
        if self.outbound_mode(checkout_id, &from) != OutboundMode::Steady
            || self.outbound_mode(checkout_id, &to) != OutboundMode::Steady
        {
            self.checkout_mut(checkout_id)?.inflight.disarm(&from);
            self.outbound
                .mark_dirty(checkout_id, from, DirtyMode::CHANGED);
            self.outbound
                .mark_dirty(checkout_id, to, DirtyMode::CHANGED);
            return Ok(Vec::new());
        }

        let host = self.host_for(checkout_id, &to)?;
        let from_meta = self.meta(checkout_id, &from)?;
        let from_basis = match &from_meta {
            Some(meta) => self
                .last_synced(checkout_id, &from)?
                .unwrap_or_else(|| file_node(meta)),
            None => {
                if meta::still_present(&host).map_err(SlaveError::io(&host))? {
                    self.outbound
                        .mark_dirty(checkout_id, to, DirtyMode::CHANGED);
                }
                if from_present {
                    self.outbound
                        .mark_dirty(checkout_id, from, DirtyMode::CHANGED);
                }
                return Ok(Vec::new());
            }
        };

        let found = match meta::collect_for_rescan_status(&host, from_meta.as_ref())
            .map_err(SlaveError::io(&host))?
        {
            meta::Collected::Present(found) => found,
            meta::Collected::Absent => {
                self.outbound
                    .mark_dirty(checkout_id, from, DirtyMode::CHANGED);
                return Ok(Vec::new());
            }
            meta::Collected::Skipped => return Ok(Vec::new()),
        };
        let from_prev = from_meta.as_ref().expect("checked above");
        let same_content = found.kind == from_prev.kind
            && (found.kind == EntryKind::Dir
                || (found.content_hash == from_prev.content_hash && found.size == from_prev.size));
        let agreed_matches = match self.last_synced_content(checkout_id, &from)? {
            Some(agreed) if found.kind != EntryKind::Dir => agreed == found.content_hash,
            _ => true,
        };
        let dir_matches = if from_present && found.kind == EntryKind::Dir {
            found == *from_prev && self.dir_index_matches_disk(checkout_id, &from, &host)?
        } else {
            true
        };
        if !same_content || !agreed_matches || !dir_matches {
            self.checkout_mut(checkout_id)?.inflight.disarm(&from);
            self.outbound
                .mark_dirty(checkout_id, from, DirtyMode::CHANGED);
            self.outbound
                .mark_dirty(checkout_id, to, DirtyMode::CHANGED);
            return Ok(Vec::new());
        }

        let ck = self.checkout(checkout_id)?.id.clone();
        self.index_ancestors(checkout_id, &to, index::LastSynced::Keep)?;
        self.rename_index(&ck, &from, &to, &found, index::LastSynced::Keep)?;
        self.outbound
            .record_rename(checkout_id, from.clone(), to.clone());
        if from_present {
            self.outbound
                .mark_dirty(checkout_id, from.clone(), DirtyMode::CHANGED);
        }
        Ok(vec![ProtocolMessage::Rename {
            checkout_id: checkout_id.into(),
            from,
            to,
            from_basis,
            to_new: found,
        }])
    }

    fn dir_index_matches_disk(
        &self,
        checkout_id: &str,
        from: &CanonicalPath,
        to_host: &Path,
    ) -> Result<bool, SlaveError> {
        let ck = self.checkout(checkout_id)?.id.clone();
        let indexed = self
            .store
            .range_meta(&ck, from)
            .map_err(SlaveError::index)?;
        for (entry_path, indexed_meta) in indexed {
            if &entry_path == from {
                continue;
            }
            let rel = strip_central(from, &entry_path)?;
            let child_host = canonical_to_host(to_host, &rel);
            match meta::inspect_for_hash(&child_host, Some(&indexed_meta))
                .map_err(SlaveError::io(&child_host))?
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

    pub(super) fn undo_rename_disk(
        &self,
        checkout_id: &str,
        from: &CanonicalPath,
        to: &CanonicalPath,
    ) -> Result<bool, SlaveError> {
        let checkout = self.checkout(checkout_id)?;
        let from_rel = strip_central(&checkout.central, from)?;
        let to_rel = strip_central(&checkout.central, to)?;
        let from_host = confine_host(&checkout.local, &from_rel)?;
        let to_host = confine_host(&checkout.local, &to_rel)?;
        let to_exists = match fs::symlink_metadata(&to_host) {
            Ok(_) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(SlaveError::io(&to_host)(err)),
        };
        let from_gone = match fs::symlink_metadata(&from_host) {
            Ok(_) => false,
            Err(err) if err.kind() == io::ErrorKind::NotFound => true,
            Err(err) => return Err(SlaveError::io(&from_host)(err)),
        };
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
