use std::fs;
use std::io;
use std::time::Instant;

use crate::apply::{self, ContentHook};
use crate::hash::FileNode;
use crate::hashing::HashPlan;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata};
use crate::path::{CanonicalPath, confine_host, strip_central};
use crate::protocol::ProtocolMessage;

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
        let central = self.checkout(&checkout_id)?.central.clone();
        if from == central || to == central {
            return Ok(HandlePlan::Reply(Reply::Send(Vec::new())));
        }
        self.clear_pending_under(&checkout_id, &from);
        self.clear_pending_under(&checkout_id, &to);
        if !to_new.is_valid() {
            return Ok(HandlePlan::Reply(Reply::Send(vec![ProtocolMessage::error(
                "invalid_metadata",
                format!(
                    "{}: directory must have zero size and zero hash",
                    to.as_str()
                ),
            )])));
        }
        let from_local = self.meta(&checkout_id, &from)?;
        let to_local = self.meta(&checkout_id, &to)?;
        let last_synced_from = self.last_synced(&checkout_id, &from)?;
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
                Ok(HandlePlan::Reply(Reply::Send(Vec::new())))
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
                let can_move_local = from_local.as_ref().is_some_and(|local| {
                    local.kind == to_new.kind
                        && (local.kind == EntryKind::Dir
                            || (local.content_hash == to_new.content_hash
                                && local.size == to_new.size))
                });
                if can_move_local {
                    self.apply_rename(&checkout_id, from, to, to_new)?;
                    Ok(HandlePlan::Reply(Reply::Send(Vec::new())))
                } else {
                    self.remove_path(&checkout_id, &from, from_local.as_ref())?;
                    self.apply_new(&checkout_id, to, to_new)
                }
            }
            RenameAction::Apply => {
                self.sidecar_local(&checkout_id, &to, to_local.as_ref(), to_new.content_hash)?;
                self.apply_rename(&checkout_id, from, to, to_new)?;
                Ok(HandlePlan::Reply(Reply::Send(Vec::new())))
            }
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
        self.write_index(&ck, &from, None, index::LastSynced::AdoptLeaf)?;
        self.index_ancestors(checkout_id, &to)?;
        self.write_index(&ck, &to, Some(&to_new), index::LastSynced::AdoptLeaf)?;
        if to_new.kind == EntryKind::Dir {
            self.reindex_descendants(checkout_id, &to, index::LastSynced::AdoptLeaf)?;
        }
        Ok(())
    }

    pub(super) fn note_renamed(
        &mut self,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
    ) -> Result<HashPlan, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        let from_reserved = is_reserved(&central, &from);
        let to_reserved = is_reserved(&central, &to);
        if from_reserved && to_reserved {
            return Ok(HashPlan::default());
        }
        if from_reserved {
            return self.note_changed(checkout_id, to);
        }
        if to_reserved {
            return Ok(HashPlan::send(self.note_removed(checkout_id, &from)?));
        }

        let host = self.host_for(checkout_id, &to)?;
        let from_meta = self.meta(checkout_id, &from)?;
        let from_basis = match &from_meta {
            Some(meta) => self
                .last_synced(checkout_id, &from)?
                .unwrap_or_else(|| file_node(meta)),
            None => {
                if meta::collect_from_path(&host)
                    .map_err(SlaveError::io(&host))?
                    .is_some()
                {
                    return self.note_changed(checkout_id, to);
                }
                return Ok(HashPlan::default());
            }
        };

        let found = match meta::collect_for_rescan_status(&host, from_meta.as_ref())
            .map_err(SlaveError::io(&host))?
        {
            meta::Collected::Present(found) => found,
            meta::Collected::Absent => {
                return Ok(HashPlan::send(self.note_removed(checkout_id, &from)?));
            }
            meta::Collected::Skipped => return Ok(HashPlan::default()),
        };
        let from_prev = from_meta.as_ref().expect("checked above");
        let same_content = found.kind == from_prev.kind
            && (found.kind == EntryKind::Dir
                || (found.content_hash == from_prev.content_hash && found.size == from_prev.size));
        let agreed_matches = match self.last_synced_content(checkout_id, &from)? {
            Some(agreed) if found.kind != EntryKind::Dir => agreed == found.content_hash,
            _ => true,
        };
        if !same_content || !agreed_matches {
            self.checkout_mut(checkout_id)?.inflight.disarm(&from);
            let mut plan = HashPlan::send(self.reconcile_delete(checkout_id, &from)?);
            plan.append(self.note_changed(checkout_id, to)?);
            return Ok(plan);
        }

        let ck = self.checkout(checkout_id)?.id.clone();
        self.write_index(&ck, &from, None, index::LastSynced::Keep)?;
        self.index_ancestors(checkout_id, &to)?;
        self.write_index(&ck, &to, Some(&found), index::LastSynced::Keep)?;
        if found.kind == EntryKind::Dir {
            self.reindex_descendants(checkout_id, &to, index::LastSynced::Keep)?;
        }
        self.pending_renames.insert(
            (checkout_id.into(), from.clone()),
            to.clone(),
            Instant::now(),
        );
        Ok(HashPlan::send(vec![ProtocolMessage::Rename {
            checkout_id: checkout_id.into(),
            from,
            to,
            from_basis,
            to_new: found,
        }]))
    }

    pub(super) fn reindex_descendants(
        &mut self,
        checkout_id: &str,
        dir: &CanonicalPath,
        last_synced: index::LastSynced,
    ) -> Result<(), SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        let relative = strip_central(&central, dir)?;
        let disk = self.walk_from(checkout_id, relative)?;
        let ck = self.checkout(checkout_id)?.id.clone();
        for (path, found) in disk {
            if &path == dir {
                continue;
            }
            self.write_index(&ck, &path, Some(&found), last_synced)?;
        }
        Ok(())
    }

    pub(super) fn clear_pending_rename(&mut self, checkout_id: &str, path: &CanonicalPath) {
        if self
            .pending_renames
            .remove(&(checkout_id.to_string(), path.clone()))
            .is_some()
        {
            return;
        }
        self.pending_renames
            .retain(|(ck, from), to| !(ck == checkout_id && (from == path || to == path)));
    }

    pub(super) fn take_pending_rename(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Option<(CanonicalPath, CanonicalPath)> {
        if let Some(to) = self
            .pending_renames
            .remove(&(checkout_id.to_string(), path.clone()))
        {
            return Some((path.clone(), to));
        }
        let key = self
            .pending_renames
            .oldest_key_where(|key, to| key.0 == checkout_id && to == path)
            .cloned()?;
        let to = self.pending_renames.remove(&key)?;
        Some((key.1, to))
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
