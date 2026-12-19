use std::fs;
use std::path::Path;

use crate::index;
use crate::meta::{self, PathPresence};
use crate::path::{CanonicalPath, canonical_to_host, confine_host, strip_central};
use crate::protocol::ProtocolMessage;

use super::cycle::DirtyMode;
use super::{Slave, SlaveError, is_reserved};

impl Slave {
    pub(super) fn dispatch_rename(
        &mut self,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        let (from_res, to_res) = (is_reserved(&central, &from), is_reserved(&central, &to));
        if from_res || to_res || from == to || from.covers(&to) || to.covers(&from) {
            if !to_res {
                self.mark_dirty(checkout_id, to, DirtyMode::CHANGED);
            } else if !from_res {
                self.mark_dirty(checkout_id, from, DirtyMode::CHANGED);
            }
            return Ok(Vec::new());
        }
        let from_host = self.host_for(checkout_id, &from)?;
        let from_present = meta::still_present(&from_host).map_err(SlaveError::io(&from_host))?;

        let host = self.host_for(checkout_id, &to)?;
        let Some(from_prev) = self.meta(checkout_id, &from)? else {
            if meta::still_present(&host).map_err(SlaveError::io(&host))? {
                self.mark_dirty(checkout_id, to, DirtyMode::CHANGED);
            }
            if from_present {
                self.mark_dirty(checkout_id, from, DirtyMode::CHANGED);
            }
            return Ok(Vec::new());
        };
        let from_row = self.last_synced_row(checkout_id, &from)?;
        let to_row = self.last_synced_row(checkout_id, &to)?;

        let found = match meta::collect_for_rescan_status(&host, Some(&from_prev))
            .map_err(SlaveError::io(&host))?
        {
            meta::Collected::Present(found) => found,
            meta::Collected::Absent => {
                self.mark_dirty(checkout_id, from, DirtyMode::CHANGED);
                return Ok(Vec::new());
            }
            meta::Collected::Skipped => return Ok(Vec::new()),
        };
        let same_content = found.kind() == from_prev.kind() && found.content() == from_prev.content();
        let agreed_matches = match from_row.as_ref().and_then(|r| r.content_hash) {
            Some(agreed) if !found.is_dir() => agreed == found.content_hash(),
            _ => true,
        };
        let dir_matches = !from_present
            || !found.is_dir()
            || (found == from_prev && self.dir_index_matches_disk(checkout_id, &from, &host)?);
        if !same_content || !agreed_matches || !dir_matches {
            self.fallback_rename_dirty(checkout_id, from, to);
            return Ok(Vec::new());
        }

        let ck = self.checkout(checkout_id)?.id.clone();
        self.index_ancestors(checkout_id, &to, index::LastSynced::Keep)?;
        self.rename_index(&ck, &from, &to, &found, index::LastSynced::Keep)?;
        let transfer_id = self.alloc_transfer_id();
        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            ck.cycle
                .record_rename(transfer_id, from.clone(), to.clone());
        }
        if from_present {
            self.mark_dirty(checkout_id, from.clone(), DirtyMode::CHANGED);
        }
        let from_seq = from_row.as_ref().and_then(|r| r.base_seq);
        let from_base = from_row.and_then(|r| r.meta);
        let to_seq = to_row.as_ref().and_then(|r| r.base_seq);
        let to_base = to_row.and_then(|r| r.meta);
        Ok(vec![ProtocolMessage::commit_rename(
            transfer_id,
            checkout_id,
            from,
            from_seq,
            from_base,
            to,
            to_seq,
            to_base,
            found,
        )])
    }

    fn fallback_rename_dirty(
        &mut self,
        checkout_id: &str,
        from: CanonicalPath,
        to: CanonicalPath,
    ) {
        self.mark_dirty(checkout_id, from, DirtyMode::CHANGED);
        self.mark_dirty(checkout_id, to, DirtyMode::CHANGED);
    }

    fn dir_index_matches_disk(
        &self,
        checkout_id: &str,
        from: &CanonicalPath,
        to_host: &Path,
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
