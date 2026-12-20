use crate::index;
use crate::meta;
use crate::path::{CanonicalPath, join_central, strip_central};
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
        let from_present = self.still_present(checkout_id, &from)?;
        let to_host = self.resolve_present_host(checkout_id, &to)?;
        let from_prev = self.meta(checkout_id, &from)?;
        let from_row = self.last_synced_row(checkout_id, &from)?;
        let from_seq = from_row.as_ref().and_then(|r| r.base_seq);
        let Some(from_prev) = from_prev.filter(|_| from_seq.is_some()) else {
            if from_present {
                self.mark_dirty(checkout_id, from, DirtyMode::CHANGED);
            } else {
                if self.meta(checkout_id, &from)?.is_some() {
                    let ck = self.checkout(checkout_id)?.id.clone();
                    self.write_index(&ck, &from, None, index::LastSynced::Keep)?;
                }
                self.clear_dirty_for_path(checkout_id, &from, false);
            }
            let to_present = match &to_host {
                Some(host) => meta::still_present(host).map_err(SlaveError::io(host))?,
                None => false,
            };
            if to_present || self.meta(checkout_id, &to)?.is_some() {
                self.mark_dirty(checkout_id, to, DirtyMode::CHANGED);
            }
            return Ok(Vec::new());
        };
        let to_row = self.last_synced_row(checkout_id, &to)?;

        let collected = match &to_host {
            Some(host) => meta::collect_for_rescan_status(host, Some(&from_prev))
                .map_err(SlaveError::io(host))?,
            None => meta::Collected::Absent,
        };
        let found = match collected {
            meta::Collected::Present(found) => found,
            meta::Collected::Absent => {
                self.fallback_rename_dirty(checkout_id, from, to);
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
            || (found == from_prev && self.dir_index_matches_disk(checkout_id, &from, &to)?);
        let to_compatible = to_row
            .as_ref()
            .and_then(|r| r.meta.as_ref())
            .is_none_or(|prev| prev.is_dir() == found.is_dir());
        if !same_content || !agreed_matches || !dir_matches || !to_compatible {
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
        to: &CanonicalPath,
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
            let target = join_central(to, rel.as_str().trim_start_matches('/'))?;
            let Some(child_host) = self.resolve_present_host(checkout_id, &target)? else {
                return Ok(false);
            };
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
}
