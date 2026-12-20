use crate::hashing::HashPlan;
use crate::index;
use crate::meta::{self, FileMetadata};
use crate::path::{CanonicalPath, join_central, strip_central};
use crate::storage::CheckoutId;

use super::roster::Origin;
use super::{Master, MasterError};

impl Master {
    pub(super) fn commit_rename(
        &mut self,
        origin: &Origin,
        from: &CanonicalPath,
        to: &CanonicalPath,
        from_previous: &FileMetadata,
        to_new: &FileMetadata,
    ) -> Result<u64, MasterError> {
        let missing_ancestors = self.collect_missing_ancestors(to)?;
        self.rename_index(
            from,
            to,
            to_new,
            &missing_ancestors,
            index::LastSynced::AdoptLeaf,
        )?;
        let to_seq = self
            .store
            .entry_seq(to)
            .map_err(MasterError::index)?
            .unwrap_or_else(|| self.store.master_seq().unwrap_or(0));
        let notify_seq = self.master_seq()?;
        self.notify_change(origin, from, from_previous.is_dir(), notify_seq);
        self.notify_change(origin, to, to_new.is_dir(), notify_seq);
        if notify_seq > to_seq {
            if let Origin::Slave { slave, .. } = origin {
                self.roster.notify_change(slave, notify_seq);
            }
        }
        Ok(to_seq)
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
        let from_present = self.still_present_central(&from)?;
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
        let collected = match self.central_host(&to) {
            Some(host_to) => meta::collect_for_rescan_status(&host_to, Some(&from_previous))
                .map_err(MasterError::io(&host_to))?,
            None => meta::Collected::Absent,
        };
        let found = match collected {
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
            found == from_previous && self.dir_index_matches_disk(&from, &to)?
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
        to: &CanonicalPath,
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
            let target = join_central(to, rel.as_str().trim_start_matches('/'))?;
            let Some(child_host) = self.central_host(&target) else {
                return Ok(false);
            };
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
