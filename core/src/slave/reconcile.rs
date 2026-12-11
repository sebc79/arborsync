use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::time::Instant;

use crate::apply::{self, ContentHook};
use crate::crawl::{
    DirListPage, RescanStat, RescanStated, RescanWalk, STEP_BUDGET, WalkError, Walked,
};
use crate::hashing::{HashKey, HashPlan};
use crate::index;
use crate::merkle::{DirChild, file_node};
use crate::meta::{self, EntryKind, FileMetadata, Inspected};
use crate::path::{
    CanonicalPath, EntryName, canonical_to_host, confine_host, join_central, strip_central,
};
use crate::protocol::{ProtocolMessage, RestoreEpoch};
use crate::reconcile::{TreeAuthority, WalkAction, decide_under};
use crate::storage::CheckoutId;

use super::outbound::{DirtyMode, LockKind};
use super::{Reply, Slave, SlaveError, is_reserved};

impl<C: ContentHook> Slave<C> {
    pub fn crawl_pending(&self) -> bool {
        self.crawl.pending()
    }

    /// Leftover dir-list pages must not enqueue more asks while a fulfill is
    /// in flight. Rescan hashing can still step; those announces are not pages.
    pub fn should_step_crawl(&self, serving: bool) -> bool {
        self.crawl.runnable() && !(serving && self.crawl.has_pages())
    }

    pub fn crawl_step(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let plan = self.step_crawl(STEP_BUDGET)?;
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
        walk.take_unstated(STEP_BUDGET, |path| read_txn.get_meta(&ck, path))
            .map_err(into_slave_walk_err)
    }

    pub fn abort_rescan(&mut self, checkout_id: &str) {
        self.crawl.drop_rescan(checkout_id);
        self.hashing
            .retain(|key, _| !matches!(key, HashKey::Checkout { id, .. } if id == checkout_id));
        let mut dropped = Vec::new();
        self.pending_hash.retain(|need| match &need.key {
            HashKey::Checkout { id, path } if id == checkout_id => {
                dropped.push((id.clone(), path.clone()));
                false
            }
            _ => true,
        });
        for (id, path) in dropped {
            self.outbound.release_hashing(&id, &path);
        }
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
        let mut plan = HashPlan::default();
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
                        match self.absorb_walked(&front_id, std::iter::once(row)) {
                            Ok(part) => plan.append(part),
                            Err(err) => first_err = Some(err),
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
            self.abort_rescan(&front_id);
            return Err(err);
        }
        if let Some(walk) = self.crawl.take_finished_rescan() {
            plan.send.extend(self.commit_rescan(walk)?);
            self.status.rescan(None);
        }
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
        let mut out = Vec::new();
        while self.crawl.pending() || !self.pending_hash.is_empty() {
            let mut jobs = self.take_hash_jobs();
            if self.crawl.pending() {
                let plan = self.step_crawl(usize::MAX)?;
                for msg in &plan.send {
                    self.status.outbound(None, msg);
                }
                out.extend(plan.send);
                jobs.extend(plan.hash);
            }
            if !jobs.is_empty() {
                out.extend(self.drain_hash_jobs(jobs)?);
            } else if !self.crawl.runnable() {
                break;
            }
        }
        Ok(out)
    }

    pub fn rescan(&mut self, checkout_id: &str) -> Result<Vec<ProtocolMessage>, SlaveError> {
        self.start_rescan(checkout_id)?;
        let mut out = Vec::new();
        while self.crawl.has_rescan() {
            let plan = self.step_crawl(usize::MAX)?;
            out.extend(plan.send);
            out.extend(self.drain_hash_jobs(plan.hash)?);
        }
        for msg in &out {
            self.status.outbound(None, msg);
        }
        Ok(out)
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
        self.subscribed = true;
        self.pending.clear();
        self.pending_pulls.clear();
        self.outbound.clear_all();
        let ids = self.sorted_checkout_ids();
        for id in &ids {
            let (ck, central) = self.checkout_id_central(id)?;
            // A parent hash can still match the master after a child was indexed.
            // The listing then never opens that parent, so a slave-only file stays
            // put until this rescan finishes. Rewrite those hashes before the report.
            index::repair_dir_nodes(&self.store, &ck, &central).map_err(SlaveError::index)?;
            self.dirs.remove(&ck);
            self.start_rescan(id)?;
        }
        let plan = self.step_crawl(STEP_BUDGET)?;
        self.pending_hash.extend(plan.hash);
        let mut out = plan.send;
        let still_rescanning: Vec<String> = ids
            .into_iter()
            .filter(|id| self.crawl.rescanning(id))
            .collect();
        if !still_rescanning.is_empty() {
            let mut reports = self.root_reports_for(&still_rescanning)?;
            reports.extend(out);
            out = reports;
        }
        if self
            .checkouts
            .values()
            .any(|ck| !ck.quarantined_prefixes.is_empty())
        {
            out.push(self.epoch_report());
        }
        out.extend(self.maybe_emit_convergence_reports()?);
        Ok(Reply::Send(out))
    }

    fn root_reports_for(&self, ids: &[String]) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let (ck, central) = self.checkout_id_central(id)?;
            if !self.is_central_covered_by_recovery(id) {
                out.push(self.root_report(id, &ck, &central)?);
            }
            out.extend(self.epoch_reports(id, &central, &ck)?);
        }
        Ok(out)
    }

    pub(super) fn on_restore_epochs(
        &mut self,
        epochs: Vec<RestoreEpoch>,
    ) -> Result<Reply, SlaveError> {
        let ids = self.sorted_checkout_ids();
        for id in &ids {
            let (ck, central) = self.checkout_id_central(id)?;
            let mut kept = Vec::new();
            for epoch in &epochs {
                if !central.covers(&epoch.prefix) && !epoch.prefix.covers(&central) {
                    continue;
                }
                if self.is_source_shielded(id, &epoch.prefix) {
                    continue;
                }
                let stored = self
                    .store
                    .applied_epoch(&ck, &epoch.prefix)
                    .map_err(SlaveError::index)?;
                if stored.is_none_or(|generation| epoch.generation > generation) {
                    kept.push(epoch.clone());
                }
            }
            self.checkout_mut(id)?.unapplied_epochs = kept;
        }
        if !self.subscribed {
            return Ok(Reply::Send(Vec::new()));
        }
        let mut out = Vec::new();
        for id in &ids {
            let (ck, central, unapplied) = {
                let checkout = self.checkout(id)?;
                (
                    checkout.id.clone(),
                    checkout.central.clone(),
                    checkout.unapplied_epochs.clone(),
                )
            };
            let mut reported = HashSet::new();
            for epoch in &unapplied {
                let report_path = if central.covers(&epoch.prefix) {
                    &epoch.prefix
                } else {
                    &central
                };
                if reported.insert(report_path.clone()) {
                    out.push(self.root_report(id, &ck, report_path)?);
                }
            }
        }
        Ok(Reply::Send(out))
    }

    fn epoch_reports(
        &self,
        checkout_id: &str,
        central: &CanonicalPath,
        ck: &CheckoutId,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = Vec::new();
        let Some(checkout) = self.checkouts.get(checkout_id) else {
            return Ok(out);
        };
        for epoch in &checkout.unapplied_epochs {
            if epoch.prefix == *central || !central.covers(&epoch.prefix) {
                continue;
            }
            out.push(self.root_report(checkout_id, ck, &epoch.prefix)?);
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

    pub(super) fn authority_for(&self, checkout_id: &str, path: &CanonicalPath) -> TreeAuthority {
        if self.active_source_for(checkout_id, path).is_some()
            && self.source_rescan_ready(checkout_id)
        {
            return TreeAuthority::PushSource;
        }
        if self.checkouts.get(checkout_id).is_some_and(|checkout| {
            checkout
                .unapplied_epochs
                .iter()
                .any(|epoch| epoch.prefix.covers(path))
                || checkout
                    .recovery_fences
                    .iter()
                    .any(|fence| fence.prefix.covers(path))
        }) {
            TreeAuthority::Restore
        } else {
            TreeAuthority::Steady
        }
    }

    pub(super) fn overlaps_unapplied_epoch(&self, checkout_id: &str, path: &CanonicalPath) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|checkout| {
            checkout
                .unapplied_epochs
                .iter()
                .any(|epoch| epoch.prefix.covers(path) || path.covers(&epoch.prefix))
        })
    }

    pub(super) fn on_root_ack(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        matched: bool,
    ) -> Result<Reply, SlaveError> {
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        if matched {
            if self.crawl.rescanning(checkout_id) {
                return Ok(Reply::Send(Vec::new()));
            }
            let completed = {
                let checkout = self.checkout_mut(checkout_id)?;
                let mut done = Vec::new();
                checkout.unapplied_epochs.retain(|epoch| {
                    let covered = path.covers(&epoch.prefix)
                        || (path == central && epoch.prefix.covers(&central));
                    if covered {
                        done.push(epoch.clone());
                        false
                    } else {
                        true
                    }
                });
                done
            };
            for epoch in completed {
                self.store
                    .put_applied_epoch(&ck, &epoch.prefix, epoch.generation)
                    .map_err(SlaveError::index)?;
            }
            return Ok(Reply::Send(Vec::new()));
        }
        if let Some(msgs) = self.handle_recovery_root_ack_mismatch(checkout_id, &path)? {
            return Ok(Reply::Send(msgs));
        }
        let path = if central.covers(&path) { path } else { central };
        Ok(Reply::Send(vec![dir_list_request(checkout_id, path)]))
    }

    pub(super) fn on_dir_list(
        &mut self,
        checkout_id: String,
        path: CanonicalPath,
        after: Option<EntryName>,
        entries: Vec<DirChild>,
        more: bool,
    ) -> Result<Reply, SlaveError> {
        if let Some(msgs) =
            self.try_handle_preview_dir_list(&checkout_id, &path, after.as_ref(), &entries, more)?
        {
            return Ok(Reply::Send(msgs));
        }
        self.pending_pulls
            .remove(&(checkout_id.clone(), path.clone()));
        self.maybe_materialize_sealed_dir(&checkout_id, &path, entries.is_empty())?;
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
        let mut plan = self.step_crawl(STEP_BUDGET)?;
        self.pending_hash.extend(plan.hash);
        plan.send.extend(self.maybe_emit_convergence_reports()?);
        Ok(Reply::Send(plan.send))
    }

    pub(super) fn ensure_local_dir(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<(), SlaveError> {
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        let host = confine_host(&local, &relative)?;
        fs::create_dir_all(&host).map_err(SlaveError::io(&host))?;
        let found = meta::collect_from_path(&host)
            .map_err(SlaveError::io(&host))?
            .unwrap_or_else(|| FileMetadata::directory(0, 0o040755));
        apply::mkdir_live(&local, &relative, &found)?;
        let ck = self.checkout(checkout_id)?.id.clone();
        if self.meta(checkout_id, path)?.is_none() {
            self.index_ancestors(checkout_id, path, index::LastSynced::Keep)?;
            self.write_index(&ck, path, Some(&found), index::LastSynced::Keep)?;
        }
        Ok(())
    }

    pub(super) fn start_rescan(&mut self, checkout_id: &str) -> Result<(), SlaveError> {
        if self.crawl.rescanning(checkout_id) {
            return Ok(());
        }
        let (ck, local, central) = self.checkout_info(checkout_id)?;
        let previous = self
            .store
            .get_meta(&ck, &central)
            .map_err(SlaveError::index)?;
        let root =
            meta::collect_for_rescan(&local, previous.as_ref()).map_err(SlaveError::io(&local))?;
        self.crawl.push_rescan(RescanWalk::begin(
            checkout_id.into(),
            ck,
            local,
            central,
            CanonicalPath::root(),
            root,
            previous,
        )?);
        Ok(())
    }

    pub(super) fn step_crawl(&mut self, budget: usize) -> Result<HashPlan, SlaveError> {
        if self.crawl.has_pages() {
            return self.step_dir_list(budget);
        }
        self.step_rescan(budget)
    }

    fn step_rescan(&mut self, budget: usize) -> Result<HashPlan, SlaveError> {
        let Some(walk) = self.crawl.front_rescan_mut() else {
            return Ok(HashPlan::default());
        };
        let ck = walk.ck.clone();
        let checkout_id = walk.checkout_id.clone();
        let newly = {
            let read_txn = self.store.begin_read().map_err(SlaveError::index)?;
            match walk
                .collect(budget, |path| read_txn.get_meta(&ck, path))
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
        let mut plan = match self.absorb_walked(&checkout_id, newly) {
            Ok(plan) => plan,
            Err(err) => {
                self.abort_rescan(&checkout_id);
                return Err(err);
            }
        };
        let Some(walk) = self.crawl.take_finished_rescan() else {
            return Ok(plan);
        };
        plan.send.extend(self.commit_rescan(walk)?);
        self.status.rescan(None);
        Ok(plan)
    }

    fn absorb_walked(
        &mut self,
        checkout_id: &str,
        newly: impl IntoIterator<Item = Walked>,
    ) -> Result<HashPlan, SlaveError> {
        let mut plan = HashPlan::default();
        for row in newly {
            match row {
                Walked::Ready(path, found, previous) => {
                    if self
                        .outbound
                        .has_subtree_rename_or_delete(checkout_id, &path)
                    {
                        self.outbound
                            .mark_dirty(checkout_id, path.clone(), DirtyMode::CHANGED);
                        if let Some(walk) = self.crawl.front_rescan_mut() {
                            if walk.checkout_id == checkout_id {
                                walk.found.remove(&path);
                            }
                        }
                        continue;
                    }
                    let current = self.meta(checkout_id, &path)?;
                    if current != previous {
                        if let Some(walk) = self.crawl.front_rescan_mut() {
                            if walk.checkout_id == checkout_id {
                                walk.found.remove(&path);
                            }
                        }
                        continue;
                    }
                    let msgs =
                        self.announce_new_to_index(checkout_id, path.clone(), found.clone())?;
                    if !msgs.is_empty() {
                        if let Some(walk) = self.crawl.front_rescan_mut() {
                            if walk.checkout_id == checkout_id {
                                if let Some(entry) = walk.found.get_mut(&path) {
                                    entry.expected = Some(found);
                                }
                            }
                        }
                    }
                    plan.send.extend(msgs);
                }
                Walked::Needs(need) => {
                    if let HashKey::Checkout { id, path } = &need.key {
                        if self.outbound.has_subtree_rename_or_delete(id, path)
                            || (self.outbound.is_blocked(id, path, LockKind::Subtree)
                                && !self.outbound.has_hashing(id, path))
                        {
                            self.outbound
                                .mark_dirty(id, path.clone(), DirtyMode::CHANGED);
                            if let Some(walk) = self.crawl.front_rescan_mut() {
                                if walk.checkout_id == checkout_id {
                                    walk.awaiting_hash.remove(path);
                                }
                            }
                            continue;
                        }
                    }
                    plan.append(self.enqueue_hash(need));
                }
            }
        }
        Ok(plan)
    }

    fn commit_rescan(&mut self, walk: RescanWalk) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let indexed: BTreeMap<_, _> = self
            .store
            .range_meta(&walk.ck, &walk.central)
            .map_err(SlaveError::index)?
            .into_iter()
            .collect();
        let mut changes = Vec::new();
        for path in indexed.keys() {
            if walk.found.contains_key(path)
                || self
                    .outbound
                    .has_subtree_rename_or_delete(&walk.checkout_id, path)
            {
                continue;
            }
            let relative = strip_central(&walk.central, path)?;
            let host = canonical_to_host(&walk.local, &relative);
            if meta::still_present(&host).map_err(SlaveError::io(&host))? {
                continue;
            }
            changes.push(index::LeafChange {
                path,
                meta: None,
                last_synced: index::LastSynced::Keep,
            });
        }
        for (path, entry) in &walk.found {
            if self
                .outbound
                .has_subtree_rename_or_delete(&walk.checkout_id, path)
            {
                continue;
            }
            let current = indexed.get(path);
            if current == Some(&entry.meta) {
                continue;
            }
            if current != entry.expected.as_ref() {
                continue;
            }
            changes.push(index::LeafChange {
                path,
                meta: Some(&entry.meta),
                last_synced: index::LastSynced::Keep,
            });
        }
        if !changes.is_empty() {
            index::commit_leaves(&self.store, &walk.ck, changes).map_err(SlaveError::index)?;
            index::repair_dir_nodes(&self.store, &walk.ck, &walk.central)
                .map_err(SlaveError::index)?;
            self.dirs.remove(&walk.ck);
        }
        let checkout_id = walk.checkout_id;
        let mut out = self.root_reports_for(std::slice::from_ref(&checkout_id))?;
        out.extend(self.on_rescan_committed(&checkout_id)?);
        Ok(out)
    }

    fn step_dir_list(&mut self, budget: usize) -> Result<HashPlan, SlaveError> {
        let (checkout_id, parent, batch, next) = {
            let Some(page) = self.crawl.front_page_mut() else {
                return Ok(HashPlan::default());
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
        let mut plan = HashPlan::default();
        for (entry, slave_child, master_child) in batch {
            plan.append(self.apply_dir_child(
                &checkout_id,
                &parent,
                &entry,
                slave_child.as_ref(),
                master_child.as_ref(),
            )?);
        }
        if let Some(next) = next {
            plan.send.push(next);
        } else if !self.crawl.has_pages() {
            plan.send.extend(self.maybe_emit_convergence_reports()?);
        }
        Ok(plan)
    }

    fn apply_dir_child(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        entry: &str,
        slave_child: Option<&DirChild>,
        master_child: Option<&DirChild>,
    ) -> Result<HashPlan, SlaveError> {
        let child_path = join_central(path, entry)?;
        let central = self.checkout(checkout_id)?.central.clone();
        if is_reserved(&central, &child_path) {
            return Ok(HashPlan::default());
        }
        if self.is_quarantined(checkout_id, &child_path)
            || self
                .outbound
                .has_subtree_rename_or_delete(checkout_id, &child_path)
        {
            return Ok(HashPlan::default());
        }
        let authority = self.authority_for(checkout_id, &child_path);
        if self.is_source_shielded(checkout_id, &child_path)
            && authority != TreeAuthority::PushSource
        {
            return Ok(HashPlan::default());
        }
        let last_synced = self.last_synced(checkout_id, &child_path)?;
        let local_meta = self.meta(checkout_id, &child_path)?;
        let local_file = local_meta.as_ref().map(file_node);
        let mut plan = HashPlan::default();
        match decide_under(
            authority,
            slave_child,
            master_child,
            last_synced,
            local_file,
        ) {
            WalkAction::Matched => {}
            WalkAction::Recurse => plan.send.push(dir_list_request(checkout_id, child_path)),
            WalkAction::Pull => {
                if self.crawl.rescanning(checkout_id)
                    && self.rescan_path_unindexed_or_dirty(
                        checkout_id,
                        &child_path,
                        local_meta.as_ref(),
                    )?
                {
                    return Ok(plan);
                }
                if authority == TreeAuthority::Restore {
                    self.sidecar_diverged(checkout_id, &child_path)?;
                }
                let master_dir = matches!(master_child, Some(DirChild::Directory { .. }));
                let slave_dir = matches!(slave_child, Some(DirChild::Directory { .. }));
                if slave_child.is_some() && master_dir != slave_dir {
                    self.sidecar_diverged(checkout_id, &child_path)?;
                    self.remove_path(checkout_id, &child_path, local_meta.as_ref())?;
                }
                if master_dir {
                    self.ensure_local_dir(checkout_id, &child_path)?;
                    self.clear_convergence_cache(checkout_id);
                } else {
                    self.pending_pulls.insert(
                        (checkout_id.into(), child_path.clone()),
                        (),
                        Instant::now(),
                    );
                }
                plan.send.push(dir_list_request(checkout_id, child_path));
            }
            WalkAction::AnnounceCreate | WalkAction::AnnounceCas => {
                if master_child.is_none() && last_synced.is_some() && local_file == last_synced {
                    self.write_last_synced(checkout_id, &child_path, None, None)?;
                    self.checkout_mut(checkout_id)?.inflight.disarm(&child_path);
                }
                let walk_dir = local_meta
                    .as_ref()
                    .is_some_and(|meta| meta.kind == EntryKind::Dir);
                if walk_dir {
                    plan.append(self.dispatch_path(
                        checkout_id,
                        child_path.clone(),
                        DirtyMode::SINGLE_ENTRY,
                    )?);
                    plan.send.push(dir_list_request(checkout_id, child_path));
                } else {
                    plan.append(self.dispatch_path(checkout_id, child_path, DirtyMode::CHANGED)?);
                }
            }
            WalkAction::DropLocal => {
                self.drop_local(checkout_id, &child_path, local_meta.as_ref())?;
                self.clear_convergence_cache(checkout_id);
            }
            WalkAction::AuthoritativePush => {
                let Some(epoch_id) = self.active_source_for(checkout_id, &child_path) else {
                    return Ok(plan);
                };
                let host = self.host_for(checkout_id, &child_path)?;
                match meta::inspect_for_hash(&host, local_meta.as_ref())
                    .map_err(SlaveError::io(&host))?
                {
                    Inspected::Ready(found) => {
                        if local_meta.as_ref() != Some(&found) {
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
                        }
                        if matches!(master_child, Some(DirChild::Directory { .. }))
                            && found.kind != EntryKind::Dir
                        {
                            plan.send.push(ProtocolMessage::RecoveryDelete {
                                checkout_id: checkout_id.into(),
                                epoch_id,
                                path: child_path.clone(),
                                recursive: true,
                            });
                        }
                        self.note_recovery_op_started(checkout_id, child_path.clone());
                        let is_dir = found.kind == EntryKind::Dir;
                        plan.send.push(ProtocolMessage::RecoveryPush {
                            checkout_id: checkout_id.into(),
                            epoch_id,
                            path: child_path.clone(),
                            new: found,
                        });
                        if is_dir {
                            plan.send.push(dir_list_request(checkout_id, child_path));
                        }
                    }
                    Inspected::NeedHash(host) => {
                        plan.append(self.enqueue_hash(crate::hashing::HashNeed {
                            key: HashKey::Checkout {
                                id: checkout_id.into(),
                                path: child_path,
                            },
                            host,
                            previous: local_meta,
                        }));
                    }
                    Inspected::Absent => {
                        if local_meta.is_some() {
                            let ck = self.checkout(checkout_id)?.id.clone();
                            self.write_index(&ck, &child_path, None, index::LastSynced::Keep)?;
                        }
                        if master_child.is_some() {
                            self.note_recovery_op_started(checkout_id, child_path.clone());
                            plan.send.push(ProtocolMessage::RecoveryDelete {
                                checkout_id: checkout_id.into(),
                                epoch_id,
                                path: child_path,
                                recursive: matches!(master_child, Some(DirChild::Directory { .. })),
                            });
                        }
                    }
                    Inspected::Skipped => {}
                }
            }
            WalkAction::AuthoritativeDelete => {
                let Some(epoch_id) = self.active_source_for(checkout_id, &child_path) else {
                    return Ok(plan);
                };
                let host = self.host_for(checkout_id, &child_path)?;
                if meta::still_present(&host).map_err(SlaveError::io(&host))? {
                    plan.append(self.dispatch_path(checkout_id, child_path, DirtyMode::CHANGED)?);
                } else {
                    self.note_recovery_op_started(checkout_id, child_path.clone());
                    plan.send.push(ProtocolMessage::RecoveryDelete {
                        checkout_id: checkout_id.into(),
                        epoch_id,
                        path: child_path,
                        recursive: matches!(master_child, Some(DirChild::Directory { .. })),
                    });
                }
            }
        }
        Ok(plan)
    }

    fn rescan_path_unindexed_or_dirty(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
        indexed: Option<&FileMetadata>,
    ) -> Result<bool, SlaveError> {
        let host = self.host_for(checkout_id, path)?;
        match meta::inspect_for_hash(&host, indexed).map_err(SlaveError::io(&host))? {
            Inspected::Absent => Ok(false),
            Inspected::NeedHash(_) | Inspected::Skipped => Ok(true),
            Inspected::Ready(live) => Ok(indexed != Some(&live)),
        }
    }
}

fn into_slave_walk_err<E: std::error::Error + Send + Sync + 'static>(
    err: WalkError<E>,
) -> SlaveError {
    match err {
        WalkError::Io { path, source } => SlaveError::Io { path, source },
        WalkError::Index(err) => SlaveError::index(err),
        WalkError::Path(err) => err.into(),
    }
}

fn dir_list_request(checkout_id: &str, path: CanonicalPath) -> ProtocolMessage {
    ProtocolMessage::DirListRequest {
        checkout_id: checkout_id.into(),
        path,
        after: None,
    }
}
