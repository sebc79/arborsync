use std::collections::BTreeMap;
use std::io;

use crate::apply;
use crate::crawl::{
    DirListPage, RescanStat, RescanStated, RescanWalk, STEP_BUDGET, WalkError, Walked,
};
use crate::hash::{ContentHash, SubtreeRoot};
use crate::hashing::{HashKey, HashPlan};
use crate::index;
use crate::merkle::{DirChild, file_node};
use crate::meta::{self, DirMetadata, EntryKind, FileMetadata, Inspected};
use crate::path::{
    CanonicalPath, EntryName, canonical_to_host, confine_host, join_central, strip_central,
};
use crate::protocol::ProtocolMessage;
use crate::rules::{DirModeAction, WalkAction, decide_child};
use crate::storage::CheckoutId;

use super::cycle::DirtyMode;
use super::{Reply, SidecarPolicy, Slave, SlaveError, is_reserved};

impl Slave {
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
        walk.take_unstated(STEP_BUDGET, |path| read_txn.get_meta_row(&ck, path))
            .map_err(into_slave_walk_err)
    }

    pub fn abort_rescan(&mut self, checkout_id: &str) {
        self.crawl.drop_rescan(checkout_id);
        self.invalidate_hash_checkout(checkout_id);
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

    pub(super) fn on_subscribe_ack(&mut self, master_seq: u64) -> Result<Reply, SlaveError> {
        self.subscribed = true;
        self.clear_all_inflight();
        self.invalidate_all_hashes();
        let ids = self.sorted_checkout_ids();
        let mut out = Vec::new();
        let mut live_ids = Vec::new();

        for id in &ids {
            let (ck_id, synced_seq) = {
                let ck = self.checkouts.get_mut(id).unwrap();
                ck.known_master_seq = ck.known_master_seq.max(master_seq);
                (ck.id.clone(), ck.synced_seq)
            };
            if self.safe_mode {
                let ck = self.checkouts.get_mut(id).unwrap();
                ck.plan_gate = super::PlanGate::Previewing {
                    collected: Vec::new(),
                    master_seq,
                };
                if master_seq > synced_seq {
                    ck.changes_in_flight = true;
                    out.push(ProtocolMessage::GetChanges {
                        checkout_id: id.clone(),
                        since_seq: synced_seq,
                        limit: super::CHANGE_FEED_PAGE_SIZE,
                    });
                } else {
                    let _ = self.finish_plan_gate(id, synced_seq, master_seq, false)?;
                }
                continue;
            }
            if let Some(saved) = self.store.saved_plan(&ck_id).map_err(SlaveError::index)? {
                let ck = self.checkouts.get_mut(id).unwrap();
                ck.plan_gate = super::PlanGate::VerifyingSaved {
                    saved,
                    collected: Vec::new(),
                    master_seq,
                };
                if master_seq > synced_seq {
                    ck.changes_in_flight = true;
                    out.push(ProtocolMessage::GetChanges {
                        checkout_id: id.clone(),
                        since_seq: synced_seq,
                        limit: super::CHANGE_FEED_PAGE_SIZE,
                    });
                } else if let super::SlaveStep::Reply(Reply::Send(msgs)) =
                    self.finish_plan_gate(id, synced_seq, master_seq, false)?
                {
                    out.extend(msgs);
                }
                continue;
            }
            live_ids.push(id.clone());
        }

        for id in &live_ids {
            self.start_rescan(id)?;
        }
        let plan = self.step_crawl(STEP_BUDGET)?;
        self.pending_hash.extend(plan.hash);
        for id in &live_ids {
            if let Some(ck) = self.checkouts.get_mut(id) {
                if ck.known_master_seq > ck.synced_seq && !ck.changes_in_flight {
                    ck.changes_in_flight = true;
                    out.push(ProtocolMessage::GetChanges {
                        checkout_id: id.clone(),
                        since_seq: ck.synced_seq,
                        limit: super::CHANGE_FEED_PAGE_SIZE,
                    });
                }
            }
        }
        let still_rescanning: Vec<String> = live_ids
            .into_iter()
            .filter(|id| self.crawl.rescanning(id))
            .collect();
        if !still_rescanning.is_empty() {
            out.extend(self.root_reports_for(&still_rescanning)?);
        }
        out.extend(plan.send);
        Ok(Reply::Send(out))
    }

    fn root_reports_for(&self, ids: &[String]) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let (ck, central) = self.checkout_id_central(id)?;
            out.push(self.root_report(id, &ck, &central)?);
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

    pub(super) fn on_root_ack(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        matched: bool,
        master_root: SubtreeRoot,
    ) -> Result<Reply, SlaveError> {
        let (ck_id, central) = self.checkout_id_central(checkout_id)?;
        if matched {
            let mut out = Vec::new();
            let merkle_seq = self
                .checkouts
                .get_mut(checkout_id)
                .and_then(|ck| ck.pending_merkle_seq.take());
            if let Some(merkle_seq) = merkle_seq {
                if path == central
                    && index::subtree_root(&self.store, &ck_id, &path).map_err(SlaveError::index)?
                        == master_root
                {
                    self.adopt_matched_last_synced(&ck_id, &path)?;
                }
                if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                    if merkle_seq > ck.synced_seq {
                        ck.synced_seq = merkle_seq;
                        self.store
                            .set_synced_seq(&ck.id, merkle_seq)
                            .map_err(SlaveError::index)?;
                    }
                }
            }
            if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                if ck.known_master_seq > ck.synced_seq && !ck.changes_in_flight {
                    ck.changes_in_flight = true;
                    out.push(ProtocolMessage::GetChanges {
                        checkout_id: checkout_id.into(),
                        since_seq: ck.synced_seq,
                        limit: super::CHANGE_FEED_PAGE_SIZE,
                    });
                }
            }
            return Ok(Reply::Send(out));
        }
        let path = if central.covers(&path) { path } else { central };
        Ok(Reply::Send(vec![dir_list_request(checkout_id, path)]))
    }

    fn adopt_matched_last_synced(
        &self,
        ck: &CheckoutId,
        prefix: &CanonicalPath,
    ) -> Result<(), SlaveError> {
        let missing: Vec<(CanonicalPath, FileMetadata)> = {
            let read_txn = self.store.begin_read().map_err(SlaveError::index)?;
            let mut out = Vec::new();
            for (entry_path, meta) in read_txn.range_meta(ck, prefix).map_err(SlaveError::index)? {
                if entry_path == *prefix {
                    continue;
                }
                let want = file_node(&meta);
                let synced = read_txn
                    .get_last_synced_row(ck, &entry_path)
                    .map_err(SlaveError::index)?
                    .map(|row| row.node);
                if synced != Some(want) {
                    out.push((entry_path, meta));
                }
            }
            out
        };
        if missing.is_empty() {
            return Ok(());
        }
        self.store
            .write_batch(|batch| {
                for (entry_path, meta) in &missing {
                    batch.put_last_synced_meta(ck, entry_path, meta)?;
                }
                Ok(())
            })
            .map_err(SlaveError::index)
    }

    pub(super) fn on_dir_list(
        &mut self,
        checkout_id: String,
        path: CanonicalPath,
        after: Option<EntryName>,
        entries: Vec<DirChild>,
        more: bool,
    ) -> Result<Reply, SlaveError> {
        self.remove_pending_pull(&checkout_id, &path);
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
            checkout_id.clone(),
            path,
            after,
            more,
            page_end,
            by_name,
        ));
        let mut plan = self.step_crawl(STEP_BUDGET)?;
        self.pending_hash.extend(plan.hash);
        self.maybe_confirm_merkle_convergence(&checkout_id, &mut plan.send)?;
        Ok(Reply::Send(plan.send))
    }

    pub(super) fn maybe_confirm_merkle_convergence(
        &self,
        checkout_id: &str,
        out: &mut Vec<ProtocolMessage>,
    ) -> Result<(), SlaveError> {
        let Some(ck) = self.checkouts.get(checkout_id) else {
            return Ok(());
        };
        if ck.pending_merkle_seq.is_none() || self.crawl_has_pages() {
            return Ok(());
        }
        let has_pending_pull = self.pending_pulls.iter().any(|(id, _)| id == checkout_id);
        let has_pending_bulk = self
            .pending_downloads
            .values()
            .any(|dl| dl.waiters.iter().any(|w| w.checkout_id == checkout_id));
        if has_pending_pull || has_pending_bulk {
            return Ok(());
        }
        let already_in_out = out.iter().any(|m| match m {
            ProtocolMessage::DirListRequest { checkout_id: id, .. }
            | ProtocolMessage::RootReport { checkout_id: id, .. } => id == checkout_id,
            ProtocolMessage::NeedBlob { .. } | ProtocolMessage::NeedChunks { .. } => true,
            _ => false,
        });
        if !already_in_out {
            out.push(self.root_report(checkout_id, &ck.id, &ck.central)?);
        }
        Ok(())
    }

    pub(super) fn ensure_local_dir_with_mode(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        mode: u32,
        last_synced: index::LastSynced,
    ) -> Result<(), SlaveError> {
        let (local, relative) = self.checkout_target(checkout_id, path)?;
        let host = confine_host(&local, &relative)?;
        let default_dir = DirMetadata::new(0, mode);

        // Step 1: Attempt conditional creation via the no-replace mutation layer
        // (never calling raw `fs::create_dir_all`, which follows symlinks).
        let applied = match apply::mutate(
            &local,
            &relative,
            apply::Mutation::Create(apply::PreparedEntry::Dir(default_dir)),
        )? {
            apply::MutationResult::Applied(applied) => applied,
            apply::MutationResult::Diverged(obs) => {
                // Existing real directory on disk: preserve it and its children
                // untouched, only ensuring its verified DirMetadata is indexed.
                if let Some(existing_dir) = obs.as_meta().and_then(FileMetadata::as_dir) {
                    return self.index_ensured_dir(
                        checkout_id,
                        path,
                        existing_dir,
                        index::LastSynced::Keep,
                    );
                }
                if matches!(obs, apply::ObservedEntry::NonDirAncestor) {
                    return Err(SlaveError::Io {
                        path: host,
                        source: io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "cannot create directory under non-directory ancestor",
                        ),
                    });
                }
                if matches!(obs, apply::ObservedEntry::Unreadable) {
                    return Err(self.unreadable_err(checkout_id, path)?);
                }

                // Unexpected non-directory occupant (e.g. unindexed local symlink
                // pointing to a directory, dangling symlink, or regular file):
                // replace with a real directory while preserving the swapped-out
                // occupant as a conflict sidecar before committing the index.
                match apply::mutate(
                    &local,
                    &relative,
                    apply::Mutation::ForceInstall(apply::PreparedEntry::Dir(default_dir)),
                )? {
                    apply::MutationResult::Applied(applied) => applied,
                    apply::MutationResult::Diverged(_) => {
                        unreachable!("ForceInstall(Dir) never diverges")
                    }
                }
            }
        };

        if let Some(old) = applied.old() {
            self.preserve_displaced(
                checkout_id,
                path,
                old,
                Some(EntryKind::Dir),
                ContentHash::ZERO,
                SidecarPolicy::AlwaysIfDiffers,
            )?;
        }
        let dir_meta = meta::collect_dir_metadata(&host)
            .map_err(SlaveError::io(&host))?
            .unwrap_or(default_dir);
        self.index_ensured_dir(checkout_id, path, dir_meta, last_synced)
    }

    fn index_ensured_dir(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        dir_meta: DirMetadata,
        last_synced: index::LastSynced,
    ) -> Result<(), SlaveError> {
        let dir_file_meta = dir_meta.into_file_metadata();
        if last_synced == index::LastSynced::Keep
            && self.meta(checkout_id, path)?.as_ref() == Some(&dir_file_meta)
        {
            return Ok(());
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        self.index_ancestors(checkout_id, path, index::LastSynced::Keep)?;
        self.write_index(&ck, path, Some(&dir_file_meta), last_synced)?;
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
                .collect(budget, |path| read_txn.get_meta_row(&ck, path))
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
                    if self.has_structural_cover(checkout_id, &path) {
                        self.mark_dirty(checkout_id, path.clone(), DirtyMode::CHANGED);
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
                        if self.has_structural_cover(id, path)
                            || (self.is_path_busy(id, path, true) && !self.is_hashing(id, path))
                        {
                            self.mark_dirty(id, path.clone(), DirtyMode::CHANGED);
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
                || self.has_structural_cover(&walk.checkout_id, path)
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
            if self.has_structural_cover(&walk.checkout_id, path) {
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
            self.write_indexes(&walk.ck, changes)?;
        }
        let checkout_id = walk.checkout_id;
        self.root_reports_for(std::slice::from_ref(&checkout_id))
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
        if self.has_structural_cover(checkout_id, &child_path) {
            return Ok(HashPlan::default());
        }
        let last_synced = self.last_synced(checkout_id, &child_path)?;
        let local_meta = self.meta(checkout_id, &child_path)?;
        let local_file = local_meta.as_ref().map(file_node);
        let mut plan = HashPlan::default();
        match decide_child(slave_child, master_child, last_synced, local_file) {
            WalkAction::Matched => {}
            WalkAction::Recurse => plan.send.push(dir_list_request(checkout_id, child_path)),
            WalkAction::SyncDir { mode, recurse } => {
                match mode {
                    DirModeAction::Pull(target_mode) => {
                        if self.crawl.rescanning(checkout_id)
                            && self.rescan_path_unindexed_or_dirty(
                                checkout_id,
                                &child_path,
                                local_meta.as_ref(),
                            )?
                        {
                            return Ok(plan);
                        }
                        let target = FileMetadata::directory(0, target_mode);
                        self.apply_meta(checkout_id, &child_path, &target)?;
                    }
                    DirModeAction::Announce => {
                        plan.append(self.dispatch_path(
                            checkout_id,
                            child_path.clone(),
                            DirtyMode::SINGLE_ENTRY,
                        )?);
                    }
                }
                if recurse {
                    plan.send.push(dir_list_request(checkout_id, child_path));
                }
            }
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
                let master_dir_mode = master_child.and_then(DirChild::dir_mode);
                let master_dir = master_dir_mode.is_some();
                let slave_dir = matches!(slave_child, Some(DirChild::Directory { .. }));
                if slave_child.is_some() && master_dir != slave_dir {
                    self.drop_local(checkout_id, &child_path)?;
                }
                if let Some(mode) = master_dir_mode {
                    self.ensure_local_dir_with_mode(
                        checkout_id,
                        &child_path,
                        mode,
                        index::LastSynced::AdoptLeaf,
                    )?;
                } else {
                    self.insert_pending_pull(checkout_id, child_path.clone());
                }
                plan.send.push(dir_list_request(checkout_id, child_path));
            }
            WalkAction::AnnounceCreate | WalkAction::AnnounceCas => {
                let walk_dir = local_meta.as_ref().is_some_and(FileMetadata::is_dir);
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
            WalkAction::AnnounceDelete => {
                if self.crawl.rescanning(checkout_id)
                    && self.rescan_path_unindexed_or_dirty(
                        checkout_id,
                        &child_path,
                        local_meta.as_ref(),
                    )?
                {
                    return Ok(plan);
                }
                let host = self.host_for(checkout_id, &child_path)?;
                if meta::still_present(&host).map_err(SlaveError::io(&host))? {
                    plan.append(self.dispatch_path(checkout_id, child_path, DirtyMode::CHANGED)?);
                } else if let Some(basis) = last_synced {
                    if self.is_path_busy(checkout_id, &child_path, true) {
                        self.mark_dirty(checkout_id, child_path, DirtyMode::CHANGED);
                    } else {
                        let transfer_id = self.alloc_transfer_id();
                        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                            ck.cycle.record_delete(
                                transfer_id,
                                child_path.clone(),
                                child_path.clone(),
                            );
                        }
                        let base_seq = self.last_synced_base_seq(checkout_id, &child_path)?;
                        plan.send.push(ProtocolMessage::Delete {
                            transfer_id,
                            checkout_id: checkout_id.into(),
                            path: child_path,
                            basis,
                            base_seq,
                            authoritative: false,
                        });
                    }
                }
            }
            WalkAction::DropLocal => {
                if self.crawl.rescanning(checkout_id)
                    && self.rescan_path_unindexed_or_dirty(
                        checkout_id,
                        &child_path,
                        local_meta.as_ref(),
                    )?
                {
                    return Ok(plan);
                }
                self.drop_local(checkout_id, &child_path)?;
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
        let row = self.meta_row(checkout_id, path)?;
        match meta::inspect_for_hash_with_stat(
            &host,
            indexed.or_else(|| row.as_ref().map(|r| &r.meta)),
            row.as_ref().and_then(crate::storage::MetaRow::stat_pair),
        )
        .map_err(SlaveError::io(&host))?
        {
            Inspected::Absent => Ok(false),
            Inspected::NeedHash(_) | Inspected::Skipped => Ok(true),
            Inspected::Ready(live) => Ok(indexed != Some(&live)),
        }
    }
}

fn into_slave_walk_err(err: WalkError<crate::storage::RedbStoreError>) -> SlaveError {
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
