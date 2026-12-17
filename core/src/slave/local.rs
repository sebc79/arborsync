use std::collections::{HashMap, HashSet};

use crate::crawl::RescanEntry;
use crate::hashing::{HashDone, HashKey, HashNeed, HashPlan, VerifiedHash};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata};
use crate::path::CanonicalPath;
use crate::protocol::ProtocolMessage;
use crate::storage::CheckoutId;
use crate::watch::LocalEvent;

use super::operations::{DirCasBasis, LockKind};
use super::outbound::{DirtyMode, StageMode, UnverifiedBatch};
use super::recovery::OutboundMode;
use super::{Slave, SlaveError, StagedAnnounce, is_reserved};

impl Slave {
    pub fn take_hash_jobs(&mut self) -> Vec<HashNeed> {
        std::mem::take(&mut self.pending_hash)
    }

    pub fn drain_hashes(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let jobs = self.take_hash_jobs();
        self.drain_hash_jobs(jobs)
    }

    pub fn start_hashed(&mut self, key: &HashKey) {
        self.hashing.remove(key);
    }

    pub fn plan_local(
        &mut self,
        checkout_id: &str,
        event: LocalEvent,
    ) -> Result<HashPlan, SlaveError> {
        self.plan_local_batch(checkout_id, std::iter::once(event))
    }

    pub fn note_local(
        &mut self,
        checkout_id: &str,
        event: LocalEvent,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let plan = self.plan_local(checkout_id, event)?;
        self.drain_plan(plan)
    }

    pub fn commit_hashed(&mut self, done: HashDone) -> Result<Vec<ProtocolMessage>, SlaveError> {
        self.commit_hashed_batch([done])
    }

    pub fn commit_hashed_batch(
        &mut self,
        dones: impl IntoIterator<Item = HashDone>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = Vec::new();
        let mut staged = Vec::new();
        let mut staged_paths: HashMap<(String, CanonicalPath), FileMetadata> = HashMap::new();
        let mut dirs_to_scan: Vec<(String, CanonicalPath)> = Vec::new();
        let mut dirs_to_scan_seen: HashSet<(String, CanonicalPath)> = HashSet::new();
        let mut to_mark_unverified: Vec<(CheckoutId, CanonicalPath)> = Vec::new();
        let mut to_clear_unverified: Vec<(CheckoutId, CanonicalPath, bool)> = Vec::new();
        let mut dones = dones.into_iter();
        let mut current_in_progress: Option<(String, CanonicalPath)> = None;
        let mut staged_committed = false;
        let res = (|| -> Result<(), SlaveError> {
            for done in &mut dones {
                if done.generation != 0 {
                    if self.active_hash_gen.get(&done.key) != Some(&done.generation) {
                        continue;
                    }
                    self.active_hash_gen.remove(&done.key);
                }
                self.hashing.remove(&done.key);
                let HashKey::Checkout { id, path } = &done.key else {
                    continue;
                };
                let id = id.clone();
                let path = path.clone();
                self.outbound.release_hashing(&id, &path);
                self.crawl.clear_awaiting_hash(&id, &path);
                let Some(ck_id) = self.checkouts.get(&id).map(|ck| ck.id.clone()) else {
                    self.finish_rescan_hash(&id, &path, None);
                    continue;
                };
                current_in_progress = Some((id.clone(), path.clone()));
                let key = (id.clone(), path.clone());
                let host = self.host_for(&id, &path)?;
                let verified = done.verify_at(&host);
                match verified {
                    VerifiedHash::Rediscover => {
                        self.finish_rescan_hash(&id, &path, None);
                        self.outbound
                            .mark_dirty(&id, path, DirtyMode::FORCED_SUBTREE);
                    }
                    VerifiedHash::Unresolved { io_error } => {
                        self.finish_rescan_hash(&id, &path, None);
                        to_clear_unverified
                            .retain(|(c, p, _)| !(c == &ck_id && p == &path));
                        to_mark_unverified.push((ck_id, path.clone()));
                        if let Some(kind) = io_error {
                            log::warn!("hash {}: {kind}", path.as_str());
                        }
                    }
                    VerifiedHash::Present(found) => {
                        if let Some(already) = staged_paths.get(&key) {
                            self.finish_rescan_hash(&id, &path, None);
                            if already != &found {
                                self.outbound
                                    .mark_dirty(&id, path, DirtyMode::FORCED_SUBTREE);
                            } else if found.is_dir() && dirs_to_scan_seen.insert(key) {
                                dirs_to_scan.push((id, path));
                            }
                            current_in_progress = None;
                            continue;
                        }
                        if self.outbound.is_blocked(&id, &path, LockKind::Subtree) {
                            self.outbound
                                .mark_dirty(&id, path.clone(), DirtyMode::FORCED_SUBTREE);
                            self.finish_rescan_hash(&id, &path, None);
                            current_in_progress = None;
                            continue;
                        }
                        let is_dir = found.is_dir();
                        let current = self.meta(&id, &path)?;
                        if current.as_ref() != done.previous.as_ref() {
                            if current.as_ref() == Some(&found) {
                                to_clear_unverified.push((ck_id, path.clone(), !is_dir));
                                self.finish_rescan_hash(&id, &path, Some((found, current)));
                                if is_dir && dirs_to_scan_seen.insert(key) {
                                    dirs_to_scan.push((id, path));
                                }
                                current_in_progress = None;
                                continue;
                            }
                            self.finish_rescan_hash(&id, &path, None);
                            self.outbound
                                .mark_dirty(&id, path, DirtyMode::FORCED_SUBTREE);
                            current_in_progress = None;
                            continue;
                        }
                        let staged_row = self.stage_announce(&id, path.clone(), found.clone())?;
                        let expected = match &staged_row {
                            Some(row) if row.update_index => Some(found.clone()),
                            _ => current,
                        };
                        if staged_row.is_none() {
                            to_clear_unverified.push((ck_id, path.clone(), !is_dir));
                        }
                        self.finish_rescan_hash(&id, &path, Some((found.clone(), expected)));
                        if let Some(mut row) = staged_row {
                            let claim_id = self
                                .outbound
                                .acquire_staged(&id, row.path.clone(), row.found.kind())
                                .expect("hashed path already checked unblocked");
                            row.claim_id = Some(claim_id);
                            staged_paths.insert(key.clone(), found);
                            staged.push(row);
                        }
                        if is_dir && dirs_to_scan_seen.insert(key) {
                            dirs_to_scan.push((id, path));
                        }
                    }
                    VerifiedHash::Absent => {
                        if staged_paths.contains_key(&key) {
                            self.finish_rescan_hash(&id, &path, None);
                            self.outbound
                                .mark_dirty(&id, path, DirtyMode::FORCED_SUBTREE);
                            current_in_progress = None;
                            continue;
                        }
                        if self.outbound.is_blocked(&id, &path, LockKind::Subtree) {
                            self.outbound
                                .mark_dirty(&id, path.clone(), DirtyMode::FORCED_SUBTREE);
                            self.finish_rescan_hash(&id, &path, None);
                            current_in_progress = None;
                            continue;
                        }
                        self.finish_rescan_hash(&id, &path, None);
                        let current = self.meta(&id, &path)?;
                        if current.as_ref() == done.previous.as_ref() {
                            let (removed_msgs, should_clear) =
                                self.note_removed_deferring_clear(&id, &path)?;
                            if should_clear {
                                to_clear_unverified.push((ck_id, path, true));
                            }
                            out.extend(removed_msgs);
                        } else {
                            self.outbound
                                .mark_dirty(&id, path, DirtyMode::FORCED_SUBTREE);
                        }
                    }
                }
                current_in_progress = None;
            }
            self.store
                .mark_hashes_unverified_multi(std::mem::take(&mut to_mark_unverified))
                .map_err(SlaveError::index)?;
            out.extend(self.commit_staged(std::mem::take(&mut staged))?);
            staged_committed = true;
            self.store
                .clear_hashes_unverified_multi(&to_clear_unverified)
                .map_err(SlaveError::index)?;
            for (id, dir) in dirs_to_scan {
                self.mark_existing_children_dirty(&id, &dir, DirtyMode::FORCED_SUBTREE)?;
            }
            out.extend(self.pump_and_report()?);
            Ok(())
        })();
        if !staged.is_empty() {
            self.release_staged(staged);
        }
        if res.is_err() {
            let mut to_mark = to_mark_unverified;
            if !staged_committed {
                for (id, path) in staged_paths.into_keys() {
                    self.finish_rescan_hash(&id, &path, None);
                    if let Some(ck) = self
                        .checkouts
                        .get(&id)
                        .filter(|ck| ck.central.covers(&path))
                    {
                        to_mark.push((ck.id.clone(), path));
                    }
                }
            }
            if let Some((id, path)) = current_in_progress {
                self.finish_rescan_hash(&id, &path, None);
                if let Some(ck) = self
                    .checkouts
                    .get(&id)
                    .filter(|ck| ck.central.covers(&path))
                {
                    to_mark.push((ck.id.clone(), path));
                }
            }
            for done in dones {
                if done.generation != 0 {
                    if self.active_hash_gen.get(&done.key) != Some(&done.generation) {
                        continue;
                    }
                    self.active_hash_gen.remove(&done.key);
                }
                self.hashing.remove(&done.key);
                if let HashKey::Checkout { id, path } = done.key {
                    self.outbound.release_hashing(&id, &path);
                    self.crawl.clear_awaiting_hash(&id, &path);
                    self.finish_rescan_hash(&id, &path, None);
                    if let Some(ck) = self
                        .checkouts
                        .get(&id)
                        .filter(|ck| ck.central.covers(&path))
                    {
                        to_mark.push((ck.id.clone(), path));
                    }
                }
            }
            if let Err(err) = self.store.mark_hashes_unverified_multi(to_mark) {
                log::warn!("persist unresolved hashes on batch error cleanup: {err}");
            }
        }
        res?;
        Ok(out)
    }

    pub(super) fn drain_plan(
        &mut self,
        plan: HashPlan,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = plan.send;
        let mut jobs = self.take_hash_jobs();
        jobs.extend(plan.hash);
        out.extend(self.drain_hash_jobs(jobs)?);
        Ok(out)
    }

    pub(super) fn drain_hash_jobs(
        &mut self,
        mut jobs: Vec<HashNeed>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = Vec::new();
        while !jobs.is_empty() {
            let dones: Vec<_> = jobs
                .into_iter()
                .map(|need| {
                    self.start_hashed(&need.key);
                    need.run()
                })
                .collect();
            out.extend(self.commit_hashed_batch(dones)?);
            jobs = self.take_hash_jobs();
        }
        Ok(out)
    }

    /// Unwind every `HashNeed` in an unpublished `HashPlan` after a planning
    /// error: remove its matching generation from `active_hash_gen`, clear
    /// `hashing`, release the `OperationRegistry` `Hashing` claim, clear any
    /// rescan `awaiting_hash`/`found` dependency, and persist all retired paths
    /// into `UNVERIFIED_HASHES` in a single atomic `redb` batch.
    pub(super) fn retire_unpublished_plan(&mut self, plan: HashPlan) {
        if plan.hash.is_empty() {
            return;
        }
        let mut to_mark: Vec<(CheckoutId, CanonicalPath)> = Vec::new();
        for need in plan.hash {
            if need.generation != 0 {
                if self.active_hash_gen.get(&need.key) != Some(&need.generation) {
                    continue;
                }
                self.active_hash_gen.remove(&need.key);
            }
            self.hashing.remove(&need.key);
            if let HashKey::Checkout { id, path } = need.key {
                self.outbound.release_hashing(&id, &path);
                self.crawl.clear_awaiting_hash(&id, &path);
                self.finish_rescan_hash(&id, &path, None);
                if let Some(checkout) = self.checkouts.get(&id) {
                    if checkout.central.covers(&path) {
                        to_mark.push((checkout.id.clone(), path));
                    }
                }
            }
        }
        if !to_mark.is_empty() {
            if let Err(err) = self.store.mark_hashes_unverified_multi(to_mark) {
                log::warn!("persist unresolved hashes on unpublished plan unwind: {err}");
            }
        }
    }

    pub(super) fn enqueue_hash(&mut self, mut need: HashNeed) -> HashPlan {
        if let HashKey::Checkout { ref id, ref path } = need.key {
            self.crawl.defer_to_hash(id, path);
            if !self.outbound.record_hashing(id, path.clone()) {
                return HashPlan::default();
            }
        } else if self.hashing.contains(&need.key) {
            return HashPlan::default();
        }
        let generation = self.alloc_hash_gen();
        need.generation = generation;
        self.hashing.insert(need.key.clone());
        self.active_hash_gen.insert(need.key.clone(), generation);
        HashPlan {
            send: Vec::new(),
            hash: vec![need],
        }
    }

    fn finish_rescan_hash(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
        entry: Option<(FileMetadata, Option<FileMetadata>)>,
    ) {
        let Some(walk) = self.crawl.rescan_for_mut(checkout_id) else {
            return;
        };
        walk.awaiting_hash.remove(path);
        match entry {
            Some((meta, expected)) => {
                if walk.central.covers(path) {
                    walk.found
                        .insert(path.clone(), RescanEntry { meta, expected });
                }
            }
            None => {
                walk.found.remove(path);
            }
        }
    }

    pub(super) fn dispatch_path(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        mode: DirtyMode,
    ) -> Result<HashPlan, SlaveError> {
        let (ck, central) = self.checkout_id_central(checkout_id)?;
        if is_reserved(&central, &path) {
            return Ok(HashPlan::default());
        }
        let host = self.host_for(checkout_id, &path)?;
        let indexed = self.indexed_meta(checkout_id, &path)?;
        let force_rehash = mode.force_rehash || indexed.needs_verification();
        let (inspected, same_stat_forced) =
            meta::inspect_for_hash_forced(&host, indexed.meta(), force_rehash)
                .map_err(SlaveError::io(&host))?;
        let mut unverified = UnverifiedBatch::default();
        if same_stat_forced && !indexed.needs_verification() {
            unverified.mark.push((ck.clone(), path.clone()));
        }
        let mut staged = Vec::new();
        let (mut plan, walked) = self.apply_inspected_dirty(
            checkout_id,
            &ck,
            path,
            mode,
            indexed.into_meta(),
            inspected,
            StageMode::Direct(&mut staged),
            &mut unverified,
        )?;
        let res = (|| -> Result<(), SlaveError> {
            unverified.flush_marks(&self.store)?;
            plan.send.extend(self.commit_staged(staged)?);
            unverified.flush_clears(&self.store)?;
            if walked {
                plan.append(self.pump_outbound()?);
            }
            Ok(())
        })();
        if let Err(err) = res {
            if !unverified.mark.is_empty() {
                if let Err(mark_err) = unverified.flush_marks(&self.store) {
                    log::warn!("persist unresolved hashes on dispatch_path error: {mark_err}");
                }
            }
            self.retire_unpublished_plan(plan);
            return Err(err);
        }
        Ok(plan)
    }

    pub(super) fn announce_new_to_index(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        found: FileMetadata,
    ) -> Result<(Vec<ProtocolMessage>, bool), SlaveError> {
        if self.meta(checkout_id, &path)?.as_ref() == Some(&found) {
            return Ok((Vec::new(), false));
        }
        match self.stage_announce(checkout_id, path, found)? {
            Some(row) => {
                let index_updated = row.update_index;
                let msgs = self.commit_staged(vec![row])?;
                Ok((msgs, index_updated))
            }
            None => Ok((Vec::new(), false)),
        }
    }

    pub(super) fn stage_announce(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        found: FileMetadata,
    ) -> Result<Option<StagedAnnounce>, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        if is_reserved(&central, &path) {
            return Ok(None);
        }
        let last_synced = self.last_synced(checkout_id, &path)?;
        let is_recovery_push = matches!(
            self.outbound_mode(checkout_id, &path),
            OutboundMode::RecoveryPush(_)
        );
        let update_index = self.meta(checkout_id, &path)?.as_ref() != Some(&found);
        let notify_master = is_recovery_push || last_synced != Some(file_node(&found));
        if !update_index && !notify_master {
            return Ok(None);
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        Ok(Some(StagedAnnounce {
            checkout_id: checkout_id.into(),
            ck,
            path,
            found,
            last_synced,
            update_index,
            notify_master,
            claim_id: None,
        }))
    }

    pub(super) fn release_staged(&mut self, staged: Vec<StagedAnnounce>) {
        for row in staged {
            if let Some(claim_id) = row.claim_id {
                self.outbound.release(claim_id);
            }
        }
    }

    pub(super) fn commit_staged(
        &mut self,
        staged: Vec<StagedAnnounce>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        self.commit_staged_tracking(staged).map(|(msgs, _)| msgs)
    }

    /// Commit staged rows, returning `(outbound_messages, released_transient_claim)`
    /// where `released_transient_claim` is `true` if any row held a `Staged`
    /// claim that was released without promoting to a steady `Announce` claim.
    pub(super) fn commit_staged_tracking(
        &mut self,
        staged: Vec<StagedAnnounce>,
    ) -> Result<(Vec<ProtocolMessage>, bool), SlaveError> {
        if staged.is_empty() {
            return Ok((Vec::new(), false));
        }
        let write_res = (|| -> Result<(), SlaveError> {
            let mut by_ck: HashMap<CheckoutId, Vec<index::LeafChange<'_>>> = HashMap::new();
            let mut clear_only: Vec<(CheckoutId, CanonicalPath, bool)> = Vec::new();
            for row in &staged {
                if row.update_index {
                    self.index_ancestors(&row.checkout_id, &row.path, index::LastSynced::Keep)?;
                    by_ck.entry(row.ck.clone()).or_default().push(index::LeafChange {
                        path: &row.path,
                        meta: Some(&row.found),
                        last_synced: index::LastSynced::Keep,
                    });
                } else {
                    clear_only.push((row.ck.clone(), row.path.clone(), !row.found.is_dir()));
                }
            }
            for (ck, changes) in by_ck {
                self.write_indexes(&ck, changes)?;
                self.clear_convergence_cache(ck.as_str());
            }
            self.store
                .clear_hashes_unverified_multi(&clear_only)
                .map_err(SlaveError::index)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            self.release_staged(staged);
            return Err(err);
        }
        let mut out = Vec::new();
        let mut released_transient = false;
        for row in staged {
            if !row.notify_master {
                if let Some(claim_id) = row.claim_id {
                    self.outbound.release(claim_id);
                    released_transient = true;
                }
                continue;
            }
            match self.outbound_mode(&row.checkout_id, &row.path) {
                OutboundMode::Steady => {
                    let transfer_id = self.alloc_transfer_id();
                    self.outbound.register_announce(
                        row.claim_id,
                        transfer_id,
                        &row.checkout_id,
                        row.path.clone(),
                        row.found.kind(),
                        row.found.content_hash(),
                        file_node(&row.found),
                    );
                    out.push(ProtocolMessage::FileAnnounce {
                        transfer_id,
                        checkout_id: row.checkout_id,
                        path: row.path,
                        new: row.found,
                        basis: row.last_synced,
                    });
                }
                OutboundMode::RecoveryPush(epoch_id) => {
                    if let Some(claim_id) = row.claim_id {
                        self.outbound.release(claim_id);
                        released_transient = true;
                    }
                    let transfer_id = self.alloc_transfer_id();
                    self.register_recovery_push(
                        transfer_id,
                        &row.checkout_id,
                        epoch_id,
                        row.path.clone(),
                        file_node(&row.found),
                    );
                    out.push(ProtocolMessage::RecoveryPush {
                        transfer_id,
                        checkout_id: row.checkout_id,
                        epoch_id,
                        path: row.path,
                        new: row.found,
                    });
                }
                OutboundMode::Suppress => {
                    if let Some(claim_id) = row.claim_id {
                        self.outbound.release(claim_id);
                        released_transient = true;
                    }
                }
            }
        }
        Ok((out, released_transient))
    }

    pub(super) fn note_removed_deferring_clear(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<(Vec<ProtocolMessage>, bool), SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        if is_reserved(&central, path) {
            return Ok((Vec::new(), false));
        }
        let host = self.host_for(checkout_id, path)?;
        if meta::still_present(&host).map_err(SlaveError::io(&host))? {
            return Ok((Vec::new(), false));
        }
        let msgs = self.reconcile_delete(checkout_id, path)?;
        Ok((msgs, true))
    }

    pub(super) fn reconcile_delete(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let Some(previous) = self.meta(checkout_id, path)? else {
            return Ok(Vec::new());
        };
        let ck = self.checkout(checkout_id)?.id.clone();
        let policy = self.path_policy(checkout_id, path);
        match policy.outbound {
            OutboundMode::RecoveryPush(epoch_id) => {
                let recursive = previous.is_dir();
                self.write_index(&ck, path, None, index::LastSynced::Keep)?;
                if policy.can_emit_recovery_delete {
                    let transfer_id = self.alloc_transfer_id();
                    self.register_recovery_delete(
                        transfer_id,
                        checkout_id,
                        epoch_id,
                        path.clone(),
                    );
                    return Ok(vec![ProtocolMessage::RecoveryDelete {
                        transfer_id,
                        checkout_id: checkout_id.into(),
                        epoch_id,
                        path: path.clone(),
                        recursive,
                    }]);
                }
                return Ok(Vec::new());
            }
            OutboundMode::Suppress => {
                self.write_index(&ck, path, None, index::LastSynced::Keep)?;
                return Ok(Vec::new());
            }
            OutboundMode::Steady => {}
        }
        let entries = if previous.is_dir() {
            let mut entries = self.store.range_meta(&ck, path).map_err(SlaveError::index)?;
            entries.sort_by_key(|(entry_path, _)| std::cmp::Reverse(entry_path.depth()));
            entries
        } else {
            vec![(path.clone(), previous)]
        };
        let mut msgs = Vec::with_capacity(entries.len());
        let mut remaining = HashMap::with_capacity(entries.len());
        for (entry_path, entry_meta) in entries {
            if self.outbound_mode(checkout_id, &entry_path) != OutboundMode::Steady {
                continue;
            }
            let basis = self
                .last_synced(checkout_id, &entry_path)?
                .unwrap_or_else(|| file_node(&entry_meta));
            let dir_basis = entry_meta.is_dir().then_some(DirCasBasis {
                basis,
                mode: entry_meta.mode(),
                retried: false,
            });
            let transfer_id = self.alloc_transfer_id();
            remaining.insert(transfer_id, (entry_path.clone(), dir_basis));
            msgs.push(ProtocolMessage::Delete {
                transfer_id,
                checkout_id: checkout_id.into(),
                path: entry_path,
                basis,
            });
        }
        self.write_index(&ck, path, None, index::LastSynced::Keep)?;
        self.outbound
            .record_delete(checkout_id, path.clone(), remaining);
        Ok(msgs)
    }
}
