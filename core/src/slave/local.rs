use std::collections::HashMap;

use crate::crawl::RescanEntry;
use crate::hashing::{HashDone, HashKey, HashNeed, HashOutcome, HashPlan};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata};
use crate::path::CanonicalPath;
use crate::protocol::ProtocolMessage;
use crate::storage::{CheckoutId, MetaRow};
use crate::watch::LocalEvent;

use super::outbound::{DirtyMode, LockKind, StageMode};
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
        if !self.is_checkout_live(checkout_id) {
            return Ok(HashPlan::default());
        }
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
        let res = (|| -> Result<(), SlaveError> {
            for done in dones {
                if done.generation != 0 {
                    if self.active_hash_gen.get(&done.key) != Some(&done.generation) {
                        continue;
                    }
                    self.active_hash_gen.remove(&done.key);
                }
                self.hashing.remove(&done.key);
                let HashKey::Checkout { id, path } = done.key else {
                    continue;
                };
                self.outbound.release_hashing(&id, &path);
                if !self.checkouts.contains_key(&id) {
                    continue;
                }
                let key = (id.clone(), path.clone());
                match &done.outcome {
                    HashOutcome::File(found) => {
                        if let Some(already) = staged_paths.get(&key) {
                            if already != found {
                                self.outbound.mark_dirty(&id, path, DirtyMode::CHANGED);
                            }
                            continue;
                        }
                    }
                    HashOutcome::Absent => {
                        if staged_paths.contains_key(&key) {
                            self.finish_rescan_hash(&id, &path, None);
                            self.outbound.mark_dirty(&id, path, DirtyMode::CHANGED);
                            continue;
                        }
                    }
                    HashOutcome::Skipped | HashOutcome::Io(_) => {}
                }
                if self.outbound.is_blocked(&id, &path, LockKind::Subtree) {
                    self.outbound
                        .mark_dirty(&id, path.clone(), DirtyMode::CHANGED);
                    self.finish_rescan_hash(&id, &path, None);
                    continue;
                }
                match done.outcome {
                    HashOutcome::File(found) => {
                        let current = self.meta(&id, &path)?;
                        if current.as_ref() == Some(&found) {
                            self.finish_rescan_hash(&id, &path, Some((found, current)));
                            continue;
                        }
                        if current.as_ref() != done.previous.as_ref() {
                            self.finish_rescan_hash(&id, &path, None);
                            self.outbound.mark_dirty(&id, path, DirtyMode::CHANGED);
                            continue;
                        }
                        let staged_row = self.stage_announce(&id, path.clone(), found.clone())?;
                        let expected = match &staged_row {
                            Some(row) if row.dirty => Some(found.clone()),
                            _ => current,
                        };
                        self.finish_rescan_hash(&id, &path, Some((found.clone(), expected)));
                        if let Some(mut row) = staged_row {
                            row.stat = done.stat;
                            let claim_id = self
                                .outbound
                                .acquire_staged(&id, row.path.clone(), row.found.kind())
                                .expect("hashed path already checked unblocked");
                            row.claim_id = Some(claim_id);
                            staged_paths.insert(key, found);
                            staged.push(row);
                        }
                    }
                    HashOutcome::Absent => {
                        self.finish_rescan_hash(&id, &path, None);
                        let host = self.host_for(&id, &path)?;
                        let present = meta::still_present(&host).map_err(SlaveError::io(&host))?;
                        let current = self.meta(&id, &path)?;
                        if !present && current.as_ref() == done.previous.as_ref() {
                            out.extend(self.note_removed(&id, &path)?);
                        } else {
                            self.outbound.mark_dirty(&id, path, DirtyMode::CHANGED);
                        }
                    }
                    HashOutcome::Skipped => self.finish_rescan_hash(&id, &path, None),
                    HashOutcome::Io(kind) => {
                        self.finish_rescan_hash(&id, &path, None);
                        log::warn!("hash {}: {kind}", path.as_str());
                    }
                }
            }
            out.extend(self.commit_staged(std::mem::take(&mut staged))?);
            out.extend(self.pump_outbound_to_pending()?);
            Ok(())
        })();
        if !staged.is_empty() {
            self.release_staged(staged);
        }
        res?;
        Ok(out)
    }

    pub(super) fn drain_plan(
        &mut self,
        plan: HashPlan,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = plan.send;
        out.extend(self.drain_hash_jobs(plan.hash)?);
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

    pub(super) fn enqueue_hash(&mut self, mut need: HashNeed) -> HashPlan {
        if let HashKey::Checkout { ref id, ref path } = need.key {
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
        let Some(walk) = self.crawl.front_rescan_mut() else {
            return;
        };
        if walk.checkout_id != checkout_id {
            return;
        }
        walk.awaiting_hash.remove(path);
        if let Some((meta, expected)) = entry {
            walk.found
                .insert(path.clone(), RescanEntry { meta, expected });
        }
    }

    pub(super) fn dispatch_path(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        mode: DirtyMode,
    ) -> Result<HashPlan, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        if is_reserved(&central, &path) {
            return Ok(HashPlan::default());
        }
        let host = self.host_for(checkout_id, &path)?;
        let prev_row = self.meta_row(checkout_id, &path)?;
        let inspected = meta::inspect_for_hash_with_stat(
            &host,
            prev_row.as_ref().map(|r| &r.meta),
            prev_row.as_ref().and_then(MetaRow::stat_pair),
        )
        .map_err(SlaveError::io(&host))?;
        let previous = prev_row.map(|r| r.meta);
        let mut staged = Vec::new();
        let (mut plan, walked) = self.apply_inspected_dirty(
            checkout_id,
            path,
            mode,
            previous,
            inspected,
            StageMode::Direct(&mut staged),
        )?;
        plan.send.extend(self.commit_staged(staged)?);
        if walked {
            plan.append(self.pump_outbound()?);
        }
        Ok(plan)
    }

    pub(super) fn announce_new_to_index(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        found: FileMetadata,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        if self.meta(checkout_id, &path)?.as_ref() == Some(&found) {
            return Ok(Vec::new());
        }
        match self.stage_announce(checkout_id, path, found)? {
            Some(row) => self.commit_staged(vec![row]),
            None => Ok(Vec::new()),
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
        let last_synced_meta = self.last_synced_meta(checkout_id, &path)?;
        let base_seq = self.last_synced_base_seq(checkout_id, &path)?;
        if last_synced == Some(file_node(&found)) {
            return Ok(None);
        }
        let dirty = self.meta(checkout_id, &path)?.as_ref() != Some(&found);
        let ck = self.checkout(checkout_id)?.id.clone();
        Ok(Some(StagedAnnounce {
            checkout_id: checkout_id.into(),
            ck,
            path,
            found,
            stat: None,
            last_synced,
            last_synced_meta,
            base_seq,
            dirty,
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
        if staged.is_empty() {
            return Ok(Vec::new());
        }
        let write_res = (|| -> Result<(), SlaveError> {
            let mut by_ck: HashMap<CheckoutId, Vec<index::LeafChange<'_>>> = HashMap::new();
            let mut stats_by_ck: HashMap<CheckoutId, HashMap<&CanonicalPath, meta::StatFingerprint>> =
                HashMap::new();
            for row in staged.iter().filter(|row| row.dirty) {
                self.index_ancestors(&row.checkout_id, &row.path, index::LastSynced::Keep)?;
                by_ck.entry(row.ck.clone()).or_default().push(index::LeafChange {
                    path: &row.path,
                    meta: Some(&row.found),
                    last_synced: index::LastSynced::Keep,
                });
                if let Some(fp) = row.stat {
                    stats_by_ck
                        .entry(row.ck.clone())
                        .or_default()
                        .insert(&row.path, fp);
                }
            }
            for (ck, changes) in by_ck {
                let stats = stats_by_ck.remove(&ck).unwrap_or_default();
                let target = self
                    .checkouts
                    .get(ck.as_str())
                    .map(|c| (c.local.clone(), c.central.clone()));
                self.write_indexes_with_stats(&ck, changes, |path| {
                    stats.get(path).copied().or_else(|| {
                        let (local, central) = target.as_ref()?;
                        let rel = crate::path::strip_central(central, path).ok()?;
                        let host = crate::path::resolve_disk_spelling(local, &rel)
                            .unwrap_or_else(|_| crate::path::canonical_to_host(local, &rel));
                        meta::StatFingerprint::from_path(&host).ok().flatten()
                    })
                })?;
            }
            Ok(())
        })();
        if let Err(err) = write_res {
            self.release_staged(staged);
            return Err(err);
        }
        let mut out = Vec::new();
        for row in staged {
            let transfer_id = self.alloc_transfer_id();
            if let Some(claim_id) = row.claim_id {
                self.outbound.promote_staged_to_announce(
                    claim_id,
                    transfer_id,
                    &row.checkout_id,
                    row.path.clone(),
                    row.found.kind(),
                    row.found.content_hash(),
                );
            } else {
                self.outbound.record_announce(
                    transfer_id,
                    &row.checkout_id,
                    row.path.clone(),
                    row.found.kind(),
                    row.found.content_hash(),
                );
            }
            let needs_blob = !row.found.is_dir()
                && row.found.size() > 0
                && !self.master_has_blobs.contains(&row.found.content_hash());
            let checkout_id = row.checkout_id;
            let path = row.path;
            let found = row.found;
            let content_hash = found.content_hash();
            let announce = ProtocolMessage::FileAnnounce {
                transfer_id,
                checkout_id: checkout_id.clone(),
                path: path.clone(),
                new: found,
                basis: row.last_synced,
                basis_meta: row.last_synced_meta,
                base_seq: row.base_seq,
                authoritative: false,
            };
            if !needs_blob {
                out.push(announce);
                continue;
            }
            if let Some(queue) = self.pending_uploads.get_mut(&content_hash) {
                queue.push(super::bulk::PendingUpload {
                    checkout_id,
                    path,
                    transfer_id,
                    announce,
                });
                continue;
            }
            let host = self.host_for(&checkout_id, &path)?;
            match crate::cdc::manifest_for_host(
                &host,
                content_hash,
                crate::cdc::FastCdc::default(),
            )
            .map_err(SlaveError::io(&host))?
            {
                Some(manifest) => {
                    let hint_path = Some(path.clone());
                    self.pending_uploads.insert(
                        content_hash,
                        vec![super::bulk::PendingUpload {
                            checkout_id,
                            path,
                            transfer_id,
                            announce,
                        }],
                    );
                    out.push(ProtocolMessage::BlobOffer {
                        content_hash: manifest.content_hash,
                        size: manifest.size,
                        chunks: manifest.chunks,
                        hint_path,
                    });
                }
                None => {
                    // File changed or vanished before we could chunk it; release claim and re-scan path.
                    let _ = self.outbound.take_claim_by_id(transfer_id);
                    self.outbound
                        .mark_dirty(&checkout_id, path, super::outbound::DirtyMode::CHANGED);
                }
            }
        }
        Ok(out)
    }

    pub(super) fn note_removed(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        if is_reserved(&central, path) {
            return Ok(Vec::new());
        }
        let host = self.host_for(checkout_id, path)?;
        if meta::still_present(&host).map_err(SlaveError::io(&host))? {
            return Ok(Vec::new());
        }
        self.reconcile_delete(checkout_id, path)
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
            let basis = self
                .last_synced(checkout_id, &entry_path)?
                .unwrap_or_else(|| file_node(&entry_meta));
            let base_seq = self.last_synced_base_seq(checkout_id, &entry_path)?;
            let transfer_id = self.alloc_transfer_id();
            remaining.insert(transfer_id, entry_path.clone());
            msgs.push(ProtocolMessage::Delete {
                transfer_id,
                checkout_id: checkout_id.into(),
                path: entry_path,
                basis,
                base_seq,
                authoritative: false,
            });
        }
        self.outbound
            .record_delete(checkout_id, path.clone(), remaining);
        self.write_index(&ck, path, None, index::LastSynced::Keep)?;
        Ok(msgs)
    }
}
