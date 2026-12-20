use std::collections::{BTreeMap, HashMap, HashSet};

use crate::hashing::{HashDone, HashKey, HashNeed, HashPlan};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata, StatFingerprint};
use crate::observe::ObservationOutcome;
use crate::path::CanonicalPath;
use crate::protocol::{CommitOp, ProtocolMessage};
use crate::storage::CheckoutId;
use crate::watch::LocalEvent;

use super::cycle::{DirtyMode, InFlightEntry};
use super::{Slave, SlaveError, StagedAnnounce, is_reserved, stat_for_target};

impl Slave {
    pub fn take_hash_jobs(&mut self) -> Vec<HashNeed> {
        std::mem::take(&mut self.pending_hash)
    }

    pub fn drain_hashes(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let jobs = self.take_hash_jobs();
        self.drain_hash_jobs(jobs)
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
        let mut by_ck: BTreeMap<String, Vec<HashDone>> = BTreeMap::new();
        for done in dones {
            if let HashKey::Checkout { ref id, .. } = done.key {
                if self.checkouts.contains_key(id) {
                    by_ck.entry(id.clone()).or_default().push(done);
                }
            }
        }
        let mut out = Vec::new();
        let mut staged = Vec::new();
        let mut touched_checkouts = Vec::new();
        for (id, ck_dones) in by_ck {
            let (observations, requeue) = self
                .checkouts
                .get_mut(&id)
                .expect("checked contains_key")
                .observer
                .accept_hashes(ck_dones)?;
            self.pending_hash.extend(requeue);
            touched_checkouts.push(id.clone());
            let mut meta_only = Vec::new();
            for obs in observations {
                if self.is_path_busy(&id, &obs.path, true) {
                    self.mark_dirty(&id, obs.path.clone(), DirtyMode::CHANGED);
                    if let Some(ck) = self.checkouts.get_mut(&id) {
                        ck.observer.unsee_rescan(&obs.path, None);
                    }
                    continue;
                }
                match obs.outcome {
                    ObservationOutcome::Present { meta, .. } if meta.is_dir() => {
                        self.mark_dirty(&id, obs.path, DirtyMode::CHANGED);
                    }
                    ObservationOutcome::Present { meta, stat, .. } => {
                        if let Some(mut row) = self.stage_announce(&id, obs.path.clone(), meta.clone())? {
                            row.stat = Some(stat);
                            staged.push(row);
                        } else if self.meta(&id, &obs.path)?.as_ref() != Some(&meta) {
                            meta_only.push((obs.path, meta, stat));
                        }
                    }
                    ObservationOutcome::Absent => {
                        out.extend(self.note_removed(&id, &obs.path)?);
                    }
                    ObservationOutcome::Unreadable => {}
                }
            }
            self.write_meta_only(&id, meta_only)?;
        }
        out.extend(self.commit_staged(staged)?);
        out.extend(self.advance_cycles_to_pending()?);
        for ck in touched_checkouts {
            self.maybe_emit_root_report(&ck, &mut out)?;
        }
        Ok(out)
    }

    pub(super) fn write_meta_only(
        &mut self,
        checkout_id: &str,
        rows: Vec<(CanonicalPath, FileMetadata, StatFingerprint)>,
    ) -> Result<(), SlaveError> {
        if rows.is_empty() {
            return Ok(());
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        for (path, _, _) in &rows {
            self.index_ancestors(checkout_id, path, index::LastSynced::Keep)?;
        }
        let stats: HashMap<&CanonicalPath, StatFingerprint> =
            rows.iter().map(|(p, _, fp)| (p, *fp)).collect();
        let changes: Vec<index::LeafChange<'_>> = rows
            .iter()
            .map(|(path, meta, _)| index::LeafChange {
                path,
                meta: Some(meta),
                last_synced: index::LastSynced::Keep,
            })
            .collect();
        self.write_indexes_with_stats(&ck, changes, |path| stats.get(path).copied())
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
            let dones: Vec<_> = jobs.into_iter().map(HashNeed::run).collect();
            out.extend(self.commit_hashed_batch(dones)?);
            jobs = self.take_hash_jobs();
        }
        Ok(out)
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
        let last_synced = self.last_synced_row(checkout_id, &path)?;
        if last_synced.as_ref().is_some_and(|r| r.node == file_node(&found)) {
            return Ok(None);
        }
        let base_seq = last_synced.as_ref().and_then(|r| r.base_seq);
        let base = last_synced.and_then(|r| r.meta);
        let dirty = self.meta(checkout_id, &path)?.as_ref() != Some(&found);
        let ck = self.checkout(checkout_id)?.id.clone();
        Ok(Some(StagedAnnounce {
            checkout_id: checkout_id.into(),
            ck,
            path,
            found,
            stat: None,
            base,
            base_seq,
            dirty,
            force_offer: false,
            paired_delete: None,
            drop_unsynced_source: None,
            takeover_upload: None,
        }))
    }

    pub(super) fn commit_staged(
        &mut self,
        staged: Vec<StagedAnnounce>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        if staged.is_empty() {
            return Ok(Vec::new());
        }
        let mut synced_hashes: HashSet<crate::hash::ContentHash> = HashSet::new();
        for row in staged.iter().filter(|r| !r.force_offer && !r.found.is_dir() && r.found.size() > 0 && r.paired_delete.is_none()) {
            let h = row.found.content_hash();
            if !synced_hashes.contains(&h) && self.has_synced_blob_on_master(h)? {
                synced_hashes.insert(h);
            }
        }
        let mut by_ck: HashMap<CheckoutId, Vec<index::LeafChange<'_>>> = HashMap::new();
        let mut stats_by_ck: HashMap<CheckoutId, HashMap<&CanonicalPath, meta::StatFingerprint>> = HashMap::new();
        for row in &staged {
            if let Some(ref src) = row.takeover_upload {
                self.cancel_pending_upload(&row.checkout_id, src, row.found.content_hash());
            }
            if row.dirty {
                self.index_ancestors(&row.checkout_id, &row.path, index::LastSynced::Keep)?;
                by_ck.entry(row.ck.clone()).or_default().push(index::LeafChange {
                    path: &row.path, meta: Some(&row.found), last_synced: index::LastSynced::Keep,
                });
                if let Some(fp) = row.stat {
                    stats_by_ck.entry(row.ck.clone()).or_default().insert(&row.path, fp);
                }
            }
            if let Some(src) = row.paired_delete.as_ref().map(|(p, _, _)| p)
                .or(row.drop_unsynced_source.as_ref())
                .or(row.takeover_upload.as_ref())
            {
                by_ck.entry(row.ck.clone()).or_default().push(index::LeafChange {
                    path: src, meta: None, last_synced: index::LastSynced::Keep,
                });
            }
        }
        for (ck, changes) in by_ck {
            let stats = stats_by_ck.remove(&ck).unwrap_or_default();
            let target = self.checkouts.get(ck.as_str()).map(|c| (c.local.clone(), c.central.clone()));
            self.write_indexes_with_stats(&ck, changes, |path| {
                stats.get(path).copied().or_else(|| stat_for_target(target.as_ref(), path))
            })?;
        }
        let mut out = Vec::new();
        for row in staged {
            let transfer_id = self.alloc_transfer_id();
            let same_synced = row.base.as_ref().is_some_and(|b| b.kind() == row.found.kind() && b.content() == row.found.content());
            let content_hash = row.found.content_hash();
            let needs_blob = !row.found.is_dir() && row.found.size() > 0 && !same_synced;
            let skip_offer = !row.force_offer && needs_blob && (row.paired_delete.is_some() || synced_hashes.contains(&content_hash));

            let mut in_flight_ops = vec![InFlightEntry::Put { path: row.path.clone(), sent: row.found.clone() }];
            let mut commit_ops = vec![CommitOp { path: row.path.clone(), base_seq: row.base_seq, base: row.base, new: Some(row.found) }];
            if let Some((from, from_seq, from_base)) = row.paired_delete {
                in_flight_ops.push(InFlightEntry::Delete { path: from.clone(), had_base_seq: true });
                commit_ops.push(CommitOp { path: from, base_seq: Some(from_seq), base: from_base, new: None });
            }
            if let Some(ck) = self.checkouts.get_mut(&row.checkout_id) {
                ck.cycle.record_commit(transfer_id, in_flight_ops, None);
            }
            let (checkout_id, path) = (row.checkout_id, row.path);
            let commit = ProtocolMessage::Commit { transfer_id, checkout_id: checkout_id.clone(), ops: commit_ops };
            if !needs_blob || skip_offer {
                out.push(commit);
                continue;
            }
            let pending = super::bulk::PendingUpload { checkout_id: checkout_id.clone(), path: path.clone(), transfer_id, commit };
            if let Some(queue) = self.pending_uploads.get_mut(&content_hash) {
                queue.push(pending);
                continue;
            }
            let manifest = match self.resolve_present_host(&checkout_id, &path)? {
                Some(host) => crate::cdc::manifest_for_host(&host, content_hash, crate::cdc::FastCdc::default()).map_err(SlaveError::io(&host))?,
                None => None,
            };
            match manifest {
                Some(manifest) => {
                    self.pending_uploads.insert(content_hash, vec![pending]);
                    out.push(ProtocolMessage::BlobOffer {
                        content_hash: manifest.content_hash, size: manifest.size, chunks: manifest.chunks, hint_path: Some(path),
                    });
                }
                None => {
                    let _ = self.take_in_flight_op(&checkout_id, transfer_id);
                    self.mark_dirty(&checkout_id, path, DirtyMode::CHANGED);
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
        if self.still_present(checkout_id, path)? {
            return Ok(Vec::new());
        }
        self.reconcile_delete(checkout_id, path)
    }

    pub(super) fn reconcile_delete(
        &mut self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let previous = self.meta(checkout_id, path)?;
        let last_row = self.last_synced_row(checkout_id, path)?;
        if previous.is_none() && last_row.is_none() {
            return Ok(Vec::new());
        }
        let ck = self.checkout(checkout_id)?.id.clone();
        let is_dir = previous.as_ref().is_some_and(FileMetadata::is_dir)
            || last_row
                .as_ref()
                .and_then(|r| r.meta.as_ref())
                .is_some_and(FileMetadata::is_dir);
        let entry_paths = if is_dir {
            let set: HashSet<CanonicalPath> = self
                .store
                .range_meta(&ck, path)
                .map_err(SlaveError::index)?
                .into_iter()
                .map(|(p, _)| p)
                .chain(
                    self.store
                        .range_last_synced(&ck, path)
                        .map_err(SlaveError::index)?
                        .into_iter()
                        .map(|(p, _)| p),
                )
                .collect();
            let mut entries: Vec<CanonicalPath> = set.into_iter().collect();
            entries.sort_by(|a, b| b.depth().cmp(&a.depth()).then_with(|| a.cmp(b)));
            entries
        } else {
            vec![path.clone()]
        };
        let mut msgs = Vec::with_capacity(entry_paths.len());
        for entry_path in entry_paths {
            let row = self.last_synced_row(checkout_id, &entry_path)?;
            let base_seq = row.as_ref().and_then(|r| r.base_seq);
            let base = row.and_then(|r| r.meta);
            let transfer_id = self.alloc_transfer_id();
            if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                ck.cycle.record_commit(
                    transfer_id,
                    vec![InFlightEntry::Delete {
                        path: entry_path.clone(),
                        had_base_seq: base_seq.is_some(),
                    }],
                    Some(path.clone()),
                );
            }
            msgs.push(ProtocolMessage::commit_delete(
                transfer_id,
                checkout_id,
                entry_path,
                base_seq,
                base,
            ));
        }
        if previous.is_some() {
            self.write_index(&ck, path, None, index::LastSynced::Keep)?;
        }
        Ok(msgs)
    }
}
