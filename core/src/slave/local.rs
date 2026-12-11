use std::collections::{HashMap, HashSet};
use std::time::Instant;

use crate::apply::ContentHook;
use crate::crawl::RescanEntry;
use crate::hashing::{HashDone, HashKey, HashNeed, HashOutcome, HashPlan};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, EntryKind, FileMetadata, Inspected};
use crate::path::CanonicalPath;
use crate::protocol::ProtocolMessage;
use crate::storage::CheckoutId;
use crate::watch::LocalEvent;

use super::recovery::OutboundMode;
use super::{Slave, SlaveError, StagedAnnounce, is_reserved};

impl<C: ContentHook> Slave<C> {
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
        let plan = self.plan_local_event(checkout_id, event)?;
        self.status.local(None);
        for msg in &plan.send {
            self.status.outbound(None, msg);
        }
        Ok(plan)
    }

    pub(super) fn plan_local_event(
        &mut self,
        checkout_id: &str,
        event: LocalEvent,
    ) -> Result<HashPlan, SlaveError> {
        if self.defer_if_pending_outbound(checkout_id, &event) {
            return Ok(HashPlan::default());
        }
        match event {
            LocalEvent::Changed(path) => self.note_changed(checkout_id, path),
            LocalEvent::Metadata(path) => self.note_path(checkout_id, path, false, true),
            LocalEvent::Removed(path) => {
                let host = self.host_for(checkout_id, &path)?;
                if meta::still_present(&host).map_err(SlaveError::io(&host))? {
                    self.note_changed(checkout_id, path)
                } else {
                    Ok(HashPlan::send(self.note_removed(checkout_id, &path)?))
                }
            }
            LocalEvent::Renamed { from, to } => self.note_renamed(checkout_id, from, to),
        }
    }

    pub(super) fn replay_deferred(
        &mut self,
        checkout_id: &str,
        deferred: Vec<LocalEvent>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let (mut ordered, others): (Vec<_>, Vec<_>) = deferred
            .into_iter()
            .partition(|ev| matches!(ev, LocalEvent::Renamed { .. }));
        ordered.extend(others);
        let mut out = Vec::new();
        for event in ordered {
            let plan = self.plan_local_event(checkout_id, event)?;
            self.pending_hash.extend(plan.hash);
            out.extend(plan.send);
        }
        Ok(out)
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
        let mut recheck: Vec<(String, CanonicalPath)> = Vec::new();
        let mut recheck_seen: HashSet<(String, CanonicalPath)> = HashSet::new();
        for done in dones {
            self.hashing.remove(&done.key);
            let HashKey::Checkout { id, path } = done.key else {
                continue;
            };
            if !self.checkouts.contains_key(&id) {
                continue;
            }
            if self.defer_if_pending_outbound(&id, &LocalEvent::Changed(path.clone())) {
                self.finish_rescan_hash(&id, &path, None);
                continue;
            }
            let key = (id.clone(), path.clone());
            match done.outcome {
                HashOutcome::File(found) => {
                    if let Some(already) = staged_paths.get(&key) {
                        if already != &found && recheck_seen.insert(key) {
                            recheck.push((id, path));
                        }
                        continue;
                    }
                    let current = self.meta(&id, &path)?;
                    if current.as_ref() == Some(&found) {
                        self.finish_rescan_hash(&id, &path, Some((found, current)));
                        continue;
                    }
                    if current.as_ref() != done.previous.as_ref() {
                        self.finish_rescan_hash(&id, &path, None);
                        if recheck_seen.insert(key) {
                            recheck.push((id, path));
                        }
                        continue;
                    }
                    if let Some(row) = self.stage_announce(&id, path.clone(), found.clone())? {
                        let expected = if row.dirty {
                            Some(found.clone())
                        } else {
                            current
                        };
                        self.finish_rescan_hash(&id, &path, Some((found.clone(), expected)));
                        staged_paths.insert(key, found);
                        staged.push(row);
                    } else {
                        self.finish_rescan_hash(&id, &path, Some((found, current)));
                    }
                }
                HashOutcome::Absent => {
                    self.finish_rescan_hash(&id, &path, None);
                    if staged_paths.contains_key(&key) {
                        if recheck_seen.insert(key) {
                            recheck.push((id, path));
                        }
                        continue;
                    }
                    let host = self.host_for(&id, &path)?;
                    let present = meta::still_present(&host).map_err(SlaveError::io(&host))?;
                    let current = self.meta(&id, &path)?;
                    if !present && current.as_ref() == done.previous.as_ref() {
                        out.extend(self.note_removed(&id, &path)?);
                    } else if recheck_seen.insert(key) {
                        recheck.push((id, path));
                    }
                }
                HashOutcome::Skipped => {
                    self.finish_rescan_hash(&id, &path, None);
                }
                HashOutcome::Io(kind) => {
                    self.finish_rescan_hash(&id, &path, None);
                    log::warn!("hash {}: {kind}", path.as_str());
                }
            }
        }
        out.extend(self.commit_staged(staged)?);
        for (id, path) in recheck {
            let plan = self.plan_local_event(&id, LocalEvent::Changed(path))?;
            self.pending_hash.extend(plan.hash);
            out.extend(plan.send);
        }
        out.extend(self.maybe_emit_convergence_reports()?);
        Ok(out)
    }

    fn drain_plan(&mut self, plan: HashPlan) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = plan.send;
        out.extend(self.drain_hash_jobs(plan.hash)?);
        Ok(out)
    }

    pub(super) fn drain_hash_jobs(
        &mut self,
        jobs: Vec<HashNeed>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let mut out = Vec::new();
        let mut jobs = jobs;
        loop {
            if jobs.is_empty() {
                break;
            }
            let mut dones = Vec::with_capacity(jobs.len());
            for need in jobs {
                self.start_hashed(&need.key);
                dones.push(need.run());
            }
            out.extend(self.commit_hashed_batch(dones)?);
            jobs = self.take_hash_jobs();
        }
        Ok(out)
    }

    pub(super) fn enqueue_hash(&mut self, need: HashNeed) -> HashPlan {
        if self.hashing.get(&need.key).is_some() {
            return HashPlan::default();
        }
        self.hashing.insert(need.key.clone(), (), Instant::now());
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

    pub(super) fn note_changed(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
    ) -> Result<HashPlan, SlaveError> {
        self.note_path(checkout_id, path, true, false)
    }

    pub(super) fn note_path(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        recurse_dirs: bool,
        skip_unchanged: bool,
    ) -> Result<HashPlan, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        if is_reserved(&central, &path) {
            return Ok(HashPlan::default());
        }
        let host = self.host_for(checkout_id, &path)?;
        let previous = self.meta(checkout_id, &path)?;
        match meta::inspect_for_hash(&host, previous.as_ref()).map_err(SlaveError::io(&host))? {
            Inspected::Ready(found) => {
                let walk = recurse_dirs && found.kind == EntryKind::Dir;
                let mut plan = match self.stage_announce(checkout_id, path.clone(), found)? {
                    Some(row) if !skip_unchanged || row.dirty => {
                        HashPlan::send(self.commit_staged(vec![row])?)
                    }
                    _ => HashPlan::default(),
                };
                if walk {
                    plan.append(self.plan_existing_children(checkout_id, &path)?);
                }
                Ok(plan)
            }
            Inspected::Absent => Ok(HashPlan::send(self.note_removed(checkout_id, &path)?)),
            Inspected::Skipped => Ok(HashPlan::default()),
            Inspected::NeedHash(host) => Ok(self.enqueue_hash(HashNeed {
                key: HashKey::Checkout {
                    id: checkout_id.into(),
                    path,
                },
                host,
                previous,
            })),
        }
    }

    fn plan_existing_children(
        &mut self,
        checkout_id: &str,
        dir: &CanonicalPath,
    ) -> Result<HashPlan, SlaveError> {
        let (local, central) = {
            let checkout = self.checkout(checkout_id)?;
            (checkout.local.clone(), checkout.central.clone())
        };
        let mut plan = HashPlan::default();
        crate::crawl::walk_children(
            &local,
            &central,
            dir,
            true,
            false,
            true,
            |p, err| SlaveError::io(p)(err),
            SlaveError::from,
            |child, host_child| {
                if self.defer_if_pending_outbound(checkout_id, &LocalEvent::Changed(child.clone()))
                {
                    return Ok(false);
                }
                let previous = self.meta(checkout_id, &child)?;
                match meta::inspect_for_hash(&host_child, previous.as_ref())
                    .map_err(SlaveError::io(&host_child))?
                {
                    Inspected::Ready(found) => {
                        let is_dir = found.kind == EntryKind::Dir;
                        plan.send
                            .extend(self.announce_new_to_index(checkout_id, child, found)?);
                        Ok(is_dir)
                    }
                    Inspected::NeedHash(host) => {
                        plan.append(self.enqueue_hash(HashNeed {
                            key: HashKey::Checkout {
                                id: checkout_id.into(),
                                path: child,
                            },
                            host,
                            previous,
                        }));
                        Ok(false)
                    }
                    Inspected::Absent | Inspected::Skipped => Ok(false),
                }
            },
        )?;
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
        self.announce_live(checkout_id, path, found)
    }

    fn announce_live(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        found: FileMetadata,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let Some(row) = self.stage_announce(checkout_id, path, found)? else {
            return Ok(Vec::new());
        };
        self.commit_staged(vec![row])
    }

    fn stage_announce(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        found: FileMetadata,
    ) -> Result<Option<StagedAnnounce>, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        if is_reserved(&central, &path) {
            return Ok(None);
        }
        if self
            .checkout_mut(checkout_id)?
            .inflight
            .consume_if_echo(&path, &found.content_hash)
        {
            return Ok(None);
        }
        let last_synced = self.last_synced(checkout_id, &path)?;
        let is_recovery_push = matches!(
            self.outbound_mode(checkout_id, &path),
            OutboundMode::RecoveryPush(_)
        );
        if !is_recovery_push && last_synced == Some(file_node(&found)) {
            return Ok(None);
        }
        let dirty = self.meta(checkout_id, &path)?.as_ref() != Some(&found);
        let ck = self.checkout(checkout_id)?.id.clone();
        Ok(Some(StagedAnnounce {
            checkout_id: checkout_id.into(),
            ck,
            path,
            found,
            last_synced,
            dirty,
        }))
    }

    fn commit_staged(
        &mut self,
        staged: Vec<StagedAnnounce>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        for row in staged.iter().filter(|row| row.dirty) {
            self.index_ancestors(&row.checkout_id, &row.path, index::LastSynced::Keep)?;
        }
        let mut by_ck: HashMap<CheckoutId, Vec<usize>> = HashMap::new();
        for (i, row) in staged.iter().enumerate() {
            if row.dirty {
                by_ck.entry(row.ck.clone()).or_default().push(i);
            }
        }
        for (ck, idxs) in by_ck {
            let changes: Vec<index::LeafChange<'_>> = idxs
                .iter()
                .map(|&i| index::LeafChange {
                    path: &staged[i].path,
                    meta: Some(&staged[i].found),
                    last_synced: index::LastSynced::Keep,
                })
                .collect();
            self.write_indexes(&ck, changes)?;
        }
        let mut out = Vec::new();
        for row in staged {
            match self.outbound_mode(&row.checkout_id, &row.path) {
                OutboundMode::Steady => {
                    if row.found.kind == EntryKind::Dir {
                        self.pending_dir_announces
                            .entry((row.checkout_id.clone(), row.path.clone()))
                            .or_default();
                    }
                    out.push(ProtocolMessage::FileAnnounce {
                        checkout_id: row.checkout_id,
                        path: row.path,
                        new: row.found,
                        basis: row.last_synced,
                    });
                }
                OutboundMode::RecoveryPush(epoch_id) => {
                    self.note_recovery_op_started(&row.checkout_id, row.path.clone());
                    out.push(ProtocolMessage::RecoveryPush {
                        checkout_id: row.checkout_id,
                        epoch_id,
                        path: row.path,
                        new: row.found,
                    });
                }
                OutboundMode::Suppress => {}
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
        self.checkout_mut(checkout_id)?.inflight.disarm(path);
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
        match self.outbound_mode(checkout_id, path) {
            OutboundMode::RecoveryPush(epoch_id) => {
                let recursive = previous.kind == EntryKind::Dir;
                self.write_index(&ck, path, None, index::LastSynced::Keep)?;
                if self.source_rescan_ready(checkout_id) {
                    self.note_recovery_op_started(checkout_id, path.clone());
                    return Ok(vec![ProtocolMessage::RecoveryDelete {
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
        let entries = if previous.kind == EntryKind::Dir {
            let mut entries = self
                .store
                .range_meta(&ck, path)
                .map_err(SlaveError::index)?;
            entries.sort_by_key(|(entry_path, _)| std::cmp::Reverse(entry_path.depth()));
            entries
        } else {
            vec![(path.clone(), previous)]
        };
        let mut msgs = Vec::with_capacity(entries.len());
        for (entry_path, entry_meta) in entries {
            if self.outbound_mode(checkout_id, &entry_path) != OutboundMode::Steady {
                continue;
            }
            let basis = self
                .last_synced(checkout_id, &entry_path)?
                .unwrap_or_else(|| file_node(&entry_meta));
            self.pending_deletes
                .entry((checkout_id.to_string(), entry_path.clone()))
                .or_default();
            msgs.push(ProtocolMessage::Delete {
                checkout_id: checkout_id.into(),
                path: entry_path,
                basis,
            });
        }
        self.write_index(&ck, path, None, index::LastSynced::Keep)?;
        Ok(msgs)
    }
}
