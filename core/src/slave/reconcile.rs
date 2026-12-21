use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use crate::hash::ContentHash;
use crate::hashing::{HashKey, HashNeed, HashPlan};
use crate::ignore::IgnoreRules;
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata, InspectedStat, Observation, StatFingerprint};
use crate::observe::{
    Observation as LocalObservation, ObservationOutcome, RescanStat, RescanStated, STEP_BUDGET,
};
use crate::path::CanonicalPath;
use crate::protocol::{ChangeEntry, ChangeKind, ProtocolMessage};
use crate::storage::{CheckoutId, LastSyncedRow};

use super::cycle::DirtyMode;
use super::{Catchup, Checkout, PlanGate, Reply, SidecarPolicy, Slave, SlaveError, Verify, is_reserved};

#[derive(Default)]
pub(super) struct LocalRenameCtx {
    pub pending_deletes: HashMap<ContentHash, Vec<CanonicalPath>>,
    pub consumed_deletes: HashSet<CanonicalPath>,
}

impl Slave {
    fn front_rescan_id(&self) -> Option<&str> {
        self.rescan_queue.front().map(String::as_str)
    }

    pub fn is_rescanning(&self, checkout_id: &str) -> bool {
        self.checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.observer.is_rescanning())
    }

    pub fn crawl_pending(&self) -> bool {
        !self.rescan_queue.is_empty()
    }

    pub fn should_step_crawl(&self) -> bool {
        self.front_rescan_id()
            .and_then(|id| self.checkouts.get(id))
            .is_some_and(|ck| ck.observer.rescan_runnable())
    }

    pub fn crawl_step(&mut self) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let plan = self.step_crawl(STEP_BUDGET)?;
        self.pending_hash.extend(plan.hash);
        for msg in &plan.send {
            self.status.outbound(None, msg);
        }
        Ok(plan.send)
    }

    pub fn rescan_wants_stat(&self) -> bool {
        self.front_rescan_id()
            .and_then(|id| self.checkouts.get(id))
            .is_some_and(|ck| ck.observer.rescan_wants_stat())
    }

    pub fn take_rescan_stats(&mut self) -> Result<Vec<RescanStat>, SlaveError> {
        let Some(front_id) = self.front_rescan_id().map(str::to_owned) else {
            return Ok(Vec::new());
        };
        let Some(ck) = self.checkouts.get_mut(&front_id) else {
            self.rescan_queue.pop_front();
            return Ok(Vec::new());
        };
        Ok(ck.observer.take_rescan_stats(&self.store, STEP_BUDGET)?)
    }

    pub fn abort_rescan(&mut self, checkout_id: &str) {
        self.rescan_queue.retain(|id| id != checkout_id);
        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            ck.observer.abort_rescan();
        }
        self.prune_pending_hash();
    }

    pub fn apply_rescan_stats(
        &mut self,
        done: Vec<RescanStated>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let Some(front_id) = self.front_rescan_id().map(str::to_owned) else {
            return Ok(Vec::new());
        };
        let Some(ck) = self.checkouts.get_mut(&front_id) else {
            self.rescan_queue.pop_front();
            return Ok(Vec::new());
        };
        let res = ck.observer.apply_rescan_stats(&self.store, done);
        let plan = self.finish_rescan_step(&front_id, res)?;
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
        while self.crawl_pending() || !self.pending_hash.is_empty() {
            let mut jobs = self.take_hash_jobs();
            if self.crawl_pending() {
                let plan = self.step_crawl(usize::MAX)?;
                for msg in &plan.send {
                    self.status.outbound(None, msg);
                }
                out.extend(plan.send);
                jobs.extend(plan.hash);
            }
            if !jobs.is_empty() {
                out.extend(self.drain_hash_jobs(jobs)?);
            } else if !self.should_step_crawl() {
                break;
            }
        }
        Ok(out)
    }

    pub fn rescan(&mut self, checkout_id: &str) -> Result<Vec<ProtocolMessage>, SlaveError> {
        self.start_rescan(checkout_id)?;
        let mut out = Vec::new();
        while self.is_rescanning(checkout_id) {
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

    pub(super) fn on_subscribe_ack(&mut self, master_seq: u64, master_epoch: u64, ignore: Vec<String>) -> Result<Vec<ProtocolMessage>, SlaveError> {
        self.subscribed = true;
        self.clear_all_inflight();
        self.rescan_queue.clear();
        self.pending_hash.clear();
        let central_ignores = IgnoreRules::compile(&ignore);
        for ck in self.checkouts.values_mut() { ck.observer.reset(); ck.observer.set_central_ignores(central_ignores.clone()); }
        let ids = self.sorted_checkout_ids();
        if !self.safe_mode { for id in &ids { self.untrack_ignored_local(id)?; } }
        let (mut out, mut live_ids) = (Vec::new(), Vec::new());

        for id in &ids {
            let ck = self.checkouts.get(id).unwrap();
            let (ck_id, old_epoch, old_synced) = (ck.id.clone(), ck.master_epoch, ck.synced_seq);
            let saved_plan = self.store.saved_plan(&ck_id).map_err(SlaveError::index)?;
            let epoch_changed =
                (old_epoch != 0 && old_epoch != master_epoch) || (old_epoch == 0 && old_synced > 0);
            let synced_seq = if epoch_changed {
                log::warn!("master epoch changed for checkout={id} old_epoch={old_epoch:#x} new_epoch={master_epoch:#x}; resetting sync cursor for full re-snapshot");
                self.store.reset_checkout_epoch(&ck_id, master_epoch).map_err(SlaveError::index)?;
                0
            } else {
                if old_epoch == 0 && master_epoch != 0 {
                    self.store.set_synced_state(&ck_id, master_epoch, 0).map_err(SlaveError::index)?;
                }
                old_synced
            };
            let ck = self.checkouts.get_mut(id).unwrap();
            if epoch_changed || (old_epoch == 0 && master_epoch != 0) { ck.master_epoch = master_epoch; }
            ck.synced_seq = synced_seq;
            ck.known_master_seq = if epoch_changed { master_seq } else { ck.known_master_seq.max(master_seq) };
            ck.reset_catchup();
            let gate = if self.safe_mode || (epoch_changed && saved_plan.is_some()) {
                Some(PlanGate::Previewing { collected: Vec::new() })
            } else {
                saved_plan.map(|saved| PlanGate::VerifyingSaved { saved, collected: Vec::new() })
            };
            if let Some(gate) = gate {
                ck.plan_gate = gate;
                if master_seq > synced_seq || epoch_changed {
                    out.extend(self.pull_changes(id, false));
                } else {
                    out.extend(self.finish_plan_gate(id, synced_seq, master_seq)?);
                }
                continue;
            }
            live_ids.push((id.clone(), epoch_changed));
        }

        for (id, force_snapshot) in &live_ids {
            if self.checkouts.get(id).is_some_and(|ck| ck.disk_full.is_some()) { continue; }
            let req = if *force_snapshot { self.pull_changes(id, true) } else { self.maybe_request_changes(id, true) };
            if let Some(req) = req {
                out.push(req);
            } else {
                if let Some(ck) = self.checkouts.get_mut(id) {
                    ck.last_catchup_at = Some(crate::storage::now_wall_secs());
                }
                self.start_rescan(id)?;
            }
        }
        let plan = self.step_crawl(STEP_BUDGET)?;
        self.pending_hash.extend(plan.hash);
        for (id, _) in &live_ids {
            if let Some(ck) = self.checkouts.get(id).filter(|ck| ck.observer.is_rescanning() && !ck.is_catching_up()) {
                out.push(self.root_report(id, &ck.id, &ck.central, ck.synced_seq)?);
            }
        }
        out.extend(plan.send);
        Ok(out)
    }

    pub(super) fn pull_changes(&mut self, checkout_id: &str, rescan: bool) -> Option<ProtocolMessage> {
        let ck = self.checkouts.get_mut(checkout_id)?;
        if ck.disk_full.is_some() { return None; }
        let since = ck.synced_seq.max(ck.pending_synced_seq);
        ck.catchup = if since == 0 {
            Catchup::Snapshot { start_seq: None, cursor: None, rescan }
        } else {
            Catchup::Pulling { since, rescan }
        };
        ck.catchup.request(checkout_id)
    }

    pub(super) fn start_snapshot(
        &mut self,
        checkout_id: &str,
        target_seq: u64,
        rescan: bool,
    ) -> Option<ProtocolMessage> {
        let ck = self.checkouts.get_mut(checkout_id)?;
        if ck.disk_full.is_some() { return None; }
        ck.known_master_seq = ck.known_master_seq.max(target_seq);
        ck.catchup = Catchup::Snapshot { start_seq: None, cursor: None, rescan };
        ck.catchup.request(checkout_id)
    }

    pub fn probe_master_seq(&mut self, checkout_id: &str) -> Option<(u64, ProtocolMessage)> {
        let ck = self.checkouts.get(checkout_id)?;
        let completions = (ck.plan_gate.is_live() && ck.disk_full.is_none() && matches!(ck.catchup, Catchup::Idle)).then_some(ck.catchup_completions)?;
        let msg = self.pull_changes(checkout_id, false)?;
        self.status.outbound(None, &msg);
        Some((completions, msg))
    }

    pub(super) fn maybe_request_changes(
        &mut self,
        checkout_id: &str,
        rescan: bool,
    ) -> Option<ProtocolMessage> {
        let ck = self.checkouts.get(checkout_id)?;
        if ck.disk_full.is_some() || ck.is_catching_up() || ck.known_master_seq <= ck.synced_seq.max(ck.pending_synced_seq) {
            return None;
        }
        self.pull_changes(checkout_id, rescan)
    }

    pub(super) fn settle_synced_seq(&mut self, checkout_id: &str, candidate_seq: u64) -> Result<(), SlaveError> {
        let Some(ck) = self.checkouts.get_mut(checkout_id) else { return Ok(()) };
        if ck.disk_full.is_some() { return Ok(()); }
        ck.pending_synced_seq = ck.pending_synced_seq.max(candidate_seq);
        let target = ck.pending_synced_seq;
        let (advance_to, clear) = match self.min_pending_download_seq(checkout_id) {
            None => (target, true),
            Some(None) => (0, false),
            Some(Some(min_s)) => (target.min(min_s.saturating_sub(1)), false),
        };
        if clear {
            if let Some(ck) = self.checkouts.get_mut(checkout_id) { ck.pending_synced_seq = 0; }
        }
        self.advance_synced_seq(checkout_id, advance_to)
    }

    pub(super) fn advance_synced_seq(
        &mut self,
        checkout_id: &str,
        seq: u64,
    ) -> Result<(), SlaveError> {
        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            if seq > ck.synced_seq {
                ck.synced_seq = seq;
                self.store
                    .set_synced_state(&ck.id, ck.master_epoch, seq)
                    .map_err(SlaveError::index)?;
            }
        }
        Ok(())
    }

    pub(super) fn root_report(
        &self,
        checkout_id: &str,
        ck: &CheckoutId,
        path: &CanonicalPath,
        seq: u64,
    ) -> Result<ProtocolMessage, SlaveError> {
        let conflicts = self.checkouts.get(checkout_id).map_or(0, |c| c.conflict_count);
        Ok(ProtocolMessage::RootReport {
            root: index::subtree_root(&self.store, ck, path).map_err(SlaveError::index)?,
            path: path.clone(),
            checkout_id: checkout_id.into(),
            seq,
            conflicts,
        })
    }

    pub(super) fn on_root_ack(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        matched: bool,
        seq: u64,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let ck = self
            .checkouts
            .get_mut(checkout_id)
            .ok_or_else(|| SlaveError::UnknownCheckout(checkout_id.into()))?;
        if path != ck.central {
            return Ok(Vec::new());
        }
        ck.known_master_seq = ck.known_master_seq.max(seq);
        if !ck.plan_gate.is_live() || seq < ck.synced_seq {
            return Ok(Vec::new());
        }
        if seq > ck.synced_seq || matched {
            if matched && seq == ck.synced_seq {
                ck.verify.clear_pending();
            }
            return Ok(self.maybe_request_changes(checkout_id, false).into_iter().collect());
        }

        // Genuine mismatch at seq == synced_seq: wait if local/transfer work is in flight,
        // otherwise trigger a full feed re-snapshot from seq = 0 (at most once per seq).
        if self.is_checkout_busy(checkout_id) {
            self.checkouts.get_mut(checkout_id).unwrap().verify.request();
            return Ok(Vec::new());
        }
        let ck = self.checkouts.get(checkout_id).unwrap();
        if ck.is_catching_up() || ck.verify.snapshotted_at() == Some(seq) {
            return Ok(Vec::new());
        }
        Ok(self.start_snapshot(checkout_id, seq, false).into_iter().collect())
    }

    pub fn is_checkout_busy(&self, checkout_id: &str) -> bool {
        self.checkouts.get(checkout_id).is_some_and(Checkout::is_active)
            || self.is_rescanning(checkout_id)
            || self.pending_downloads.values().any(|dl| dl.waiters.iter().any(|w| w.checkout_id == checkout_id))
            || self.pending_uploads.values().any(|ups| ups.iter().any(|u| u.checkout_id == checkout_id))
            || self.pending_hash.iter().any(|n| matches!(&n.key, HashKey::Checkout { id, .. } if id == checkout_id))
    }

    pub(super) fn maybe_emit_root_report(
        &mut self,
        checkout_id: &str,
        out: &mut Vec<ProtocolMessage>,
    ) -> Result<(), SlaveError> {
        let Some(ck) = self.checkouts.get(checkout_id) else {
            return Ok(());
        };
        if !matches!(ck.verify, Verify::Pending(_))
            || ck.is_catching_up()
            || ck.known_master_seq > ck.synced_seq
            || self.is_checkout_busy(checkout_id)
        {
            return Ok(());
        }
        let (ck_id, central, seq) = (ck.id.clone(), ck.central.clone(), ck.synced_seq);
        let report = self.root_report(checkout_id, &ck_id, &central, seq)?;
        self.checkouts.get_mut(checkout_id).unwrap().verify.clear_pending();
        if !out
            .iter()
            .any(|m| matches!(m, ProtocolMessage::RootReport { checkout_id: id, .. } if id == checkout_id))
        {
            out.push(report);
        }
        Ok(())
    }

    /// Apply a batch of `(ChangeEntry, Option<LastSyncedRow>)` through the single
    /// unified entry decision rule (used identically for incremental catch-up and
    /// re-snapshot).
    fn apply_change_batch(
        &mut self,
        checkout_id: &str,
        mut entries: Vec<(ChangeEntry, Option<LastSyncedRow>)>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let (ck_id, central) = self.checkout_id_central(checkout_id)?;
        let ignores = self.checkout(checkout_id)?.observer.ignores_handle();
        let (mut adopt, mut renames) = (Vec::new(), LocalRenameCtx::default());
        {
            let ig = ignores.read().expect("ignores");
            for (e, ls) in &mut entries {
                match &e.kind {
                    ChangeKind::Present(m)
                        if !is_reserved(&central, &e.path) && !ig.is_ignored(&e.path, m.is_dir()) && e.seq > 0 =>
                    {
                        if let Some(r) = ls.as_mut().filter(|r| r.base_seq.is_none() && r.node == file_node(m)) {
                            (r.base_seq, r.content_hash, r.meta) = (Some(e.seq), Some(m.content_hash()), Some(m.clone()));
                            adopt.push((&e.path, r.clone()));
                        }
                    }
                    ChangeKind::Deleted if !ig.is_ignored(&e.path, false) => {
                        if let Some(h) = ls.as_ref().and_then(|r| {
                            r.meta.as_ref().is_none_or(FileMetadata::is_file)
                                .then(|| r.content_hash.filter(|h| *h != ContentHash::ZERO)).flatten()
                        }) {
                            renames.pending_deletes.entry(h).or_default().push(e.path.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
        if !adopt.is_empty() {
            self.store.write_batch(|b| {
                for (p, r) in &adopt { b.put_last_synced_row(&ck_id, p, r)?; }
                Ok(())
            }).map_err(SlaveError::index)?;
        }
        entries.sort_by_key(|(e, _)| match &e.kind {
            ChangeKind::Present(m) if m.is_dir() => (0u8, e.path.depth(), e.seq),
            ChangeKind::Present(_) => (1u8, e.path.depth(), e.seq),
            ChangeKind::Deleted | ChangeKind::Untracked => (2u8, usize::MAX - e.path.depth(), e.seq),
        });
        let mut out = Vec::new();
        for (entry, last_synced) in entries {
            let needed = match &entry.kind { ChangeKind::Present(m) => m.size(), _ => 0 };
            match self.apply_feed_entry(checkout_id, &central, entry, last_synced, &mut renames, &mut out) {
                Ok(()) => {}
                Err(SlaveError::NoSpace { dir }) => {
                    self.enter_disk_full(checkout_id, dir, needed);
                    return Ok(Vec::new());
                }
                Err(err) => return Err(err),
            }
        }
        Ok(out)
    }

    fn apply_feed_entry(
        &mut self,
        checkout_id: &str,
        central: &CanonicalPath,
        entry: ChangeEntry,
        last_synced: Option<LastSyncedRow>,
        renames: &mut LocalRenameCtx,
        out: &mut Vec<ProtocolMessage>,
    ) -> Result<(), SlaveError> {
        if is_reserved(central, &entry.path) {
            return Ok(());
        }
        match entry.kind {
            ChangeKind::Untracked => {
                self.untrack_path_local(checkout_id, &entry.path)?;
                out.extend(self.advance_cycles_to_pending()?);
            }
            ChangeKind::Present(meta) => {
                if self.checkout(checkout_id)?.is_ignored(&entry.path, meta.is_dir()) {
                    if last_synced.is_some() || self.meta(checkout_id, &entry.path)?.is_some() { self.untrack_path_local(checkout_id, &entry.path)?; }
                    return Ok(());
                }
                if entry.seq > 0
                    && last_synced.as_ref().and_then(|r| r.base_seq) == Some(entry.seq)
                {
                    let row = last_synced.as_ref().unwrap();
                    match self.inspect_path_fast(checkout_id, &entry.path)? {
                        None => {
                            if entry.path != *central {
                                self.mark_dirty(checkout_id, entry.path, DirtyMode::CHANGED);
                            }
                        }
                        Some(live_meta) if file_node(&live_meta) == row.node => {
                            if self.meta(checkout_id, &entry.path)?.as_ref() != Some(&meta) {
                                let ck = self.checkout(checkout_id)?.id.clone();
                                self.index_ancestors(checkout_id, &entry.path, index::LastSynced::Keep)?;
                                self.write_index(&ck, &entry.path, Some(&meta), index::LastSynced::Keep)?;
                            }
                        }
                        Some(live_meta) => {
                            let mode = if live_meta.is_dir() {
                                DirtyMode::SINGLE_ENTRY
                            } else {
                                DirtyMode::CHANGED
                            };
                            self.mark_dirty(checkout_id, entry.path, mode);
                        }
                    }
                    return Ok(());
                }
                out.extend(self.apply_remote_present(
                    checkout_id, entry.path, meta, entry.seq, last_synced, Some(renames),
                )?);
            }
            ChangeKind::Deleted => {
                let was_dir = last_synced.as_ref().and_then(|r| r.meta.as_ref()).is_some_and(FileMetadata::is_dir)
                    || self.meta(checkout_id, &entry.path)?.is_some_and(|m| m.is_dir());
                if self.checkout(checkout_id)?.is_ignored(&entry.path, was_dir) {
                    if last_synced.is_some() || self.meta(checkout_id, &entry.path)?.is_some() { self.untrack_path_local(checkout_id, &entry.path)?; }
                    return Ok(());
                }
                if renames.consumed_deletes.contains(&entry.path) {
                    self.clear_pending_under(checkout_id, &entry.path);
                    self.clear_dirty_for_path(checkout_id, &entry.path, false);
                    self.purge_deleted_index(checkout_id, &entry.path, true)?;
                } else if last_synced.is_some() || entry.path == *central {
                    let agreed = last_synced.and_then(|r| r.content_hash);
                    let stash = self.checkouts.get(checkout_id).is_some_and(Checkout::is_catching_up);
                    self.remove_path_for_sync(checkout_id, &entry.path, SidecarPolicy::IfChangedFrom(agreed), stash)?;
                } else {
                    return Ok(());
                }
                out.extend(self.advance_cycles_to_pending()?);
            }
        }
        Ok(())
    }

    fn inspect_path_fast(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, SlaveError> {
        if self.detect_on_disk_case_collision(checkout_id, path)?.is_some() {
            return Ok(None);
        }
        let Some(host) = self.resolve_present_host(checkout_id, path)? else {
            return Ok(None);
        };
        let prev = self.meta_row(checkout_id, path)?;
        match meta::inspect_stat(
            &host,
            prev.as_ref().map(|r| &r.meta),
            prev.as_ref().and_then(crate::storage::MetaRow::stat_pair),
        )
        .map_err(SlaveError::io(&host))?
        {
            InspectedStat::Absent | InspectedStat::Skipped => Ok(None),
            InspectedStat::Ready(meta, _) => Ok(Some(meta)),
            InspectedStat::NeedHash { .. } => match self.observe_live(checkout_id, path)? {
                Observation::Absent => Ok(None),
                Observation::Unreadable => Err(self.unreadable_err(checkout_id, path)?),
                Observation::Present(v) => Ok(Some(v.as_meta().clone())),
            },
        }
    }

    pub(super) fn apply_incremental_page(
        &mut self,
        checkout_id: &str,
        entries: Vec<ChangeEntry>,
        next_seq: u64,
        finish_rescan: Option<bool>,
        mut out: Vec<ProtocolMessage>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let ck_id = self.checkout(checkout_id)?.id.clone();
        let batch = {
            let read_txn = self.store.begin_read().map_err(SlaveError::index)?;
            let mut batch = Vec::with_capacity(entries.len());
            for entry in entries {
                let ls = read_txn
                    .get_last_synced_row(&ck_id, &entry.path)
                    .map_err(SlaveError::index)?;
                batch.push((entry, ls));
            }
            batch
        };
        let batch_out = self.apply_change_batch(checkout_id, batch)?;
        if self.checkouts.get(checkout_id).is_some_and(|ck| ck.disk_full.is_some()) {
            return Ok(Vec::new());
        }
        out.extend(batch_out);
        self.settle_synced_seq(checkout_id, next_seq)?;
        if let Some(rescan) = finish_rescan {
            self.finish_catchup(checkout_id, rescan, &mut out)?;
        }
        Ok(out)
    }

    pub(super) fn apply_snapshot_page(
        &mut self,
        checkout_id: &str,
        mut entries: Vec<ChangeEntry>,
        prev_cursor: Option<CanonicalPath>,
        next_after_path: Option<CanonicalPath>,
        master_seq: u64,
        mut out: Vec<ProtocolMessage>,
    ) -> Result<Vec<ProtocolMessage>, SlaveError> {
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let (ck_id, central) = self.checkout_id_central(checkout_id)?;
        let ls_rows = self
            .store
            .begin_read()
            .map_err(SlaveError::index)?
            .range_last_synced_window(
                &ck_id,
                &central,
                prev_cursor.as_ref(),
                next_after_path.as_ref(),
            )
            .map_err(SlaveError::index)?;

        let mut e_iter = entries.into_iter().peekable();
        let mut l_iter = ls_rows.into_iter().peekable();
        let mut batch = Vec::new();
        loop {
            let ord = match (e_iter.peek(), l_iter.peek()) {
                (Some(e), Some((lp, _))) => e.path.cmp(lp),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            match ord {
                Ordering::Less => batch.push((e_iter.next().unwrap(), None)),
                Ordering::Equal => {
                    batch.push((e_iter.next().unwrap(), Some(l_iter.next().unwrap().1)));
                }
                Ordering::Greater => {
                    let (path, row) = l_iter.next().unwrap();
                    let was_dir = row.meta.as_ref().is_some_and(FileMetadata::is_dir);
                    let kind = if self.checkout(checkout_id)?.is_ignored(&path, was_dir) { ChangeKind::Untracked } else { ChangeKind::Deleted };
                    batch.push((ChangeEntry { path, seq: 0, kind }, Some(row)));
                }
            }
        }

        let batch_out = self.apply_change_batch(checkout_id, batch)?;
        if self.checkouts.get(checkout_id).is_some_and(|ck| ck.disk_full.is_some()) {
            return Ok(Vec::new());
        }
        out.extend(batch_out);

        if next_after_path.is_none() {
            let (start_seq, rescan) = match self
                .checkouts
                .get_mut(checkout_id)
                .map(|ck| std::mem::take(&mut ck.catchup))
            {
                Some(Catchup::Snapshot { start_seq, rescan, .. }) => {
                    (start_seq.unwrap_or(master_seq), rescan)
                }
                _ => (master_seq, false),
            };

            // Any remaining local META entry with no LAST_SYNCED row is genuinely new.
            let mut new_local = Vec::new();
            let ignores = self.checkout(checkout_id)?.observer.ignores_handle();
            let ig = ignores.read().expect("ignores");
            self.store
                .begin_read()
                .map_err(SlaveError::index)?
                .visit_unsynced_meta(&ck_id, &central, |path, meta| {
                    if path != central && !is_reserved(&central, &path) && !ig.is_ignored(&path, meta.is_dir()) {
                        new_local.push((path, meta.is_dir()));
                    }
                    Ok(())
                })
                .map_err(SlaveError::index)?;
            drop(ig);
            for (path, is_dir) in new_local {
                if !self.has_structural_cover(checkout_id, &path)
                    && !self.is_path_busy(checkout_id, &path, false)
                {
                    let mode = if is_dir { DirtyMode::SINGLE_ENTRY } else { DirtyMode::CHANGED };
                    self.mark_dirty(checkout_id, path, mode);
                }
            }

            self.settle_synced_seq(checkout_id, start_seq)?;
            if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                ck.verify = Verify::Pending(Some(start_seq));
            }
            self.finish_catchup(checkout_id, rescan, &mut out)?;
        }
        Ok(out)
    }

    fn finish_catchup(
        &mut self,
        checkout_id: &str,
        rescan: bool,
        out: &mut Vec<ProtocolMessage>,
    ) -> Result<(), SlaveError> {
        if let Some(req) = self.maybe_request_changes(checkout_id, rescan) {
            out.push(req);
            return Ok(());
        }
        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            ck.reclaim_catchup_trash();
            ck.last_catchup_at = Some(crate::storage::now_wall_secs());
            ck.catchup_completions = ck.catchup_completions.wrapping_add(1);
        }
        if rescan {
            self.start_rescan(checkout_id)?;
            let plan = self.step_crawl(STEP_BUDGET)?;
            self.pending_hash.extend(plan.hash);
            out.extend(plan.send);
        }
        out.extend(self.advance_cycles_to_pending()?);
        self.maybe_emit_root_report(checkout_id, out)
    }

    pub(super) fn start_rescan(&mut self, checkout_id: &str) -> Result<(), SlaveError> {
        let ck = self
            .checkouts
            .get_mut(checkout_id)
            .ok_or_else(|| SlaveError::UnknownCheckout(checkout_id.into()))?;
        if ck.observer.is_rescanning() {
            return Ok(());
        }
        ck.observer.start_rescan(&self.store)?;
        self.rescan_queue.push_back(checkout_id.into());
        Ok(())
    }

    pub(super) fn step_crawl(&mut self, budget: usize) -> Result<HashPlan, SlaveError> {
        let Some(front_id) = self.front_rescan_id().map(str::to_owned) else {
            return Ok(HashPlan::default());
        };
        let Some(ck) = self.checkouts.get_mut(&front_id) else {
            self.rescan_queue.pop_front();
            return Ok(HashPlan::default());
        };
        let res = ck.observer.step_rescan(&self.store, budget);
        self.finish_rescan_step(&front_id, res)
    }

    fn finish_rescan_step(
        &mut self,
        front_id: &str,
        res: Result<(Vec<LocalObservation>, Vec<HashNeed>), crate::observe::ObserveError>,
    ) -> Result<HashPlan, SlaveError> {
        let (observations, needs) = match res {
            Ok(pair) => pair,
            Err(err) => {
                self.abort_rescan(front_id);
                return Err(err.into());
            }
        };
        let mut plan = match self.absorb_rescan_batch(front_id, observations, needs) {
            Ok(plan) => plan,
            Err(err) => {
                self.abort_rescan(front_id);
                return Err(err);
            }
        };
        if self.checkouts.get(front_id).is_some_and(|ck| ck.observer.rescan_ready_to_finish()) {
            self.rescan_queue.pop_front();
            plan.send.extend(self.commit_rescan(front_id)?);
            self.status.rescan(None);
        }
        Ok(plan)
    }

    fn absorb_rescan_batch(
        &mut self,
        checkout_id: &str,
        observations: Vec<LocalObservation>,
        needs: Vec<HashNeed>,
    ) -> Result<HashPlan, SlaveError> {
        let mut plan = HashPlan::default();
        let mut staged = Vec::new();
        let mut meta_only = Vec::new();
        for obs in observations {
            let ObservationOutcome::Present {
                meta,
                stat,
                renamed_from,
            } = obs.outcome
            else {
                continue;
            };
            let source_busy = renamed_from
                .as_ref()
                .is_some_and(|from| self.is_path_busy(checkout_id, from, false));
            if self.has_structural_cover(checkout_id, &obs.path) || source_busy {
                self.mark_dirty(checkout_id, obs.path.clone(), DirtyMode::CHANGED);
                if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                    ck.observer.unsee_rescan(&obs.path, renamed_from.as_ref());
                }
                continue;
            }
            if let Some(mut row) = self.stage_announce(checkout_id, obs.path.clone(), meta.clone())? {
                row.stat = Some(stat);
                if let Some(from) = renamed_from {
                    match self.last_synced_row(checkout_id, &from)? {
                        Some(ls)
                            if ls.base_seq.is_some()
                                && ls.content_hash == Some(meta.content_hash()) =>
                        {
                            row.paired_delete = Some((from, ls.base_seq.unwrap(), ls.meta));
                        }
                        _ => row.drop_unsynced_source = Some(from),
                    }
                }
                staged.push(row);
            } else if self.meta(checkout_id, &obs.path)?.as_ref() != Some(&meta) {
                meta_only.push((obs.path, meta, stat));
            }
        }
        self.write_meta_only(checkout_id, meta_only)?;
        if self.checkouts.get(checkout_id).is_some_and(|ck| ck.central_disk_full.is_some()) {
            for row in staged { self.mark_dirty(checkout_id, row.path, DirtyMode::CHANGED); }
        } else {
            plan.send.extend(self.commit_staged(staged)?);
        }
        for need in needs {
            let path = need.key.path();
            let busy = self
                .checkouts
                .get(checkout_id)
                .is_some_and(|ck| ck.cycle.has_structural_cover(path) || ck.cycle.is_busy(path, true));
            if busy {
                let p = path.clone();
                if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                    ck.observer.cancel_hash(&p);
                }
                self.mark_dirty(checkout_id, p, DirtyMode::CHANGED);
            } else {
                plan.hash.push(need);
            }
        }
        Ok(plan)
    }

    fn commit_rescan(&mut self, checkout_id: &str) -> Result<Vec<ProtocolMessage>, SlaveError> {
        let tail = self
            .checkouts
            .get_mut(checkout_id)
            .expect("checkout exists")
            .observer
            .finish_rescan(&self.store)?;
        let ck_id = self.checkout(checkout_id)?.id.clone();
        let mut updates: Vec<(CanonicalPath, Option<FileMetadata>, Option<StatFingerprint>)> =
            Vec::new();
        let mut absents = Vec::new();
        for obs in tail {
            if self.has_structural_cover(checkout_id, &obs.path) {
                continue;
            }
            match obs.outcome {
                ObservationOutcome::Present { meta, stat, .. } => {
                    updates.push((obs.path, Some(meta), Some(stat)));
                }
                ObservationOutcome::Absent => {
                    absents.push(obs.path.clone());
                    updates.push((obs.path, None, None));
                }
                ObservationOutcome::Unreadable => {}
            }
        }
        if !updates.is_empty() {
            let stats: HashMap<&CanonicalPath, StatFingerprint> = updates
                .iter()
                .filter_map(|(p, _, fp)| fp.map(|fp| (p, fp)))
                .collect();
            let changes: Vec<index::LeafChange<'_>> = updates
                .iter()
                .map(|(path, meta, _)| index::LeafChange {
                    path,
                    meta: meta.as_ref(),
                    last_synced: index::LastSynced::Keep,
                })
                .collect();
            self.write_indexes_with_stats(&ck_id, changes, |p| stats.get(p).copied())?;
        }
        let mut out = Vec::new();
        if self.subscribed && self.checkouts.get(checkout_id).is_some_and(|ck| !ck.is_catching_up()) {
            for path in absents {
                if self.last_synced_row(checkout_id, &path)?.is_some() { self.mark_dirty(checkout_id, path, DirtyMode::CHANGED); }
            }
            out.extend(self.advance_cycles_to_pending()?);
        }
        let (central, seq) = {
            let ck = self.checkouts.get_mut(checkout_id).unwrap();
            let (conflicts, recent) = super::scan_conflicts_dir(&ck.local);
            if conflicts != ck.conflict_count {
                (ck.conflict_count, ck.recent_conflicts) = (conflicts, recent);
            }
            if ck.disk_full.is_some() || ck.is_catching_up() || ck.known_master_seq > ck.synced_seq {
                ck.verify = Verify::Pending(None);
                return Ok(out);
            }
            ck.verify = match ck.verify {
                Verify::Pending(_) => Verify::Pending(None),
                Verify::Idle | Verify::Snapshotted(_) => Verify::Idle,
            };
            (ck.central.clone(), ck.synced_seq)
        };
        out.push(self.root_report(checkout_id, &ck_id, &central, seq)?);
        Ok(out)
    }
}
