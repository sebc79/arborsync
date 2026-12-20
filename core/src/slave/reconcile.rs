use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use crate::crawl::{RescanEntry, RescanStat, RescanStated, RescanWalk, STEP_BUDGET, WalkError, Walked};
use crate::hash::ContentHash;
use crate::hashing::{HashKey, HashPlan};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata, Inspected, Observation, StatFingerprint};
use crate::path::{CanonicalPath, HostPath};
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
    pub fn crawl_pending(&self) -> bool {
        self.crawl.pending()
    }

    pub fn should_step_crawl(&self) -> bool {
        self.crawl.runnable()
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

    pub(super) fn on_subscribe_ack(&mut self, master_seq: u64) -> Result<Vec<ProtocolMessage>, SlaveError> {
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
                ck.reset_catchup();
                (ck.id.clone(), ck.synced_seq)
            };
            let gate = if self.safe_mode {
                Some(PlanGate::Previewing { collected: Vec::new() })
            } else {
                self.store
                    .saved_plan(&ck_id)
                    .map_err(SlaveError::index)?
                    .map(|saved| PlanGate::VerifyingSaved { saved, collected: Vec::new() })
            };
            if let Some(gate) = gate {
                self.checkouts.get_mut(id).unwrap().plan_gate = gate;
                if master_seq > synced_seq {
                    out.extend(self.pull_changes(id, false));
                } else {
                    out.extend(self.finish_plan_gate(id, synced_seq, master_seq)?);
                }
                continue;
            }
            live_ids.push(id.clone());
        }

        for id in &live_ids {
            if let Some(req) = self.maybe_request_changes(id, true) {
                out.push(req);
            } else {
                self.start_rescan(id)?;
            }
        }
        let plan = self.step_crawl(STEP_BUDGET)?;
        self.pending_hash.extend(plan.hash);
        for id in &live_ids {
            if let Some(ck) = self
                .checkouts
                .get(id)
                .filter(|ck| self.crawl.rescanning(id) && !ck.is_catching_up())
            {
                out.push(self.root_report(id, &ck.id, &ck.central, ck.synced_seq)?);
            }
        }
        out.extend(plan.send);
        Ok(out)
    }

    fn pull_changes(&mut self, checkout_id: &str, rescan: bool) -> Option<ProtocolMessage> {
        let ck = self.checkouts.get_mut(checkout_id)?;
        ck.catchup = if ck.synced_seq == 0 {
            Catchup::Snapshot { start_seq: None, cursor: None, rescan }
        } else {
            Catchup::Pulling { since: ck.synced_seq, rescan }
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
        ck.known_master_seq = ck.known_master_seq.max(target_seq);
        ck.catchup = Catchup::Snapshot { start_seq: None, cursor: None, rescan };
        ck.catchup.request(checkout_id)
    }

    pub(super) fn maybe_request_changes(
        &mut self,
        checkout_id: &str,
        rescan: bool,
    ) -> Option<ProtocolMessage> {
        let ck = self.checkouts.get(checkout_id)?;
        if ck.is_catching_up() || ck.known_master_seq <= ck.synced_seq {
            return None;
        }
        self.pull_changes(checkout_id, rescan)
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
                    .set_synced_seq(&ck.id, seq)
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

    pub(super) fn is_checkout_busy(&self, checkout_id: &str) -> bool {
        self.checkouts.get(checkout_id).is_some_and(|ck| ck.cycle.is_active())
            || self.crawl.rescanning(checkout_id)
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
        let mut renames = LocalRenameCtx::default();
        for (entry, ls) in &entries {
            if entry.kind == ChangeKind::Deleted {
                if let Some(hash) = ls.as_ref().and_then(|r| {
                    r.meta.as_ref().is_none_or(FileMetadata::is_file)
                        .then(|| r.content_hash.filter(|h| *h != ContentHash::ZERO))
                        .flatten()
                }) {
                    renames.pending_deletes.entry(hash).or_default().push(entry.path.clone());
                }
            }
        }
        entries.sort_by_key(|(e, _)| match &e.kind {
            ChangeKind::Present(m) if m.is_dir() => (0u8, e.path.depth(), e.seq),
            ChangeKind::Present(_) => (1u8, e.path.depth(), e.seq),
            ChangeKind::Deleted => (2u8, usize::MAX - e.path.depth(), e.seq),
        });
        let central = self.checkout(checkout_id)?.central.clone();
        let mut out = Vec::new();
        for (entry, last_synced) in entries {
            self.apply_feed_entry(checkout_id, &central, entry, last_synced, &mut renames, &mut out)?;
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
            ChangeKind::Present(meta) => {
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
        match meta::inspect_for_hash_with_stat(
            &host,
            prev.as_ref().map(|r| &r.meta),
            prev.as_ref().and_then(crate::storage::MetaRow::stat_pair),
        )
        .map_err(SlaveError::io(&host))?
        {
            Inspected::Absent | Inspected::Skipped => Ok(None),
            Inspected::Ready(meta) => Ok(Some(meta)),
            Inspected::NeedHash(_) => match self.observe_live(checkout_id, path)? {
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
        out.extend(self.apply_change_batch(checkout_id, batch)?);
        self.advance_synced_seq(checkout_id, next_seq)?;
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
                    batch.push((
                        ChangeEntry { path, seq: 0, kind: ChangeKind::Deleted },
                        Some(row),
                    ));
                }
            }
        }

        out.extend(self.apply_change_batch(checkout_id, batch)?);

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
            self.store
                .begin_read()
                .map_err(SlaveError::index)?
                .visit_unsynced_meta(&ck_id, &central, |path, meta| {
                    if path != central && !is_reserved(&central, &path) {
                        new_local.push((path, meta.is_dir()));
                    }
                    Ok(())
                })
                .map_err(SlaveError::index)?;
            for (path, is_dir) in new_local {
                if !self.has_structural_cover(checkout_id, &path)
                    && !self.is_path_busy(checkout_id, &path, false)
                {
                    let mode = if is_dir { DirtyMode::SINGLE_ENTRY } else { DirtyMode::CHANGED };
                    self.mark_dirty(checkout_id, path, mode);
                }
            }

            self.advance_synced_seq(checkout_id, start_seq)?;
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
        if self.crawl.rescanning(checkout_id) {
            return Ok(());
        }
        let (ck, local, central) = self.checkout_info(checkout_id)?;
        let previous = self
            .store
            .get_meta(&ck, &central)
            .map_err(SlaveError::index)?;
        let root_host = HostPath::resolve(&local, &CanonicalPath::root()).expect("root resolves");
        let root = meta::collect_for_rescan(&root_host, previous.as_ref())
            .map_err(SlaveError::io(&local))?;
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
        let mut lookup = index::RenameLookup::default();
        let empty_skip = HashSet::new();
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
                    let msgs = self.announce_new_to_index(checkout_id, path.clone(), found.clone())?;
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
                        if need.previous.is_none()
                            && self.try_absorb_renamed(checkout_id, id, path, &need.host, &mut lookup, &empty_skip, &mut plan)?
                        {
                            continue;
                        }
                    }
                    plan.append(self.enqueue_hash(need));
                }
            }
        }
        Ok(plan)
    }

    #[allow(clippy::too_many_arguments)]
    fn try_absorb_renamed(
        &mut self,
        checkout_id: &str,
        id: &str,
        path: &CanonicalPath,
        host: &HostPath,
        lookup: &mut index::RenameLookup,
        skip: &HashSet<CanonicalPath>,
        plan: &mut HashPlan,
    ) -> Result<bool, SlaveError> {
        use std::os::unix::fs::MetadataExt;
        let Ok(md) = std::fs::symlink_metadata(host) else { return Ok(false) };
        if !md.file_type().is_file() {
            return Ok(false);
        }
        let (ck_id, central) = self.checkout_id_central(id)?;
        let Some(index::RenameHit::Moved { from, meta: reused }) = lookup.find(
            &self.store, &ck_id, &central, path, StatFingerprint::from_metadata(&md), md.mode(), skip,
            |p| self.resolve_present_host(id, p).ok().flatten(),
        ) else {
            return Ok(false);
        };
        if self.is_path_busy(id, &from, false) {
            return Ok(false);
        }
        let Some(mut row) = self.stage_announce(id, path.clone(), reused.clone())? else {
            return Ok(false);
        };
        if let Some(ls) = self.last_synced_row(id, &from)? {
            if let Some(seq) = ls.base_seq.filter(|_| ls.content_hash == Some(reused.content_hash())) {
                row.paired_delete = Some((from, seq, ls.meta));
            }
        }
        if let Some(walk) = self.crawl.front_rescan_mut().filter(|w| w.checkout_id == checkout_id) {
            walk.awaiting_hash.remove(path);
            walk.found.insert(path.clone(), RescanEntry { expected: row.dirty.then(|| reused.clone()), meta: reused });
        }
        plan.send.extend(self.commit_staged(vec![row])?);
        Ok(true)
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
            if let Ok(host) = HostPath::resolve_in_checkout(&walk.local, &walk.central, path) {
                if meta::still_present(&host).map_err(SlaveError::io(&host))? {
                    continue;
                }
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
        let (ck_id, central, seq) = {
            let ck = self.checkouts.get_mut(&checkout_id).unwrap();
            let (conflicts, recent) = super::scan_conflicts_dir(&ck.local);
            if conflicts != ck.conflict_count {
                (ck.conflict_count, ck.recent_conflicts) = (conflicts, recent);
            }
            if ck.is_catching_up() || ck.known_master_seq > ck.synced_seq {
                ck.verify = Verify::Pending(None);
                return Ok(Vec::new());
            }
            ck.verify = match ck.verify {
                Verify::Pending(_) => Verify::Pending(None),
                Verify::Idle | Verify::Snapshotted(_) => Verify::Idle,
            };
            (ck.id.clone(), ck.central.clone(), ck.synced_seq)
        };
        Ok(vec![self.root_report(&checkout_id, &ck_id, &central, seq)?])
    }
}

fn into_slave_walk_err(err: WalkError<crate::storage::RedbStoreError>) -> SlaveError {
    match err {
        WalkError::Io { path, source } => SlaveError::Io { path, source },
        WalkError::Index(err) => SlaveError::index(err),
        WalkError::Path(err) => err.into(),
    }
}
