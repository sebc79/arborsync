use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::crawl::{RescanStat, RescanStated, RescanWalk, STEP_BUDGET, WalkError, Walked};
use crate::hashing::{HashKey, HashPlan};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata, Inspected, Observation};
use crate::path::{CanonicalPath, HostPath};
use crate::protocol::{CHANGES_PAGE_MAX_BYTES, ChangeEntry, ChangeKind, ProtocolMessage};
use crate::storage::{CheckoutId, LastSyncedRow};

use super::cycle::DirtyMode;
use super::{
    PlanGate, Reply, SidecarPolicy, Slave, SlaveError, SlaveStep, SnapshotState, is_reserved,
};

pub(super) fn get_changes_msg(
    checkout_id: &str,
    since_seq: u64,
    after_path: Option<CanonicalPath>,
) -> ProtocolMessage {
    ProtocolMessage::GetChanges {
        checkout_id: checkout_id.into(),
        since_seq,
        after_path,
        max_bytes: CHANGES_PAGE_MAX_BYTES,
    }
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
                ck.changes_in_flight = false;
                ck.snapshot = None;
                ck.pending_root_report = false;
                ck.rescan_after_catchup = false;
                ck.last_snapshot_seq = None;
                (ck.id.clone(), ck.synced_seq)
            };
            let gate = if self.safe_mode {
                Some(PlanGate::Previewing {
                    collected: Vec::new(),
                })
            } else {
                self.store
                    .saved_plan(&ck_id)
                    .map_err(SlaveError::index)?
                    .map(|saved| PlanGate::VerifyingSaved {
                        saved,
                        collected: Vec::new(),
                    })
            };
            if let Some(gate) = gate {
                self.checkouts.get_mut(id).unwrap().plan_gate = gate;
                if master_seq > synced_seq {
                    out.extend(self.request_plan_changes(id, synced_seq, master_seq));
                } else if let SlaveStep::Reply(Reply::Send(msgs)) =
                    self.finish_plan_gate(id, synced_seq, master_seq)?
                {
                    out.extend(msgs);
                }
                continue;
            }
            live_ids.push(id.clone());
        }

        for id in &live_ids {
            if let Some(req) = self.maybe_request_changes(id) {
                out.push(req);
                self.checkouts.get_mut(id).unwrap().rescan_after_catchup = true;
            } else {
                self.start_rescan(id)?;
            }
        }
        let plan = self.step_crawl(STEP_BUDGET)?;
        self.pending_hash.extend(plan.hash);
        for id in &live_ids {
            if self.crawl.rescanning(id) {
                let ck = self.checkouts.get(id).unwrap();
                if !ck.is_catching_up() {
                    out.push(self.root_report(id, &ck.id, &ck.central, ck.synced_seq)?);
                }
            }
        }
        out.extend(plan.send);
        Ok(Reply::Send(out))
    }

    fn request_plan_changes(
        &mut self,
        checkout_id: &str,
        synced_seq: u64,
        master_seq: u64,
    ) -> Option<ProtocolMessage> {
        self.pull_changes(checkout_id, synced_seq, master_seq)
    }

    fn pull_changes(
        &mut self,
        checkout_id: &str,
        synced_seq: u64,
        target_seq: u64,
    ) -> Option<ProtocolMessage> {
        if synced_seq == 0 {
            return self.start_snapshot(checkout_id, target_seq);
        }
        self.checkouts.get_mut(checkout_id)?.changes_in_flight = true;
        Some(get_changes_msg(checkout_id, synced_seq, None))
    }

    pub(super) fn start_snapshot(
        &mut self,
        checkout_id: &str,
        target_seq: u64,
    ) -> Option<ProtocolMessage> {
        let ck = self.checkouts.get_mut(checkout_id)?;
        ck.known_master_seq = ck.known_master_seq.max(target_seq);
        ck.snapshot = Some(SnapshotState::default());
        ck.changes_in_flight = true;
        Some(get_changes_msg(checkout_id, 0, None))
    }

    pub(super) fn maybe_request_changes(&mut self, checkout_id: &str) -> Option<ProtocolMessage> {
        let (synced_seq, target_seq) = {
            let ck = self.checkouts.get(checkout_id)?;
            if ck.is_catching_up() || ck.known_master_seq <= ck.synced_seq {
                return None;
            }
            (ck.synced_seq, ck.known_master_seq)
        };
        self.pull_changes(checkout_id, synced_seq, target_seq)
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
    ) -> Result<Reply, SlaveError> {
        let central = self.checkout(checkout_id)?.central.clone();
        if path != central {
            return Ok(Reply::Send(Vec::new()));
        }
        let synced_seq = {
            let ck = self.checkouts.get_mut(checkout_id).unwrap();
            ck.known_master_seq = ck.known_master_seq.max(seq);
            if !ck.plan_gate.is_live() {
                return Ok(Reply::Send(Vec::new()));
            }
            ck.synced_seq
        };

        // Master is ahead of our synced_seq: pull incrementally through the feed.
        if seq > synced_seq {
            return Ok(Reply::Send(
                self.maybe_request_changes(checkout_id).into_iter().collect(),
            ));
        }
        // Converged at current seq, or stale RootAck from an older seq.
        if seq < synced_seq {
            return Ok(Reply::Send(Vec::new()));
        }
        if matched {
            self.checkouts.get_mut(checkout_id).unwrap().pending_root_report = false;
            return Ok(Reply::Send(
                self.maybe_request_changes(checkout_id).into_iter().collect(),
            ));
        }

        // Genuine mismatch at seq == synced_seq: wait if local/transfer work is in flight,
        // otherwise trigger a full feed re-snapshot from seq = 0 (at most once per seq).
        if self.is_checkout_busy(checkout_id) {
            self.checkouts.get_mut(checkout_id).unwrap().pending_root_report = true;
            return Ok(Reply::Send(Vec::new()));
        }
        let skip = self.checkouts.get(checkout_id).is_some_and(|ck| {
            ck.last_snapshot_seq == Some(seq) || ck.snapshot.is_some() || ck.changes_in_flight
        });
        if skip {
            return Ok(Reply::Send(Vec::new()));
        }
        Ok(Reply::Send(
            self.start_snapshot(checkout_id, seq).into_iter().collect(),
        ))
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
        if !ck.pending_root_report
            || ck.is_catching_up()
            || ck.known_master_seq > ck.synced_seq
            || self.is_checkout_busy(checkout_id)
        {
            return Ok(());
        }
        let (ck_id, central, seq) = (ck.id.clone(), ck.central.clone(), ck.synced_seq);
        let report = self.root_report(checkout_id, &ck_id, &central, seq)?;
        self.checkouts.get_mut(checkout_id).unwrap().pending_root_report = false;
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
    ) -> Result<Result<Vec<ProtocolMessage>, String>, SlaveError> {
        entries.sort_by_key(|(e, _)| match &e.kind {
            ChangeKind::Present(m) if m.is_dir() => (0u8, e.path.depth(), e.seq),
            ChangeKind::Present(_) => (1u8, e.path.depth(), e.seq),
            ChangeKind::Deleted => (2u8, usize::MAX - e.path.depth(), e.seq),
        });
        let central = self.checkout(checkout_id)?.central.clone();
        let mut out = Vec::new();
        for (entry, last_synced) in entries {
            if let Err(reason) =
                self.apply_feed_entry(checkout_id, &central, entry, last_synced, &mut out)?
            {
                return Ok(Err(reason));
            }
        }
        Ok(Ok(out))
    }

    fn apply_feed_entry(
        &mut self,
        checkout_id: &str,
        central: &CanonicalPath,
        entry: ChangeEntry,
        last_synced: Option<LastSyncedRow>,
        out: &mut Vec<ProtocolMessage>,
    ) -> Result<Result<(), String>, SlaveError> {
        if is_reserved(central, &entry.path) {
            return Ok(Ok(()));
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
                                self.index_ancestors(
                                    checkout_id,
                                    &entry.path,
                                    index::LastSynced::Keep,
                                )?;
                                self.write_index(
                                    &ck,
                                    &entry.path,
                                    Some(&meta),
                                    index::LastSynced::Keep,
                                )?;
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
                    return Ok(Ok(()));
                }
                match self.apply_remote_present(
                    checkout_id,
                    entry.path,
                    meta,
                    entry.seq,
                    last_synced,
                )? {
                    SlaveStep::Reply(Reply::Send(msgs)) => out.extend(msgs),
                    SlaveStep::Reply(Reply::Hangup { reason }) => return Ok(Err(reason)),
                    SlaveStep::Reply(Reply::Bulk(_)) | SlaveStep::FulfillBulk { .. } => {}
                }
            }
            ChangeKind::Deleted => {
                if last_synced.is_none() && entry.path != *central {
                    return Ok(Ok(()));
                }
                let agreed = last_synced.and_then(|r| r.content_hash);
                self.remove_path_with_policy(
                    checkout_id,
                    &entry.path,
                    SidecarPolicy::IfChangedFrom(agreed),
                )?;
                out.extend(self.advance_cycles_to_pending()?);
            }
        }
        Ok(Ok(()))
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
        mut out: Vec<ProtocolMessage>,
    ) -> Result<SlaveStep, SlaveError> {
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
        match self.apply_change_batch(checkout_id, batch)? {
            Ok(msgs) => out.extend(msgs),
            Err(reason) => return Ok(SlaveStep::Reply(Reply::Hangup { reason })),
        }
        self.advance_synced_seq(checkout_id, next_seq)?;
        if !self
            .checkouts
            .get(checkout_id)
            .is_some_and(|ck| ck.changes_in_flight)
        {
            self.finish_catchup_step(checkout_id, &mut out)?;
        }
        Ok(SlaveStep::Reply(Reply::Send(out)))
    }

    pub(super) fn apply_snapshot_page(
        &mut self,
        checkout_id: &str,
        mut entries: Vec<ChangeEntry>,
        next_after_path: Option<CanonicalPath>,
        master_seq: u64,
        mut out: Vec<ProtocolMessage>,
    ) -> Result<SlaveStep, SlaveError> {
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let (ck_id, central) = self.checkout_id_central(checkout_id)?;
        let merge_cursor = self
            .checkouts
            .get(checkout_id)
            .and_then(|ck| ck.snapshot.as_ref())
            .and_then(|s| s.merge_cursor.clone());
        let ls_rows = self
            .store
            .begin_read()
            .map_err(SlaveError::index)?
            .range_last_synced_window(
                &ck_id,
                &central,
                merge_cursor.as_ref(),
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
                        ChangeEntry {
                            path,
                            seq: 0,
                            kind: ChangeKind::Deleted,
                        },
                        Some(row),
                    ));
                }
            }
        }
        if let Some(snap) = self
            .checkouts
            .get_mut(checkout_id)
            .and_then(|ck| ck.snapshot.as_mut())
        {
            snap.merge_cursor = next_after_path.clone();
        }

        match self.apply_change_batch(checkout_id, batch)? {
            Ok(msgs) => out.extend(msgs),
            Err(reason) => return Ok(SlaveStep::Reply(Reply::Hangup { reason })),
        }

        if next_after_path.is_none() {
            let start_seq = self
                .checkouts
                .get_mut(checkout_id)
                .and_then(|ck| ck.snapshot.take())
                .and_then(|s| s.start_seq)
                .unwrap_or(master_seq);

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
                    let mode = if is_dir {
                        DirtyMode::SINGLE_ENTRY
                    } else {
                        DirtyMode::CHANGED
                    };
                    self.mark_dirty(checkout_id, path, mode);
                }
            }

            self.advance_synced_seq(checkout_id, start_seq)?;
            if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                ck.last_snapshot_seq = Some(start_seq);
                ck.pending_root_report = true;
            }
            self.finish_catchup_step(checkout_id, &mut out)?;
        }
        Ok(SlaveStep::Reply(Reply::Send(out)))
    }

    fn finish_catchup_step(
        &mut self,
        checkout_id: &str,
        out: &mut Vec<ProtocolMessage>,
    ) -> Result<(), SlaveError> {
        if let Some(req) = self.maybe_request_changes(checkout_id) {
            out.push(req);
            return Ok(());
        }
        let run_rescan = self
            .checkouts
            .get_mut(checkout_id)
            .is_some_and(|ck| std::mem::take(&mut ck.rescan_after_catchup));
        if run_rescan {
            self.start_rescan(checkout_id)?;
            let plan = self.step_crawl(STEP_BUDGET)?;
            self.pending_hash.extend(plan.hash);
            out.extend(plan.send);
        }
        out.extend(self.advance_cycles_to_pending()?);
        self.maybe_emit_root_report(checkout_id, out)?;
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
            ck.last_snapshot_seq = None;
            if ck.is_catching_up() || ck.known_master_seq > ck.synced_seq {
                ck.pending_root_report = true;
                return Ok(Vec::new());
            }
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
