use std::collections::{BTreeMap, HashSet};

use crate::crawl::{RescanStat, RescanStated, RescanWalk, STEP_BUDGET, WalkError, Walked};
use crate::hash::SubtreeRoot;
use crate::hashing::{HashKey, HashPlan};
use crate::index;
use crate::merkle::file_node;
use crate::meta::{self, FileMetadata, Inspected, Observation};
use crate::path::{CanonicalPath, canonical_to_host, strip_central};
use crate::protocol::{ChangeEntry, ChangeKind, ProtocolMessage};
use crate::storage::CheckoutId;

use super::cycle::DirtyMode;
use super::{
    CHANGE_FEED_PAGE_SIZE, PlanGate, Reply, Slave, SlaveError, SlaveStep, SnapshotState,
    is_reserved,
};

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
                ck.snapshot = None;
                ck.pending_root_report = false;
                ck.last_snapshot_seq = None;
                (ck.id.clone(), ck.synced_seq)
            };
            let gate = if self.safe_mode {
                Some(PlanGate::Previewing {
                    collected: Vec::new(),
                    master_seq,
                })
            } else {
                self.store
                    .saved_plan(&ck_id)
                    .map_err(SlaveError::index)?
                    .map(|saved| PlanGate::VerifyingSaved {
                        saved,
                        collected: Vec::new(),
                        master_seq,
                    })
            };
            if let Some(gate) = gate {
                self.checkouts.get_mut(id).unwrap().plan_gate = gate;
                if master_seq > synced_seq {
                    out.push(self.request_plan_changes(id, synced_seq, master_seq));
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
            if let Some(msg) = self.maybe_request_changes(id) {
                out.push(msg);
            }
            self.start_rescan(id)?;
        }
        let plan = self.step_crawl(STEP_BUDGET)?;
        self.pending_hash.extend(plan.hash);
        for id in &live_ids {
            if self.crawl.rescanning(id) {
                let ck = self.checkouts.get(id).unwrap();
                if !ck.changes_in_flight
                    && ck.snapshot.is_none()
                    && ck.known_master_seq <= ck.synced_seq
                {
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
    ) -> ProtocolMessage {
        if synced_seq == 0 {
            self.start_snapshot(checkout_id, master_seq, true)
        } else {
            self.checkouts.get_mut(checkout_id).unwrap().changes_in_flight = true;
            ProtocolMessage::GetChanges {
                checkout_id: checkout_id.into(),
                since_seq: synced_seq,
                limit: CHANGE_FEED_PAGE_SIZE,
            }
        }
    }

    pub(super) fn start_snapshot(
        &mut self,
        checkout_id: &str,
        target_seq: u64,
        safe_only: bool,
    ) -> ProtocolMessage {
        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            ck.known_master_seq = ck.known_master_seq.max(target_seq);
            ck.changes_in_flight = true;
            ck.snapshot = Some(SnapshotState {
                seen: HashSet::new(),
                absent_synced: Vec::new(),
                target_seq: ck.known_master_seq,
                safe_only,
            });
        }
        ProtocolMessage::GetChanges {
            checkout_id: checkout_id.into(),
            since_seq: 0,
            limit: CHANGE_FEED_PAGE_SIZE,
        }
    }

    pub(super) fn maybe_request_changes(&mut self, checkout_id: &str) -> Option<ProtocolMessage> {
        let (start_snap, since_seq, target_seq) = {
            let ck = self.checkouts.get_mut(checkout_id)?;
            if !ck.plan_gate.is_live()
                || ck.changes_in_flight
                || ck.snapshot.is_some()
                || ck.known_master_seq <= ck.synced_seq
            {
                return None;
            }
            if ck.synced_seq == 0 {
                (true, 0, ck.known_master_seq)
            } else {
                ck.changes_in_flight = true;
                (false, ck.synced_seq, ck.known_master_seq)
            }
        };
        if start_snap {
            Some(self.start_snapshot(checkout_id, target_seq, false))
        } else {
            Some(ProtocolMessage::GetChanges {
                checkout_id: checkout_id.into(),
                since_seq,
                limit: CHANGE_FEED_PAGE_SIZE,
            })
        }
    }

    pub(super) fn root_report(
        &self,
        checkout_id: &str,
        ck: &CheckoutId,
        path: &CanonicalPath,
        seq: u64,
    ) -> Result<ProtocolMessage, SlaveError> {
        Ok(ProtocolMessage::RootReport {
            root: index::subtree_root(&self.store, ck, path).map_err(SlaveError::index)?,
            path: path.clone(),
            checkout_id: checkout_id.into(),
            seq,
        })
    }

    pub(super) fn on_root_ack(
        &mut self,
        checkout_id: &str,
        path: CanonicalPath,
        matched: bool,
        _master_root: SubtreeRoot,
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
            let out = self.maybe_request_changes(checkout_id).into_iter().collect();
            return Ok(Reply::Send(out));
        }
        // Converged at current seq, or stale RootAck from an older seq.
        if seq < synced_seq {
            return Ok(Reply::Send(Vec::new()));
        }
        if matched {
            self.checkouts.get_mut(checkout_id).unwrap().pending_root_report = false;
            let out = self.maybe_request_changes(checkout_id).into_iter().collect();
            return Ok(Reply::Send(out));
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
        let msg = self.start_snapshot(checkout_id, seq, false);
        Ok(Reply::Send(vec![msg]))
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
            || !ck.plan_gate.is_live()
            || ck.changes_in_flight
            || ck.snapshot.is_some()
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

    pub(super) fn apply_change_batch(
        &mut self,
        checkout_id: &str,
        mut entries: Vec<ChangeEntry>,
        is_snapshot: bool,
    ) -> Result<Result<Vec<ProtocolMessage>, String>, SlaveError> {
        // Apply directories shallowest-first before files/symlinks, and deletes deepest-first.
        entries.sort_by_key(|e| match &e.kind {
            ChangeKind::Present(m) if m.is_dir() => (0u8, e.path.depth(), e.seq),
            ChangeKind::Present(_) => (1u8, e.path.depth(), e.seq),
            ChangeKind::Deleted => (2u8, usize::MAX - e.path.depth(), e.seq),
        });
        let central = self.checkout(checkout_id)?.central.clone();
        let mut out = Vec::new();
        for entry in entries {
            match entry.kind {
                ChangeKind::Present(meta) => {
                    if is_snapshot {
                        if let Some(snap) = self
                            .checkouts
                            .get_mut(checkout_id)
                            .and_then(|ck| ck.snapshot.as_mut())
                        {
                            snap.seen.insert(entry.path.clone());
                        }
                        if self.reserved_inbound(checkout_id, &entry.path)? {
                            continue;
                        }
                        if self.handle_snapshot_unchanged_master(
                            checkout_id,
                            &central,
                            &entry.path,
                            &meta,
                            entry.seq,
                        )? {
                            continue;
                        }
                    }
                    let step = self.apply_remote_present(
                        checkout_id.to_string(),
                        entry.path,
                        meta,
                        entry.seq,
                    )?;
                    match step {
                        SlaveStep::Reply(Reply::Send(msgs)) => out.extend(msgs),
                        SlaveStep::Reply(Reply::Hangup { reason }) => return Ok(Err(reason)),
                        SlaveStep::Reply(Reply::Bulk(_)) | SlaveStep::FulfillBulk { .. } => {}
                    }
                }
                ChangeKind::Deleted => {
                    if is_snapshot {
                        if let Some(snap) = self
                            .checkouts
                            .get_mut(checkout_id)
                            .and_then(|ck| ck.snapshot.as_mut())
                        {
                            snap.seen.remove(&entry.path);
                            snap.absent_synced.retain(|(p, _, _)| p != &entry.path);
                        }
                    }
                    let basis = match self.last_synced(checkout_id, &entry.path)? {
                        Some(basis) => basis,
                        None if entry.path == central => crate::hash::FileNode::ZERO,
                        None => continue,
                    };
                    if let Reply::Send(msgs) =
                        self.apply_remote_deleted(checkout_id.to_string(), entry.path, basis)?
                    {
                        out.extend(msgs);
                    }
                }
            }
        }
        Ok(Ok(out))
    }

    /// During a feed snapshot, check if master is still at `last_synced` while
    /// the slave modified or deleted `path` locally. Returns `true` if handled
    /// locally (deferred to push/delete) so `on_announce` should not clobber it.
    fn handle_snapshot_unchanged_master(
        &mut self,
        checkout_id: &str,
        central: &CanonicalPath,
        path: &CanonicalPath,
        master_meta: &FileMetadata,
        entry_seq: u64,
    ) -> Result<bool, SlaveError> {
        let Some(row) = self.last_synced_row(checkout_id, path)? else {
            return Ok(false);
        };
        let master_node = file_node(master_meta);
        if row.node != master_node || row.base_seq.is_some_and(|b| entry_seq > b) {
            return Ok(false);
        }
        let live_meta = match self.inspect_path_fast(checkout_id, path)? {
            Some(meta) => meta,
            None => {
                if path != central {
                    if let Some(snap) = self
                        .checkouts
                        .get_mut(checkout_id)
                        .and_then(|ck| ck.snapshot.as_mut())
                    {
                        snap.absent_synced
                            .push((path.clone(), row.meta, row.base_seq));
                    }
                }
                return Ok(true);
            }
        };
        if file_node(&live_meta) == master_node {
            // Unchanged on both sides; let `on_announce` hit NoopRefresh to adopt base_seq.
            return Ok(false);
        }
        let mode = if live_meta.is_dir() {
            DirtyMode::SINGLE_ENTRY
        } else {
            DirtyMode::CHANGED
        };
        self.mark_dirty(checkout_id, path.clone(), mode);
        Ok(true)
    }

    fn inspect_path_fast(
        &self,
        checkout_id: &str,
        path: &CanonicalPath,
    ) -> Result<Option<FileMetadata>, SlaveError> {
        let host = self.host_for(checkout_id, path)?;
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

    pub(super) fn apply_snapshot_page(
        &mut self,
        checkout_id: String,
        entries: Vec<ChangeEntry>,
        next_seq: u64,
        master_seq: u64,
    ) -> Result<SlaveStep, SlaveError> {
        let mut out = match self.apply_change_batch(&checkout_id, entries, true)? {
            Ok(msgs) => msgs,
            Err(reason) => return Ok(SlaveStep::Reply(Reply::Hangup { reason })),
        };
        let more_pages = {
            let ck = self.checkouts.get_mut(&checkout_id).unwrap();
            if let Some(snap) = ck.snapshot.as_mut() {
                snap.target_seq = snap.target_seq.max(master_seq);
                let more = next_seq < master_seq || next_seq < snap.target_seq;
                if more {
                    ck.changes_in_flight = true;
                }
                more
            } else {
                false
            }
        };
        if more_pages {
            out.push(ProtocolMessage::GetChanges {
                checkout_id,
                since_seq: next_seq,
                limit: CHANGE_FEED_PAGE_SIZE,
            });
            return Ok(SlaveStep::Reply(Reply::Send(out)));
        }
        self.finish_snapshot(&checkout_id, master_seq, &mut out)?;
        Ok(SlaveStep::Reply(Reply::Send(out)))
    }

    fn finish_snapshot(
        &mut self,
        checkout_id: &str,
        master_seq: u64,
        out: &mut Vec<ProtocolMessage>,
    ) -> Result<(), SlaveError> {
        let Some(snapshot) = self
            .checkouts
            .get_mut(checkout_id)
            .and_then(|ck| ck.snapshot.take())
        else {
            return Ok(());
        };
        if snapshot.safe_only {
            return Ok(());
        }
        let (ck_id, central) = self.checkout_id_central(checkout_id)?;

        // Sweep local indexed paths absent from master, deepest-first so directories
        // empty cleanly before removal and kept/pushed descendants protect ancestors.
        let mut local_indexed = self
            .store
            .range_meta(&ck_id, &central)
            .map_err(SlaveError::index)?;
        local_indexed.sort_by_key(|(path, _)| std::cmp::Reverse(path.depth()));

        let mut kept_dirs: HashSet<CanonicalPath> = HashSet::new();
        for seen_path in &snapshot.seen {
            for anc in seen_path.ancestors() {
                if central.covers(&anc) {
                    kept_dirs.insert(anc);
                }
            }
        }

        for (path, indexed_meta) in local_indexed {
            if path == central || is_reserved(&central, &path) || snapshot.seen.contains(&path) {
                continue;
            }
            if self.has_structural_cover(checkout_id, &path)
                || self.is_path_busy(checkout_id, &path, false)
            {
                mark_ancestors(&central, &path, &mut kept_dirs);
                continue;
            }
            let last_synced = self.last_synced(checkout_id, &path)?;
            if indexed_meta.is_dir() && kept_dirs.contains(&path) {
                if last_synced.is_some() {
                    self.write_last_synced(checkout_id, &path, None, None, None)?;
                }
                self.mark_dirty(checkout_id, path.clone(), DirtyMode::SINGLE_ENTRY);
                mark_ancestors(&central, &path, &mut kept_dirs);
                continue;
            }
            if last_synced == Some(file_node(&indexed_meta)) {
                match self.observe_live(checkout_id, &path)? {
                    Observation::Unreadable => return Err(self.unreadable_err(checkout_id, &path)?),
                    Observation::Absent => {
                        self.write_index(&ck_id, &path, None, index::LastSynced::AdoptLeaf)?;
                    }
                    Observation::Present(live) if file_node(live.as_meta()) == file_node(&indexed_meta) => {
                        self.drop_local(checkout_id, &path)?;
                    }
                    Observation::Present(live) => {
                        let mode = if live.is_dir() {
                            DirtyMode::SINGLE_ENTRY
                        } else {
                            DirtyMode::CHANGED
                        };
                        self.mark_dirty(checkout_id, path.clone(), mode);
                        mark_ancestors(&central, &path, &mut kept_dirs);
                    }
                }
            } else {
                let mode = if indexed_meta.is_dir() {
                    DirtyMode::SINGLE_ENTRY
                } else {
                    DirtyMode::CHANGED
                };
                self.mark_dirty(checkout_id, path.clone(), mode);
                mark_ancestors(&central, &path, &mut kept_dirs);
            }
        }

        // Prune stale LAST_SYNCED rows absent from both local index and master.
        let stale_synced: Vec<CanonicalPath> = {
            let read_txn = self.store.begin_read().map_err(SlaveError::index)?;
            read_txn
                .range_last_synced(&ck_id, &central)
                .map_err(SlaveError::index)?
                .into_iter()
                .filter_map(|(path, _)| {
                    if path != central
                        && !snapshot.seen.contains(&path)
                        && read_txn.get_meta(&ck_id, &path).ok().flatten().is_none()
                    {
                        Some(path)
                    } else {
                        None
                    }
                })
                .collect()
        };
        if !stale_synced.is_empty() {
            self.store
                .write_batch(|batch| {
                    for path in &stale_synced {
                        batch.del_last_synced(&ck_id, path)?;
                    }
                    Ok(())
                })
                .map_err(SlaveError::index)?;
        }

        // Emit CAS Deletes deepest-first for synced entries deleted locally while master stayed unchanged.
        let mut absent_synced = snapshot.absent_synced;
        absent_synced.sort_by_key(|(path, _, _)| std::cmp::Reverse(path.depth()));
        let absent_set: HashSet<CanonicalPath> =
            absent_synced.iter().map(|(p, _, _)| p.clone()).collect();
        for (path, base, base_seq) in absent_synced {
            if path == central || is_reserved(&central, &path) {
                continue;
            }
            let has_active_descendant = snapshot
                .seen
                .iter()
                .any(|s| s != &path && path.covers(s) && !absent_set.contains(s));
            if has_active_descendant {
                continue;
            }
            let host = self.host_for(checkout_id, &path)?;
            if meta::still_present(&host).map_err(SlaveError::io(&host))? {
                self.mark_dirty(checkout_id, path, DirtyMode::CHANGED);
                continue;
            }
            if self.is_path_busy(checkout_id, &path, false) {
                self.mark_dirty(checkout_id, path, DirtyMode::CHANGED);
                continue;
            }
            let transfer_id = self.alloc_transfer_id();
            if let Some(ck) = self.checkouts.get_mut(checkout_id) {
                ck.cycle.record_delete(
                    transfer_id,
                    path.clone(),
                    path.clone(),
                    base_seq.is_some(),
                );
            }
            out.push(ProtocolMessage::commit_delete(
                transfer_id,
                checkout_id,
                path,
                base_seq,
                base,
            ));
        }

        if let Some(ck) = self.checkouts.get_mut(checkout_id) {
            if master_seq > ck.synced_seq {
                ck.synced_seq = master_seq;
                self.store
                    .set_synced_seq(&ck.id, master_seq)
                    .map_err(SlaveError::index)?;
            }
            ck.last_snapshot_seq = Some(master_seq);
            ck.pending_root_report = true;
        }
        out.extend(self.advance_cycles_to_pending()?);
        if let Some(req) = self.maybe_request_changes(checkout_id) {
            out.push(req);
        } else {
            self.maybe_emit_root_report(checkout_id, out)?;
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
        let (ck_id, central, seq) = {
            let ck = self.checkouts.get_mut(&checkout_id).unwrap();
            ck.last_snapshot_seq = None;
            if ck.changes_in_flight || ck.snapshot.is_some() || ck.known_master_seq > ck.synced_seq
            {
                ck.pending_root_report = true;
                return Ok(Vec::new());
            }
            (ck.id.clone(), ck.central.clone(), ck.synced_seq)
        };
        Ok(vec![self.root_report(&checkout_id, &ck_id, &central, seq)?])
    }
}

fn mark_ancestors(
    central: &CanonicalPath,
    path: &CanonicalPath,
    kept_dirs: &mut HashSet<CanonicalPath>,
) {
    for anc in path.ancestors() {
        if central.covers(&anc) {
            kept_dirs.insert(anc);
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
